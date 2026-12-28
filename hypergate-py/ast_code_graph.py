#!/usr/bin/env python3
"""
HyperGate v2.0 — Experimental Python ASTCodeGraph With ACL-First Retrieval (R1 Hardened)
========================================================================================
Pure Python standard library implementation for ADR-018 Gate G4:
- Marked explicitly `EXPERIMENTAL = True` (Python AST only; TS/Go/Rust deferred to v2.1+).
- Race-safe directory-descriptor (`dir_fd`) traversal using `O_NOFOLLOW | O_NONBLOCK`,
  `fstat()` regular-file verification (`S_ISREG`), and bounded reads (`max_file_bytes + 1`).
- Immutable atomic `_GraphSnapshot` generations: every `query_slice()` holds a single
  snapshot reference across seed authorization, BFS traversal, and node materialization.
- Every indexed node carries default-deny `SymbolACL` metadata (`tenant_id`,
  `required_scopes`, `required_groups`, `denied_groups`, `allowed_principals`).
- Unmatched `path_acls` keys fail loudly (`ValueError`) rather than silently inheriting `default_acl`.
- `query_slice()` enforces **ACL-first filtering BEFORE every hop and edge expansion**:
  * Unauthorized nodes are NEVER traversed as intermediate hops.
  * `GroupMembershipState.UNKNOWN` fails closed whenever `required_groups` OR `denied_groups`
    is non-empty (matching ADR-018 Decision 3 & `CONFORMANCE_SPEC.md`).
- Pure helper `acl_filter_graph_traversal()` mirrors Rust
  `zeroguard-rs/src/g4_runtime.rs::acl_filter_graph_traversal_rs` 1:1 with matching
  ASCII whitespace trimming.

Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import ast
import collections
import os
import posixpath
import stat
import sys
import threading
import unicodedata
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Deque, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

EXPERIMENTAL = True
DEFAULT_MAX_FILES = 500
DEFAULT_MAX_FILE_BYTES = 512 * 1024
DEFAULT_MAX_NODES = 10_000
DEFAULT_MAX_EDGES = 40_000
_ASCII_WS = " \t\n\r\x0b\x0c"


class GroupMembershipState(str, Enum):
    KNOWN = "KNOWN"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class SymbolACL:
    tenant_id: str
    required_scopes: FrozenSet[str] = frozenset()
    required_groups: FrozenSet[str] = frozenset()
    denied_groups: FrozenSet[str] = frozenset()
    allowed_principals: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class GraphIdentity:
    tenant_id: str
    principal_id: str
    scopes: FrozenSet[str] = frozenset()
    groups: FrozenSet[str] = frozenset()
    group_membership_state: GroupMembershipState = GroupMembershipState.UNKNOWN


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    kind: str  # "module" | "class" | "function" | "method"
    name: str
    rel_path: str
    lineno: int
    signature: str
    acl: SymbolACL


@dataclass(frozen=True)
class GraphSliceResult:
    nodes: Tuple[GraphNode, ...]
    edges: Tuple[Tuple[str, str], ...]
    truncated: bool = False
    experimental: bool = True


@dataclass(frozen=True)
class _GraphSnapshot:
    nodes: Mapping[str, GraphNode]
    edges: Tuple[Tuple[str, str], ...]


def _trim_ascii_ws(s: str) -> str:
    return s.strip(_ASCII_WS)


def is_node_authorized(identity: GraphIdentity, acl: SymbolACL) -> bool:
    """Default-deny ASCII-only ACL check matching Rust `is_acl_authorized_rs` identically."""
    id_ten = _trim_ascii_ws(identity.tenant_id)
    acl_ten = _trim_ascii_ws(acl.tenant_id)
    id_princ = _trim_ascii_ws(identity.principal_id)
    if not id_ten or not acl_ten or not id_princ:
        return False
    if not id_ten.isascii() or not acl_ten.isascii():
        return False
    if id_ten.lower() != acl_ten.lower():
        return False
    if acl.allowed_principals and identity.principal_id not in acl.allowed_principals:
        return False
    if acl.required_scopes and not acl.required_scopes.issubset(identity.scopes):
        return False
    if acl.required_groups or acl.denied_groups:
        if identity.group_membership_state != GroupMembershipState.KNOWN:
            return False
        if acl.denied_groups and (identity.groups & acl.denied_groups):
            return False
        if acl.required_groups and not acl.required_groups.issubset(identity.groups):
            return False
    return True


def _acl_bfs_with_truncation(
    nodes: Mapping[str, SymbolACL],
    edges: Sequence[Tuple[str, str]],
    identity: GraphIdentity,
    seeds: Sequence[str],
    *,
    max_hops: int = 2,
    max_nodes: int = 25,
) -> Tuple[List[str], List[Tuple[str, str]], bool]:
    adj: Dict[str, List[str]] = {}
    for src, dst in edges:
        adj.setdefault(src, []).append(dst)
    for k in adj:
        adj[k] = sorted(set(adj[k]))

    visited: Set[str] = set()
    kept_nodes: List[str] = []
    kept_edges: List[Tuple[str, str]] = []
    queue: Deque[Tuple[str, int]] = collections.deque()
    truncated = False

    for s in sorted(set(seeds)):
        acl = nodes.get(s)
        if acl is not None and is_node_authorized(identity, acl):
            if len(kept_nodes) >= max_nodes:
                truncated = True
                break
            visited.add(s)
            kept_nodes.append(s)
            queue.append((s, 0))

    while queue:
        cur, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for nxt in adj.get(cur, ()):
            n_acl = nodes.get(nxt)
            if n_acl is None or not is_node_authorized(identity, n_acl):
                continue
            if nxt not in visited:
                if len(kept_nodes) >= max_nodes:
                    truncated = True
                    continue
                visited.add(nxt)
                kept_nodes.append(nxt)
                queue.append((nxt, depth + 1))
            kept_edges.append((cur, nxt))

    return kept_nodes, kept_edges, truncated


def acl_filter_graph_traversal(
    nodes: Mapping[str, SymbolACL],
    edges: Sequence[Tuple[str, str]],
    identity: GraphIdentity,
    seeds: Sequence[str],
    *,
    max_hops: int = 2,
    max_nodes: int = 25,
) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Pure ACL-first BFS kernel mirrored identically in Rust `acl_filter_graph_traversal_rs`."""
    kept_n, kept_e, _ = _acl_bfs_with_truncation(
        nodes, edges, identity, seeds, max_hops=max_hops, max_nodes=max_nodes
    )
    return kept_n, kept_e


def _normalize_rel_key(key: str) -> str:
    norm = posixpath.normpath(unicodedata.normalize("NFC", key.replace("\\", "/"))).lstrip("/")
    if norm in ("", ".") or norm.startswith("../"):
        raise ValueError(f"Invalid path_acls key: {key!r}")
    return norm


def _format_fn_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [a.arg for a in node.args.args]
    return f"{node.name}({', '.join(args)})"


class ASTCodeGraph:
    """Experimental stdlib Python AST indexer with race-safe `dir_fd` confinement & atomic snapshots."""

    experimental = EXPERIMENTAL

    def __init__(
        self,
        allowed_root: str | Path,
        *,
        default_acl: SymbolACL,
        max_files: int = DEFAULT_MAX_FILES,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_nodes: int = DEFAULT_MAX_NODES,
        max_edges: int = DEFAULT_MAX_EDGES,
    ):
        root_s = str(allowed_root)
        if ".." in Path(root_s).parts:
            raise ValueError("allowed_root must not contain '..'")
        if type(max_files) is not int or max_files < 1:
            raise ValueError("max_files must be a positive int")
        if type(max_file_bytes) is not int or max_file_bytes < 1:
            raise ValueError("max_file_bytes must be a positive int")
        if type(max_nodes) is not int or max_nodes < 1:
            raise ValueError("max_nodes must be a positive int")
        if type(max_edges) is not int or max_edges < 1:
            raise ValueError("max_edges must be a positive int")
        self.allowed_root = os.path.realpath(root_s)
        self.default_acl = default_acl
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self._lock = threading.Lock()
        self._snapshot = _GraphSnapshot(nodes={}, edges=())

    def _read_py_files_fd_safe(self) -> List[Tuple[str, bytes]]:
        """Traverses `allowed_root` using `dir_fd` + `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` on POSIX,
        with symlink-rejecting realpath-confined traversal on Windows."""
        results: List[Tuple[str, bytes]] = []
        if sys.platform == "win32":
            o_bin = getattr(os, "O_BINARY", 0)
            root_real = os.path.realpath(self.allowed_root)
            root_prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep

            def _walk_win(dir_path: str, rel_prefix: str) -> None:
                if len(results) >= self.max_files:
                    return
                try:
                    with os.scandir(dir_path) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError:
                    return
                subdirs: List[Tuple[str, str]] = []
                for ent in entries:
                    if len(results) >= self.max_files:
                        return
                    name = ent.name
                    if name.startswith(".") or name == "__pycache__":
                        continue
                    try:
                        if ent.is_symlink():
                            continue
                        real = os.path.realpath(ent.path)
                        if not (real == root_real or real.startswith(root_prefix)):
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            subdirs.append((real, name))
                            continue
                        if not name.endswith(".py"):
                            continue
                        fd = os.open(real, os.O_RDONLY | o_bin)
                    except OSError:
                        continue
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > self.max_file_bytes:
                            continue
                        chunks: List[bytes] = []
                        total = 0
                        while total <= self.max_file_bytes:
                            chunk = os.read(fd, min(65536, self.max_file_bytes - total + 1))
                            if not chunk:
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        if total > self.max_file_bytes:
                            continue
                        raw = b"".join(chunks)
                        if b"\x00" in raw:
                            continue
                        rel = f"{rel_prefix}/{name}" if rel_prefix else name
                        rel = unicodedata.normalize("NFC", rel)
                        results.append((rel, raw))
                    except OSError:
                        continue
                    finally:
                        os.close(fd)

                for sub_real, sd in subdirs:
                    if len(results) >= self.max_files:
                        return
                    sub_rel = f"{rel_prefix}/{sd}" if rel_prefix else sd
                    _walk_win(sub_real, sub_rel)

            _walk_win(root_real, "")
            return results

        o_dir = getattr(os, "O_DIRECTORY", 0)
        o_nofol = getattr(os, "O_NOFOLLOW", 0)
        o_nonblk = getattr(os, "O_NONBLOCK", 0)

        root_fd = os.open(self.allowed_root, os.O_RDONLY | o_dir | o_nofol)
        try:
            def _walk_dir(dir_fd: int, rel_prefix: str) -> None:
                if len(results) >= self.max_files:
                    return
                with os.scandir(dir_fd) as it:
                    entries = sorted(it, key=lambda e: e.name)
                subdirs: List[str] = []
                for ent in entries:
                    if len(results) >= self.max_files:
                        return
                    name = ent.name
                    if name.startswith(".") or name == "__pycache__":
                        continue
                    try:
                        if ent.is_symlink():
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            subdirs.append(name)
                            continue
                        if not name.endswith(".py"):
                            continue
                        fd = os.open(name, os.O_RDONLY | o_nofol | o_nonblk, dir_fd=dir_fd)
                    except OSError:
                        continue
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > self.max_file_bytes:
                            continue
                        chunks: List[bytes] = []
                        total = 0
                        while total <= self.max_file_bytes:
                            chunk = os.read(fd, min(65536, self.max_file_bytes - total + 1))
                            if not chunk:
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        if total > self.max_file_bytes:
                            continue
                        raw = b"".join(chunks)
                        if b"\x00" in raw:
                            continue
                        rel = f"{rel_prefix}/{name}" if rel_prefix else name
                        rel = unicodedata.normalize("NFC", rel)
                        results.append((rel, raw))
                    except OSError:
                        continue
                    finally:
                        os.close(fd)

                for sd in subdirs:
                    if len(results) >= self.max_files:
                        return
                    try:
                        sfd = os.open(sd, os.O_RDONLY | o_dir | o_nofol, dir_fd=dir_fd)
                    except OSError:
                        continue
                    try:
                        sub_rel = f"{rel_prefix}/{sd}" if rel_prefix else sd
                        _walk_dir(sfd, sub_rel)
                    finally:
                        os.close(sfd)

            _walk_dir(root_fd, "")
        finally:
            os.close(root_fd)
        return results

    def index_directory(self, path_acls: Optional[Mapping[str, SymbolACL]] = None) -> int:
        """
        Deterministically indexes Python `.py` files into a NEW immutable `_GraphSnapshot`
        and swaps it atomically. Raises `ValueError` if any `path_acls` key fails to match.
        """
        norm_acls: Dict[str, SymbolACL] = {}
        matched_keys: Set[str] = set()
        if path_acls:
            for k, v in path_acls.items():
                nk = _normalize_rel_key(k)
                if nk in norm_acls:
                    raise ValueError(f"Duplicate normalized path_acls key: {nk!r}")
                norm_acls[nk] = v

        files = self._read_py_files_fd_safe()
        new_nodes: Dict[str, GraphNode] = {}
        edge_set: Set[Tuple[str, str]] = set()
        name_index: Dict[str, List[str]] = {}
        raw_calls: List[Tuple[str, str]] = []
        raw_call_cap = self.max_edges * 4

        def _add_node(node: GraphNode) -> bool:
            if len(new_nodes) >= self.max_nodes:
                return False
            new_nodes[node.node_id] = node
            name_index.setdefault(node.name, []).append(node.node_id)
            return True

        def _add_edge(src: str, dst: str) -> None:
            if len(edge_set) < self.max_edges:
                edge_set.add((src, dst))

        def _resolve_acl(rel: str) -> SymbolACL:
            if rel in norm_acls:
                matched_keys.add(rel)
                return norm_acls[rel]
            return self.default_acl

        for rel, raw in sorted(files, key=lambda x: x[0]):
            try:
                src = raw.decode("utf-8")
                tree = ast.parse(src, filename=rel)
            except Exception:
                continue
            mod_acl = _resolve_acl(rel)
            mod_id = f"mod:{rel}"
            if not _add_node(GraphNode(mod_id, "module", rel, rel, 1, rel, mod_acl)):
                break
            for item in tree.body:
                if len(new_nodes) >= self.max_nodes:
                    break
                if isinstance(item, ast.ClassDef):
                    cid = f"cls:{rel}:{item.name}"
                    if _add_node(GraphNode(cid, "class", item.name, rel, item.lineno, f"class {item.name}", mod_acl)):
                        _add_edge(mod_id, cid)
                        for sub in item.body:
                            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and len(new_nodes) < self.max_nodes:
                                mid = f"fn:{rel}:{item.name}.{sub.name}"
                                if _add_node(GraphNode(mid, "method", sub.name, rel, sub.lineno, _format_fn_sig(sub), mod_acl)):
                                    _add_edge(cid, mid)
                                    for node_c in ast.walk(sub):
                                        if len(raw_calls) < raw_call_cap and isinstance(node_c, ast.Call) and isinstance(node_c.func, ast.Name):
                                            raw_calls.append((mid, node_c.func.id))
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fid = f"fn:{rel}:{item.name}"
                    if _add_node(GraphNode(fid, "function", item.name, rel, item.lineno, _format_fn_sig(item), mod_acl)):
                        _add_edge(mod_id, fid)
                        for node_c in ast.walk(item):
                            if len(raw_calls) < raw_call_cap and isinstance(node_c, ast.Call) and isinstance(node_c.func, ast.Name):
                                raw_calls.append((fid, node_c.func.id))

        unmatched = sorted(set(norm_acls.keys()) - matched_keys)
        if unmatched:
            raise ValueError(f"Unmatched path_acls keys (refusing silent fallback to default_acl): {unmatched}")

        for src_id, callee_name in raw_calls:
            for tgt_id in name_index.get(callee_name, ()):
                if src_id != tgt_id:
                    _add_edge(src_id, tgt_id)

        snap = _GraphSnapshot(nodes=new_nodes, edges=tuple(sorted(edge_set)))
        with self._lock:
            self._snapshot = snap
        return len(new_nodes)

    def add_synthetic_node(self, node: GraphNode) -> None:
        with self._lock:
            if node.node_id not in self._snapshot.nodes and len(self._snapshot.nodes) >= self.max_nodes:
                return
            nodes = dict(self._snapshot.nodes)
            nodes[node.node_id] = node
            self._snapshot = _GraphSnapshot(nodes=nodes, edges=self._snapshot.edges)

    def add_synthetic_edge(self, src_id: str, dst_id: str) -> None:
        with self._lock:
            if len(self._snapshot.edges) >= self.max_edges:
                return
            edges = set(self._snapshot.edges)
            edges.add((src_id, dst_id))
            self._snapshot = _GraphSnapshot(nodes=self._snapshot.nodes, edges=tuple(sorted(edges)))

    def query_slice(
        self,
        identity: GraphIdentity,
        query: str,
        *,
        max_hops: int = 2,
        max_nodes: int = 25,
    ) -> GraphSliceResult:
        """
        Retains a single immutable snapshot reference across seed authorization, BFS traversal,
        and node materialization so concurrent rebuilds never invalidate authorization.
        """
        snap = self._snapshot
        q_terms = [t.lower() for t in query.split() if t.strip()]
        acl_map = {nid: n.acl for nid, n in snap.nodes.items()}
        seeds: List[str] = []
        for nid, n in sorted(snap.nodes.items()):
            if not is_node_authorized(identity, n.acl):
                continue
            hay = f"{n.name} {n.rel_path} {n.signature}".lower()
            if not q_terms or any(t in hay for t in q_terms):
                seeds.append(nid)

        kept_ids, kept_edges, truncated = _acl_bfs_with_truncation(
            acl_map, snap.edges, identity, seeds, max_hops=max_hops, max_nodes=max_nodes
        )
        return GraphSliceResult(
            nodes=tuple(snap.nodes[k] for k in kept_ids),
            edges=tuple(kept_edges),
            truncated=truncated,
            experimental=True,
        )


__all__ = [
    "EXPERIMENTAL",
    "GroupMembershipState",
    "SymbolACL",
    "GraphIdentity",
    "GraphNode",
    "GraphSliceResult",
    "is_node_authorized",
    "acl_filter_graph_traversal",
    "ASTCodeGraph",
]
