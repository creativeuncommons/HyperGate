#!/usr/bin/env python3
"""
HyperGate v2.0 — Atomic Integer Micro-Dollar BudgetLedgerV2
===========================================================
Pure Python standard library implementation conforming to CONFORMANCE_SPEC.md §2:
- 1 USD = 1_000_000 micro_usd (strict signed i64 range, zero floats/bools).
- Overflow-safe ceil((tokens * price_per_1m_micro_usd) / 1_000_000) with checked
  i128 intermediate arithmetic and checked narrowing back to signed i64.
- Exclusive terminal reservation state machine:
    RESERVED -> DISPATCHED | RELEASED | EXPIRED
    DISPATCHED -> SETTLED | UNKNOWN_OUTCOME
    UNKNOWN_OUTCOME -> SETTLED
- Atomic multi-scope reservation across session, principal, team, and org:
  `available = limit - committed - reserved`. Zero partial mutation on deny.
- Idempotent settle with identical actual_micro_usd; CONFLICT on mismatch.
- Overrun recording & scope circuit-breaker tripping when actual > reserved.
- SQLite WAL-reset vulnerability version check (`>=3.51.3`, `3.50.x>=3.50.7`,
  `3.44.x>=3.44.6`, or explicit `single_coordinator=True` / `vendor_backport_attested=True`).
  `BudgetLedgerV2` defaults `single_coordinator=False` (fail-closed!).
- Hardened SQLite backend (`WAL`, `synchronous=FULL`, `busy_timeout=500`,
  `fullfsync=ON` on macOS, `BEGIN IMMEDIATE`, `check_same_thread=False`,
  SAVEPOINT-backed nested transactions) AND dependency-free PEP-249 PostgreSQL
  backend (`SELECT ... FOR UPDATE`, SAVEPOINT-backed nested transactions).
- Uses strict RFC 8785 JCS (`zeromcp_jcs.jcs_dumps`) for audit intent digests.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

INT64_MAX = (1 << 63) - 1
INT128_MAX = (1 << 127) - 1
_MICRO_PER_1M = 1_000_000
_CANONICAL_SCOPES = frozenset({"session", "principal", "team", "org"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class BudgetError(RuntimeError):
    """Raised when a budget calculation, safety check, or state transition fails."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ReservationState(str, Enum):
    RESERVED = "RESERVED"
    DISPATCHED = "DISPATCHED"
    RELEASED = "RELEASED"
    EXPIRED = "EXPIRED"
    SETTLED = "SETTLED"
    UNKNOWN_OUTCOME = "UNKNOWN_OUTCOME"


@dataclass(frozen=True)
class BudgetReservation:
    reservation_id: str
    state: ReservationState
    reserved_micro_usd: int
    scopes: Tuple[Tuple[str, str], ...]
    expires_at_ms: int
    idempotency_key: Optional[str] = None
    actual_micro_usd: Optional[int] = None
    released_micro_usd: int = 0
    overrun: bool = False
    breaker_tripped: bool = False
    audit_intent_sha256: Optional[str] = None


@dataclass(frozen=True)
class SettlementReceipt:
    reservation_id: str
    state: ReservationState
    reserved_micro_usd: int
    actual_micro_usd: int
    released_micro_usd: int
    overrun: bool
    breaker_tripped: bool
    idempotent_replay: bool = False
    settled_at_ms: int = 0


def _validate_nonneg_i64(value: Any, label: str) -> int:
    if type(value) is not int:
        raise BudgetError("BUDGET_INVALID_AMOUNT", f"{label} must be an exact integer (got {type(value).__name__})")
    if value < 0:
        raise BudgetError("BUDGET_INVALID_AMOUNT", f"{label} must be non-negative (got {value})")
    if value > INT64_MAX:
        raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", f"{label} exceeds signed i64::MAX")
    return value


def _validate_scope_key(scope_type: str, scope_id: str) -> Tuple[str, str]:
    if type(scope_type) is not str or scope_type not in _CANONICAL_SCOPES:
        raise BudgetError("BUDGET_INVALID_SCOPE", f"Invalid scope_type {scope_type!r}; expected one of {sorted(_CANONICAL_SCOPES)}")
    if type(scope_id) is not str or not scope_id or not scope_id.strip() or _CONTROL_RE.search(scope_id):
        raise BudgetError("BUDGET_INVALID_SCOPE", f"Invalid scope_id for {scope_type!r}")
    return scope_type, scope_id


def _validate_ident(name: str, label: str = "identifier") -> str:
    if type(name) is not str or not _SAFE_IDENT_RE.fullmatch(name):
        raise ValueError(f"Unsafe SQL {label}: {name!r}")
    return name


def _parse_version_tuple(raw: str) -> Tuple[int, int, int]:
    parts = raw.split(".")
    nums: List[int] = []
    for p in parts[:3]:
        m = re.match(r"^([0-9]+)", p)
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def is_sqlite_wal_reset_safe(sqlite_version: Optional[str] = None) -> bool:
    """Returns True iff SQLite version includes the WAL-reset multi-writer fix."""
    ver = _parse_version_tuple(sqlite_version or sqlite3.sqlite_version)
    major, minor, patch = ver
    if (major, minor, patch) >= (3, 51, 3):
        return True
    if major == 3 and minor == 50 and patch >= 7:
        return True
    if major == 3 and minor == 44 and patch >= 6:
        return True
    return False


def check_sqlite_wal_safety(
    *,
    sqlite_version: Optional[str] = None,
    single_coordinator: bool = False,
    vendor_backport_attested: bool = False,
) -> Dict[str, Any]:
    """
    Validates SQLite WAL-reset multi-writer safety (CONFORMANCE_SPEC.md / Gate G3).
    Raises BudgetError('SQLITE_WAL_UNSAFE', ...) if running a vulnerable SQLite release
    without single_coordinator=True or vendor_backport_attested=True.
    """
    if type(single_coordinator) is not bool or type(vendor_backport_attested) is not bool:
        raise BudgetError("BUDGET_INVALID_POLICY", "SQLite safety attestation flags must be strict booleans")
    actual_ver = sqlite_version or sqlite3.sqlite_version
    patched = is_sqlite_wal_reset_safe(actual_ver)
    safe = patched or single_coordinator or vendor_backport_attested
    result = {
        "sqlite_version": actual_ver,
        "patched_version": patched,
        "single_coordinator": single_coordinator,
        "vendor_backport_attested": vendor_backport_attested,
        "safe": safe,
    }
    if not safe:
        raise BudgetError(
            "SQLITE_WAL_UNSAFE",
            f"SQLite {actual_ver} is outside patched WAL-reset branches "
            f"(>=3.51.3, 3.50.x>=3.50.7, 3.44.x>=3.44.6). Use single_coordinator=True, "
            f"vendor_backport_attested=True, upgrade SQLite, or use PostgresBudgetBackend.",
        )
    return result


def ceil_micro_usd(tokens: int, price_per_1m_micro_usd: int) -> int:
    """
    Computes ceil((tokens * price_per_1m_micro_usd) / 1_000_000) using checked i128
    intermediate arithmetic and checked narrowing back to signed i64.
    """
    t = _validate_nonneg_i64(tokens, "tokens")
    p = _validate_nonneg_i64(price_per_1m_micro_usd, "price_per_1m_micro_usd")
    prod = t * p
    if prod > INT128_MAX:
        raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "Intermediate token*price product exceeds signed i128::MAX")
    numerator = prod + (_MICRO_PER_1M - 1)
    if numerator > INT128_MAX:
        raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "Rounding numerator exceeds signed i128::MAX")
    cost = numerator // _MICRO_PER_1M
    if cost > INT64_MAX:
        raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "Computed micro_usd cost exceeds signed i64::MAX")
    return cost


def _default_clock_ms() -> int:
    return time.time_ns() // 1_000_000


def _canon_jcs(payload: Mapping[str, Any]) -> str:
    try:
        from zeromcp_jcs import jcs_dumps
    except ImportError:
        from zeromcp.zeromcp_jcs import jcs_dumps
    return jcs_dumps(dict(payload))


def _normalize_scopes_arg(scopes: Mapping[str, str]) -> Tuple[Tuple[str, str], ...]:
    if not isinstance(scopes, Mapping) or not scopes:
        raise BudgetError("BUDGET_INVALID_SCOPE", "At least one budget scope must be supplied")
    items: List[Tuple[str, str]] = []
    seen = set()
    for k, v in scopes.items():
        pair = _validate_scope_key(k, v)
        if pair in seen:
            raise BudgetError("BUDGET_INVALID_SCOPE", f"Duplicate scope key: {pair[0]}:{pair[1]}")
        seen.add(pair)
        items.append(pair)
    items.sort(key=lambda pair: (pair[0], pair[1]))
    return tuple(items)


def _sqlite_connect_hardened(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    jm_row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
    jm = str(jm_row[0]).lower() if jm_row else ""
    if jm != "wal":
        conn.close()
        raise BudgetError("SQLITE_WAL_UNSAFE", f"Failed to enable SQLite WAL journal_mode (got {jm!r})")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA busy_timeout=500;")
    conn.execute("PRAGMA foreign_keys=ON;")
    if sys.platform == "darwin":
        conn.execute("PRAGMA fullfsync=ON;")
    return conn


_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS budget_scopes (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    limit_micro_usd INTEGER NOT NULL CHECK (limit_micro_usd >= 0),
    committed_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (committed_micro_usd >= 0),
    reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
    breaker_tripped INTEGER NOT NULL DEFAULT 0 CHECK (breaker_tripped IN (0, 1)),
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    idempotency_key TEXT UNIQUE,
    state TEXT NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    actual_micro_usd INTEGER,
    released_micro_usd INTEGER NOT NULL DEFAULT 0,
    overrun INTEGER NOT NULL DEFAULT 0 CHECK (overrun IN (0, 1)),
    breaker_tripped INTEGER NOT NULL DEFAULT 0 CHECK (breaker_tripped IN (0, 1)),
    scopes_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    settled_at_ms INTEGER,
    audit_intent_sha256 TEXT,
    reconciliation_note TEXT
);

CREATE TABLE IF NOT EXISTS budget_nonces (
    nonce TEXT PRIMARY KEY,
    reservation_id TEXT,
    consumed_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_audit_intents (
    intent_id TEXT PRIMARY KEY,
    reservation_id TEXT NOT NULL,
    intent_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
"""


class PostgresBudgetBackend:
    """
    Dependency-free PEP-249 DB-API 2.0 PostgreSQL backend for `BudgetLedgerV2`.
    Uses explicit `SELECT ... FOR UPDATE` row locking in deterministic scope order
    and SAVEPOINT-backed nested transactions.
    """

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        *,
        table_prefix: str = "zs_budget_",
        paramstyle: str = "%s",
        pool_max_size: int = 32,
        acquire_timeout_s: float = 10.0,
    ):
        import queue as _q
        self.conn_factory = conn_factory
        self.table_prefix = _validate_ident(table_prefix, "table_prefix")
        if paramstyle not in ("%s", "?"):
            raise ValueError(f"Unsupported paramstyle: {paramstyle!r}")
        self.paramstyle = paramstyle
        max_pool = max(1, int(pool_max_size))
        self._pool_max_size = max_pool
        self._acquire_timeout_s = float(acquire_timeout_s)
        self._sem = threading.BoundedSemaphore(max_pool)
        self._lock = threading.RLock()
        self._stats_lock = threading.Lock()
        self._active_conns = 0
        self._peak_active_conns = 0
        self._total_acquire_wait_ms = 0.0
        self._total_acquires = 0
        self._pool_timeouts = 0
        self._local = threading.local()
        self._pool: "_q.LifoQueue[Any]" = _q.LifoQueue(maxsize=max_pool)
        self._t_scopes = f"{self.table_prefix}scopes"
        self._t_res = f"{self.table_prefix}reservations"
        self._t_nonces = f"{self.table_prefix}nonces"
        self._t_audit = f"{self.table_prefix}audit_intents"
        self.init_schema()

    def get_pool_stats(self) -> Dict[str, Any]:
        with self._stats_lock:
            avg_wait = (self._total_acquire_wait_ms / self._total_acquires) if self._total_acquires else 0.0
            return {
                "pool_max_size": self._pool_max_size,
                "active_connections": self._active_conns,
                "peak_active_connections": self._peak_active_conns,
                "idle_connections": self._pool.qsize(),
                "total_acquires": self._total_acquires,
                "total_wait_ms": round(self._total_acquire_wait_ms, 3),
                "avg_wait_ms": round(avg_wait, 4),
                "pool_timeouts": self._pool_timeouts,
            }

    def _p(self, sql: str) -> str:
        return sql.replace("?", self.paramstyle) if self.paramstyle != "?" else sql

    def _acquire_conn(self) -> Any:
        import queue as _q
        t0 = time.monotonic()
        if not self._sem.acquire(timeout=self._acquire_timeout_s):
            with self._stats_lock:
                self._pool_timeouts += 1
            raise BudgetError("POOL_TIMEOUT", f"PostgreSQL pool exhausted (max={self._pool_max_size}, timeout={self._acquire_timeout_s}s)")
        wait_ms = (time.monotonic() - t0) * 1000.0
        conn = None
        try:
            while True:
                try:
                    cand = self._pool.get_nowait()
                except _q.Empty:
                    break
                if getattr(cand, "closed", False):
                    continue
                conn = cand
                break
            if conn is None:
                conn = self.conn_factory()
                if getattr(conn, "autocommit", False) is True:
                    conn.autocommit = False
        except BaseException:
            self._sem.release()
            raise
        with self._stats_lock:
            self._active_conns += 1
            if self._active_conns > self._peak_active_conns:
                self._peak_active_conns = self._active_conns
            self._total_acquires += 1
            self._total_acquire_wait_ms += wait_ms
        return conn

    def _release_conn(self, conn: Any, *, broken: bool = False) -> None:
        import queue as _q
        try:
            if broken or getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass
                return
            try:
                self._pool.put_nowait(conn)
            except _q.Full:
                try:
                    conn.close()
                except Exception:
                    pass
        finally:
            with self._stats_lock:
                if self._active_conns > 0:
                    self._active_conns -= 1
            try:
                self._sem.release()
            except ValueError:
                pass

    def _get_conn(self) -> Any:
        conn = getattr(self._local, "conn", None)
        if conn is None or getattr(conn, "closed", False):
            conn = self._acquire_conn()
            self._local.conn = conn
            self._local.tx_depth = 0
        return conn

    def close(self) -> None:
        import queue as _q
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None
            self._local.tx_depth = 0
        while True:
            try:
                c = self._pool.get_nowait()
            except _q.Empty:
                break
            try:
                c.close()
            except Exception:
                pass

    def init_schema(self) -> None:
        conn = self._get_conn()
        cur = conn.cursor()
        # Allow least-privilege DML-only runtime roles (without CREATE on schema `public`)
        # when tables are pre-created by a migration/admin role (e.g. init-app-role.sql).
        required = (self._t_scopes, self._t_res, self._t_nonces, self._t_audit)
        try:
            placeholders = ", ".join([self.paramstyle] * len(required))
            cur.execute(
                f"SELECT table_name FROM information_schema.tables "
                f"WHERE table_schema = current_schema() AND table_name IN ({placeholders})",
                required,
            )
            existing = {str(r[0]) for r in cur.fetchall()}
            if all(t in existing for t in required):
                conn.commit()
                cur.close()
                self._release_conn(conn)
                self._local.conn = None
                self._local.tx_depth = 0
                return
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {self._t_scopes} (
                scope_type TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                limit_micro_usd BIGINT NOT NULL CHECK (limit_micro_usd >= 0),
                committed_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (committed_micro_usd >= 0),
                reserved_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
                breaker_tripped BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at_ms BIGINT NOT NULL,
                PRIMARY KEY (scope_type, scope_id)
            )
            """
        )
        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {self._t_res} (
                reservation_id TEXT PRIMARY KEY,
                idempotency_key TEXT UNIQUE,
                state TEXT NOT NULL,
                reserved_micro_usd BIGINT NOT NULL CHECK (reserved_micro_usd >= 0),
                actual_micro_usd BIGINT,
                released_micro_usd BIGINT NOT NULL DEFAULT 0,
                overrun BOOLEAN NOT NULL DEFAULT FALSE,
                breaker_tripped BOOLEAN NOT NULL DEFAULT FALSE,
                scopes_json TEXT NOT NULL,
                created_at_ms BIGINT NOT NULL,
                expires_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL,
                settled_at_ms BIGINT,
                audit_intent_sha256 TEXT,
                reconciliation_note TEXT
            )
            """
        )
        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {self._t_nonces} (
                nonce TEXT PRIMARY KEY,
                reservation_id TEXT,
                consumed_at_ms BIGINT NOT NULL
            )
            """
        )
        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {self._t_audit} (
                intent_id TEXT PRIMARY KEY,
                reservation_id TEXT NOT NULL,
                intent_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at_ms BIGINT NOT NULL
            )
            """
        )
        conn.commit()
        cur.close()
        self._release_conn(conn)
        self._local.conn = None
        self._local.tx_depth = 0

    @contextlib.contextmanager
    def transaction(self):
        depth = int(getattr(self._local, "tx_depth", 0))
        sp_name = f"zs_sp_{depth}"
        if depth == 0:
            conn = self._acquire_conn()
            self._local.conn = conn
            self._local.tx_depth = 1
            cur = conn.cursor()
            broken = False
            try:
                yield _PgTxAdapter(cur, self)
                conn.commit()
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    broken = True
                raise
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
                self._local.tx_depth = 0
                self._local.conn = None
                self._release_conn(conn, broken=broken)
        else:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(f"SAVEPOINT {sp_name}")
            self._local.tx_depth = depth + 1
            try:
                yield _PgTxAdapter(cur, self)
                cur.execute(f"RELEASE SAVEPOINT {sp_name}")
            except BaseException:
                cur.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                cur.execute(f"RELEASE SAVEPOINT {sp_name}")
                raise
            finally:
                self._local.tx_depth = depth
                cur.close()


class _PgTxAdapter:
    def __init__(self, cur: Any, backend: PostgresBudgetBackend):
        self._cur = cur
        self._b = backend
        self.is_postgres = True

    def execute_raw(self, sql: str, params: Sequence[Any] = ()) -> Any:
        self._cur.execute(self._b._p(sql), tuple(params))
        return self._cur

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[Tuple[Any, ...]]:
        self._cur.execute(self._b._p(sql), tuple(params))
        return self._cur.fetchone()

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[Tuple[Any, ...]]:
        self._cur.execute(self._b._p(sql), tuple(params))
        return list(self._cur.fetchall())

    @property
    def t_scopes(self) -> str:
        return self._b._t_scopes

    @property
    def t_res(self) -> str:
        return self._b._t_res

    @property
    def t_nonces(self) -> str:
        return self._b._t_nonces

    @property
    def t_audit(self) -> str:
        return self._b._t_audit


class _SQLiteTxAdapter:
    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self.is_postgres = False

    def execute_raw(self, sql: str, params: Sequence[Any] = ()) -> Any:
        return self._conn.execute(sql, tuple(params))

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[Tuple[Any, ...]]:
        row = self._conn.execute(sql, tuple(params)).fetchone()
        return tuple(row) if row is not None else None

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[Tuple[Any, ...]]:
        return [tuple(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    @property
    def t_scopes(self) -> str:
        return "budget_scopes"

    @property
    def t_res(self) -> str:
        return "budget_reservations"

    @property
    def t_nonces(self) -> str:
        return "budget_nonces"

    @property
    def t_audit(self) -> str:
        return "budget_audit_intents"


class BudgetLedgerV2:
    """
    Authoritative ZeroStack v2.0 micro-dollar ledger supporting SQLite WAL and PostgreSQL.
    Defaults `single_coordinator=False` (fail-closed against SQLite WAL-reset vulnerability).
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        *,
        pg_backend: Optional[PostgresBudgetBackend] = None,
        hard_ceiling: bool = True,
        single_coordinator: bool = False,
        vendor_backport_attested: bool = False,
        default_ttl_ms: int = 300_000,
        clock_ms: Optional[Callable[[], int]] = None,
    ):
        if type(hard_ceiling) is not bool:
            raise BudgetError("BUDGET_INVALID_POLICY", "hard_ceiling must be a real boolean")
        if type(default_ttl_ms) is not int or default_ttl_ms <= 0:
            raise BudgetError("BUDGET_INVALID_POLICY", "default_ttl_ms must be a positive integer")
        if (db_path is None) == (pg_backend is None):
            raise ValueError("Provide exactly one of db_path (SQLite) or pg_backend (PostgreSQL)")

        self._lock = threading.RLock()
        self._sqlite_tx_depth = 0
        self._hard_ceiling_locked = hard_ceiling
        self._default_ttl_ms = default_ttl_ms
        self._clock_ms = clock_ms or _default_clock_ms
        self._pg_backend = pg_backend
        self.db_path = db_path
        self._sqlite_conn: Optional[sqlite3.Connection] = None

        if db_path is not None:
            self.wal_safety = check_sqlite_wal_safety(
                single_coordinator=single_coordinator,
                vendor_backport_attested=vendor_backport_attested,
            )
            self._sqlite_conn = _sqlite_connect_hardened(db_path)
            self._sqlite_conn.executescript(_SQLITE_SCHEMA)
        else:
            self.wal_safety = {"backend": "postgres", "safe": True}

    @property
    def hard_ceiling(self) -> bool:
        return self._hard_ceiling_locked

    def set_hard_ceiling(self, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise BudgetError("BUDGET_INVALID_POLICY", "hard_ceiling must be a real boolean")
        if self._hard_ceiling_locked and not enabled:
            raise BudgetError("BUDGET_POLICY_IMMUTABLE", "Policy-mandated hard_ceiling=True cannot be downgraded by callers")
        self._hard_ceiling_locked = enabled

    def close(self) -> None:
        with self._lock:
            if self._sqlite_conn is not None:
                try:
                    self._sqlite_conn.close()
                except Exception:
                    pass
                self._sqlite_conn = None
            if self._pg_backend is not None:
                self._pg_backend.close()

    def _now_ms(self) -> int:
        val = self._clock_ms()
        return _validate_nonneg_i64(val, "clock_ms")

    def require_outermost_tx(self) -> None:
        """Ensures dispatch/commit boundaries cannot execute inside an uncommitted outer savepoint."""
        with self._lock:
            if self._pg_backend is not None:
                depth = int(getattr(self._pg_backend._local, "tx_depth", 0))
            else:
                depth = self._sqlite_tx_depth
            if depth > 0:
                raise BudgetError("BUDGET_NESTED_TX_FORBIDDEN", "Dispatch boundary cannot execute inside an uncommitted outer transaction")

    @contextlib.contextmanager
    def atomic_tx(self):
        """
        Shared ACID transaction scope with SAVEPOINT nesting on both SQLite and PostgreSQL.
        Acquires process-wide `self._lock` ONLY for SQLite; PostgreSQL transactions run
        concurrently across threads via pooled connections + MVCC `SELECT ... FOR UPDATE`.
        """
        if self._pg_backend is not None:
            with self._pg_backend.transaction() as tx:
                yield tx
            return
        with self._lock:
            assert self._sqlite_conn is not None
            conn = self._sqlite_conn
            if self._sqlite_tx_depth == 0:
                conn.execute("BEGIN IMMEDIATE;")
                self._sqlite_tx_depth = 1
                tx = _SQLiteTxAdapter(conn)
                try:
                    yield tx
                    conn.execute("COMMIT;")
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
                finally:
                    self._sqlite_tx_depth = 0
            else:
                sp = f"zs_sp_{self._sqlite_tx_depth}"
                conn.execute(f"SAVEPOINT {sp};")
                self._sqlite_tx_depth += 1
                tx = _SQLiteTxAdapter(conn)
                try:
                    yield tx
                    conn.execute(f"RELEASE SAVEPOINT {sp};")
                except BaseException:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {sp};")
                    conn.execute(f"RELEASE SAVEPOINT {sp};")
                    raise
                finally:
                    self._sqlite_tx_depth -= 1

    def configure_scope(self, scope_type: str, scope_id: str, limit_micro_usd: int, *, reset_breaker: bool = False) -> None:
        st, sid = _validate_scope_key(scope_type, scope_id)
        lim = _validate_nonneg_i64(limit_micro_usd, "limit_micro_usd")
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            if tx.is_postgres:
                tx.execute_raw(
                    f"""
                    INSERT INTO {tx.t_scopes} (scope_type, scope_id, limit_micro_usd, committed_micro_usd, reserved_micro_usd, breaker_tripped, updated_at_ms)
                    VALUES (?, ?, ?, 0, 0, FALSE, ?)
                    ON CONFLICT (scope_type, scope_id) DO UPDATE SET
                        limit_micro_usd = EXCLUDED.limit_micro_usd,
                        breaker_tripped = CASE WHEN ? THEN FALSE ELSE {tx.t_scopes}.breaker_tripped END,
                        updated_at_ms = EXCLUDED.updated_at_ms
                    """,
                    (st, sid, lim, now_ms, bool(reset_breaker)),
                )
            else:
                tx.execute_raw(
                    f"""
                    INSERT INTO {tx.t_scopes} (scope_type, scope_id, limit_micro_usd, committed_micro_usd, reserved_micro_usd, breaker_tripped, updated_at_ms)
                    VALUES (?, ?, ?, 0, 0, 0, ?)
                    ON CONFLICT(scope_type, scope_id) DO UPDATE SET
                        limit_micro_usd = excluded.limit_micro_usd,
                        breaker_tripped = CASE WHEN ? THEN 0 ELSE breaker_tripped END,
                        updated_at_ms = excluded.updated_at_ms
                    """,
                    (st, sid, lim, now_ms, 1 if reset_breaker else 0),
                )

    def get_scope_balance(self, scope_type: str, scope_id: str) -> Dict[str, Any]:
        st, sid = _validate_scope_key(scope_type, scope_id)
        with self.atomic_tx() as tx:
            row = tx.fetchone(
                f"SELECT limit_micro_usd, committed_micro_usd, reserved_micro_usd, breaker_tripped FROM {tx.t_scopes} WHERE scope_type = ? AND scope_id = ?",
                (st, sid),
            )
            if row is None:
                raise BudgetError("BUDGET_SCOPE_NOT_FOUND", f"Scope ({st}, {sid}) is not configured")
            lim, comm, resv, brk = int(row[0]), int(row[1]), int(row[2]), bool(row[3])
            return {
                "scope_type": st,
                "scope_id": sid,
                "limit_micro_usd": lim,
                "committed_micro_usd": comm,
                "reserved_micro_usd": resv,
                "available_micro_usd": lim - comm - resv,
                "breaker_tripped": brk,
            }

    def _row_to_reservation(self, row: Tuple[Any, ...]) -> BudgetReservation:
        scopes_raw = json.loads(row[8])
        scopes_tuple = tuple((str(a), str(b)) for a, b in scopes_raw)
        return BudgetReservation(
            reservation_id=str(row[0]),
            idempotency_key=str(row[1]) if row[1] is not None else None,
            state=ReservationState(str(row[2])),
            reserved_micro_usd=int(row[3]),
            actual_micro_usd=int(row[4]) if row[4] is not None else None,
            released_micro_usd=int(row[5]),
            overrun=bool(row[6]),
            breaker_tripped=bool(row[7]),
            scopes=scopes_tuple,
            expires_at_ms=int(row[10]),
            audit_intent_sha256=str(row[13]) if row[13] is not None else None,
        )

    def _load_reservation(self, tx: Any, reservation_id: str, *, for_update: bool = False) -> Tuple[Any, ...]:
        suffix = " FOR UPDATE" if (for_update and tx.is_postgres) else ""
        row = tx.fetchone(
            f"""
            SELECT reservation_id, idempotency_key, state, reserved_micro_usd,
                   actual_micro_usd, released_micro_usd, overrun, breaker_tripped,
                   scopes_json, created_at_ms, expires_at_ms, updated_at_ms,
                   settled_at_ms, audit_intent_sha256, reconciliation_note
            FROM {tx.t_res}
            WHERE reservation_id = ?{suffix}
            """,
            (reservation_id,),
        )
        if row is None:
            raise BudgetError("BUDGET_RESERVATION_NOT_FOUND", f"Unknown reservation_id: {reservation_id!r}")
        return row

    def _reserve_in_tx(
        self,
        tx: Any,
        scopes: Mapping[str, str],
        amount_micro_usd: int,
        *,
        ttl_ms: int,
        now_ms: int,
        idempotency_key: Optional[str] = None,
        reservation_id: Optional[str] = None,
    ) -> BudgetReservation:
        """Shared checked reservation kernel reused by both ordinary reserve() and HITLApprovalStore."""
        amt = _validate_nonneg_i64(amount_micro_usd, "amount_micro_usd")
        scope_pairs = _normalize_scopes_arg(scopes)
        eff_ttl = _validate_nonneg_i64(ttl_ms, "ttl_ms")
        if eff_ttl <= 0:
            raise BudgetError("BUDGET_INVALID_POLICY", "ttl_ms must be > 0")
        exp_ms = now_ms + eff_ttl
        if exp_ms > INT64_MAX:
            raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "expires_at_ms overflow")
        rid = reservation_id or f"res-{uuid.uuid4().hex}"
        scopes_json = json.dumps([[a, b] for a, b in scope_pairs], separators=(",", ":"))

        if idempotency_key is not None:
            existing = tx.fetchone(
                f"""
                SELECT reservation_id, idempotency_key, state, reserved_micro_usd,
                       actual_micro_usd, released_micro_usd, overrun, breaker_tripped,
                       scopes_json, created_at_ms, expires_at_ms, updated_at_ms,
                       settled_at_ms, audit_intent_sha256, reconciliation_note
                FROM {tx.t_res}
                WHERE idempotency_key = ?
                """,
                (idempotency_key,),
            )
            if existing is not None:
                ex = self._row_to_reservation(existing)
                if ex.reserved_micro_usd != amt or ex.scopes != scope_pairs:
                    raise BudgetError("BUDGET_IDEMPOTENCY_CONFLICT", "idempotency_key reused with different amount or scopes")
                return ex

        suffix = " FOR UPDATE" if tx.is_postgres else ""
        balances: List[Tuple[str, str, int, int, int, bool]] = []
        for st, sid in scope_pairs:
            srow = tx.fetchone(
                f"SELECT limit_micro_usd, committed_micro_usd, reserved_micro_usd, breaker_tripped FROM {tx.t_scopes} WHERE scope_type = ? AND scope_id = ?{suffix}",
                (st, sid),
            )
            if srow is None:
                raise BudgetError("BUDGET_SCOPE_NOT_FOUND", f"Scope ({st}, {sid}) is not configured")
            lim, comm, resv, brk = int(srow[0]), int(srow[1]), int(srow[2]), bool(srow[3])
            if brk and self._hard_ceiling_locked:
                raise BudgetError("BUDGET_BREAKER_OPEN", f"Budget overrun breaker is tripped for scope {st}:{sid}")
            if comm + resv + amt > INT64_MAX:
                raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", f"Scope {st}:{sid} balance overflow")
            available = lim - comm - resv
            if amt > available:
                if idempotency_key is not None:
                    ex_retry = tx.fetchone(
                        f"""
                        SELECT reservation_id, idempotency_key, state, reserved_micro_usd,
                               actual_micro_usd, released_micro_usd, overrun, breaker_tripped,
                               scopes_json, created_at_ms, expires_at_ms, updated_at_ms,
                               settled_at_ms, audit_intent_sha256, reconciliation_note
                        FROM {tx.t_res}
                        WHERE idempotency_key = ?
                        """,
                        (idempotency_key,),
                    )
                    if ex_retry is not None:
                        ex = self._row_to_reservation(ex_retry)
                        if ex.reserved_micro_usd != amt or ex.scopes != scope_pairs:
                            raise BudgetError("BUDGET_IDEMPOTENCY_CONFLICT", "idempotency_key reused with different amount or scopes")
                        return ex
                raise BudgetError(
                    "BUDGET_EXCEEDED",
                    f"Insufficient budget in {st}:{sid} (requested={amt}, available={available})",
                )
            balances.append((st, sid, lim, comm, resv, brk))

        for st, sid, _lim, _comm, resv, _brk in balances:
            tx.execute_raw(
                f"UPDATE {tx.t_scopes} SET reserved_micro_usd = ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ?",
                (resv + amt, now_ms, st, sid),
            )
        if tx.is_postgres and idempotency_key is not None:
            tx.execute_raw("SAVEPOINT zs_idem_sp")
            try:
                cur = tx.execute_raw(
                    f"""
                    INSERT INTO {tx.t_res} (
                        reservation_id, idempotency_key, state, reserved_micro_usd,
                        released_micro_usd, overrun, breaker_tripped, scopes_json,
                        created_at_ms, expires_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, 0, FALSE, FALSE, ?, ?, ?, ?)
                    ON CONFLICT (idempotency_key) DO NOTHING
                    """,
                    (rid, idempotency_key, ReservationState.RESERVED.value, amt, scopes_json, now_ms, exp_ms, now_ms),
                )
                # Capture rowcount IMMEDIATELY before RELEASE SAVEPOINT resets shared psycopg2 cursor.rowcount to -1
                inserted_rc = cur.rowcount
                tx.execute_raw("RELEASE SAVEPOINT zs_idem_sp")
            except BaseException:
                tx.execute_raw("ROLLBACK TO SAVEPOINT zs_idem_sp")
                tx.execute_raw("RELEASE SAVEPOINT zs_idem_sp")
                raise
            if inserted_rc != 1:
                # Concurrent winner inserted same idempotency_key — rollback our scope updates and return winner
                for st, sid, _lim, _comm, resv, _brk in balances:
                    tx.execute_raw(
                        f"UPDATE {tx.t_scopes} SET reserved_micro_usd = ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ?",
                        (resv, now_ms, st, sid),
                    )
                existing_pg = tx.fetchone(
                    f"""
                    SELECT reservation_id, idempotency_key, state, reserved_micro_usd,
                           actual_micro_usd, released_micro_usd, overrun, breaker_tripped,
                           scopes_json, created_at_ms, expires_at_ms, updated_at_ms,
                           settled_at_ms, audit_intent_sha256, reconciliation_note
                    FROM {tx.t_res}
                    WHERE idempotency_key = ?
                    """,
                    (idempotency_key,),
                )
                if existing_pg is None:
                    raise BudgetError("BUDGET_IDEMPOTENCY_CONFLICT", "Concurrent idempotency conflict")
                ex = self._row_to_reservation(existing_pg)
                if ex.reserved_micro_usd != amt or ex.scopes != scope_pairs:
                    raise BudgetError("BUDGET_IDEMPOTENCY_CONFLICT", "idempotency_key reused with different amount or scopes")
                return ex
        else:
            tx.execute_raw(
                f"""
                INSERT INTO {tx.t_res} (
                    reservation_id, idempotency_key, state, reserved_micro_usd,
                    released_micro_usd, overrun, breaker_tripped, scopes_json,
                    created_at_ms, expires_at_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, 0, {'FALSE' if tx.is_postgres else '0'}, {'FALSE' if tx.is_postgres else '0'}, ?, ?, ?, ?)
                """,
                (rid, idempotency_key, ReservationState.RESERVED.value, amt, scopes_json, now_ms, exp_ms, now_ms),
            )
        return BudgetReservation(
            reservation_id=rid,
            state=ReservationState.RESERVED,
            reserved_micro_usd=amt,
            scopes=scope_pairs,
            expires_at_ms=exp_ms,
            idempotency_key=idempotency_key,
        )

    def reserve(
        self,
        scopes: Mapping[str, str],
        amount_micro_usd: int,
        *,
        ttl_ms: Optional[int] = None,
        idempotency_key: Optional[str] = None,
        reservation_id: Optional[str] = None,
        hard_ceiling: Optional[bool] = None,
    ) -> BudgetReservation:
        if hard_ceiling is False and self._hard_ceiling_locked:
            raise BudgetError("BUDGET_POLICY_IMMUTABLE", "Cannot downgrade policy-mandated hard_ceiling=True")
        eff_ttl = self._default_ttl_ms if ttl_ms is None else ttl_ms
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            return self._reserve_in_tx(
                tx, scopes, amount_micro_usd, ttl_ms=eff_ttl, now_ms=now_ms,
                idempotency_key=idempotency_key, reservation_id=reservation_id,
            )

    def _mark_dispatched_in_tx(
        self,
        tx: Any,
        reservation_id: str,
        *,
        nonce: Optional[str] = None,
        audit_intent: Optional[Mapping[str, Any]] = None,
        now_ms: Optional[int] = None,
    ) -> BudgetReservation:
        row = self._load_reservation(tx, reservation_id, for_update=True)
        # Resample trusted clock AFTER acquiring row lock when now_ms is not explicitly pinned
        eff_now_ms = self._now_ms() if now_ms is None else now_ms
        res = self._row_to_reservation(row)
        if res.state != ReservationState.RESERVED:
            raise BudgetError("BUDGET_INVALID_TRANSITION", f"Cannot dispatch reservation in state {res.state.value}")
        if eff_now_ms >= res.expires_at_ms:
            raise BudgetError("BUDGET_RESERVATION_EXPIRED", f"Reservation {reservation_id!r} expired before dispatch")

        if nonce is not None:
            if type(nonce) is not str or not nonce.strip(" ") or _CONTROL_RE.search(nonce):
                raise BudgetError("APPROVAL_ENVELOPE_INVALID", "Invalid nonce for atomic dispatch")
            if tx.is_postgres:
                cur = tx.execute_raw(
                    f"INSERT INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?) ON CONFLICT (nonce) DO NOTHING",
                    (nonce, reservation_id, eff_now_ms),
                )
            else:
                cur = tx.execute_raw(
                    f"INSERT OR IGNORE INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?)",
                    (nonce, reservation_id, eff_now_ms),
                )
            if cur.rowcount != 1:
                raise BudgetError("APPROVAL_REPLAYED", "Approval nonce already consumed")

        intent_sha: Optional[str] = None
        if audit_intent is not None:
            payload_json = _canon_jcs(audit_intent)
            intent_sha = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
            tx.execute_raw(
                f"INSERT INTO {tx.t_audit} (intent_id, reservation_id, intent_sha256, payload_json, created_at_ms) VALUES (?, ?, ?, ?, ?)",
                (f"int-{uuid.uuid4().hex}", reservation_id, intent_sha, payload_json, eff_now_ms),
            )

        tx.execute_raw(
            f"UPDATE {tx.t_res} SET state = ?, updated_at_ms = ?, audit_intent_sha256 = ? WHERE reservation_id = ?",
            (ReservationState.DISPATCHED.value, eff_now_ms, intent_sha, reservation_id),
        )
        return BudgetReservation(
            reservation_id=res.reservation_id,
            state=ReservationState.DISPATCHED,
            reserved_micro_usd=res.reserved_micro_usd,
            scopes=res.scopes,
            expires_at_ms=res.expires_at_ms,
            idempotency_key=res.idempotency_key,
            audit_intent_sha256=intent_sha,
        )

    def mark_dispatched(
        self,
        reservation_id: str,
        *,
        nonce: Optional[str] = None,
        audit_intent: Optional[Mapping[str, Any]] = None,
        allow_missing_audit_intent: bool = False,
    ) -> BudgetReservation:
        self.require_outermost_tx()
        if not allow_missing_audit_intent and (not isinstance(audit_intent, Mapping) or not audit_intent):
            raise BudgetError("BUDGET_AUDIT_INTENT_REQUIRED", "Non-empty audit_intent is required at dispatch boundary")
        with self.atomic_tx() as tx:
            return self._mark_dispatched_in_tx(tx, reservation_id, nonce=nonce, audit_intent=audit_intent, now_ms=None)

    def _release_in_tx(self, tx: Any, reservation_id: str, now_ms: int) -> BudgetReservation:
        row = self._load_reservation(tx, reservation_id, for_update=True)
        res = self._row_to_reservation(row)
        if res.state != ReservationState.RESERVED:
            raise BudgetError("BUDGET_INVALID_TRANSITION", f"Cannot release reservation in state {res.state.value}")
        suffix = " FOR UPDATE" if tx.is_postgres else ""
        for st, sid in sorted(res.scopes):
            srow = tx.fetchone(
                f"SELECT reserved_micro_usd FROM {tx.t_scopes} WHERE scope_type = ? AND scope_id = ?{suffix}",
                (st, sid),
            )
            if srow is None:
                raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Missing scope row ({st}, {sid}) during release")
            cur_resv = int(srow[0])
            if cur_resv < res.reserved_micro_usd:
                raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Reserved balance underflow in {st}:{sid}")
            tx.execute_raw(
                f"UPDATE {tx.t_scopes} SET reserved_micro_usd = ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ?",
                (cur_resv - res.reserved_micro_usd, now_ms, st, sid),
            )
        tx.execute_raw(
            f"UPDATE {tx.t_res} SET state = ?, released_micro_usd = ?, updated_at_ms = ? WHERE reservation_id = ?",
            (ReservationState.RELEASED.value, res.reserved_micro_usd, now_ms, reservation_id),
        )
        return BudgetReservation(
            reservation_id=res.reservation_id,
            state=ReservationState.RELEASED,
            reserved_micro_usd=res.reserved_micro_usd,
            scopes=res.scopes,
            expires_at_ms=res.expires_at_ms,
            idempotency_key=res.idempotency_key,
            released_micro_usd=res.reserved_micro_usd,
        )

    def release(self, reservation_id: str) -> BudgetReservation:
        """Releases an undispatched RESERVED hold. Fails closed on missing scope or underflow."""
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            return self._release_in_tx(tx, reservation_id, now_ms)

    def expire_stale(self, *, now_ms: Optional[int] = None, limit: int = 256) -> List[str]:
        """Auto-expires ONLY undispatched RESERVED rows in deterministic reservation_id order."""
        eff_now = self._now_ms() if now_ms is None else _validate_nonneg_i64(now_ms, "now_ms")
        lim = max(1, min(int(limit), 1024))
        expired_ids: List[str] = []
        with self.atomic_tx() as tx:
            suffix = " FOR UPDATE" if tx.is_postgres else ""
            rows = tx.fetchall(
                f"SELECT reservation_id, reserved_micro_usd, scopes_json FROM {tx.t_res} "
                f"WHERE state = ? AND expires_at_ms <= ? ORDER BY reservation_id ASC LIMIT {lim}{suffix}",
                (ReservationState.RESERVED.value, eff_now),
            )
            parsed_rows: List[Tuple[str, int, List[Tuple[str, str]]]] = []
            all_scopes: set[Tuple[str, str]] = set()
            for rid, amt_raw, scopes_raw in rows:
                slist = sorted((str(a), str(b)) for a, b in json.loads(scopes_raw))
                parsed_rows.append((str(rid), int(amt_raw), slist))
                all_scopes.update(slist)
            # Lock ALL distinct scopes in global sorted order to prevent PG deadlocks with reserve()
            scope_resv: Dict[Tuple[str, str], int] = {}
            for st, sid in sorted(all_scopes):
                srow = tx.fetchone(
                    f"SELECT reserved_micro_usd FROM {tx.t_scopes} WHERE scope_type = ? AND scope_id = ?{suffix}",
                    (st, sid),
                )
                if srow is None:
                    raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Missing scope row ({st}, {sid}) during expiration")
                scope_resv[(st, sid)] = int(srow[0])
            for rid, amt, scopes_list in parsed_rows:
                for sk in scopes_list:
                    if scope_resv[sk] < amt:
                        raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Reserved underflow in {sk[0]}:{sk[1]} during expiration")
                    scope_resv[sk] -= amt
                tx.execute_raw(
                    f"UPDATE {tx.t_res} SET state = ?, released_micro_usd = ?, updated_at_ms = ? WHERE reservation_id = ?",
                    (ReservationState.EXPIRED.value, amt, eff_now, rid),
                )
                expired_ids.append(rid)
            for (st, sid), new_resv in sorted(scope_resv.items()):
                tx.execute_raw(
                    f"UPDATE {tx.t_scopes} SET reserved_micro_usd = ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ?",
                    (new_resv, eff_now, st, sid),
                )
        return expired_ids

    def mark_unknown_outcome(self, reservation_id: str, reason: str = "timeout_or_abort") -> BudgetReservation:
        """Marks a DISPATCHED reservation UNKNOWN_OUTCOME, preserving liability until reconciled."""
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            row = self._load_reservation(tx, reservation_id, for_update=True)
            res = self._row_to_reservation(row)
            if res.state != ReservationState.DISPATCHED:
                raise BudgetError("BUDGET_INVALID_TRANSITION", f"Cannot mark UNKNOWN_OUTCOME from state {res.state.value}")
            tx.execute_raw(
                f"UPDATE {tx.t_res} SET state = ?, updated_at_ms = ?, reconciliation_note = ? WHERE reservation_id = ?",
                (ReservationState.UNKNOWN_OUTCOME.value, now_ms, str(reason)[:512], reservation_id),
            )
            return BudgetReservation(
                reservation_id=res.reservation_id,
                state=ReservationState.UNKNOWN_OUTCOME,
                reserved_micro_usd=res.reserved_micro_usd,
                scopes=res.scopes,
                expires_at_ms=res.expires_at_ms,
                idempotency_key=res.idempotency_key,
                audit_intent_sha256=res.audit_intent_sha256,
            )

    def settle(self, reservation_id: str, actual_micro_usd: int, *, note: Optional[str] = None) -> SettlementReceipt:
        """Reconciles a DISPATCHED or UNKNOWN_OUTCOME reservation with atomic pre-validation."""
        actual = _validate_nonneg_i64(actual_micro_usd, "actual_micro_usd")
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            row = self._load_reservation(tx, reservation_id, for_update=True)
            res = self._row_to_reservation(row)
            if res.state == ReservationState.SETTLED:
                if res.actual_micro_usd == actual:
                    settled_ts = int(row[12]) if row[12] is not None else now_ms
                    return SettlementReceipt(
                        reservation_id=res.reservation_id,
                        state=ReservationState.SETTLED,
                        reserved_micro_usd=res.reserved_micro_usd,
                        actual_micro_usd=actual,
                        released_micro_usd=res.released_micro_usd,
                        overrun=res.overrun,
                        breaker_tripped=res.breaker_tripped,
                        idempotent_replay=True,
                        settled_at_ms=settled_ts,
                    )
                raise BudgetError(
                    "BUDGET_SETTLEMENT_CONFLICT",
                    f"Reservation {reservation_id!r} already settled with {res.actual_micro_usd}, got {actual}",
                )
            if res.state not in (ReservationState.DISPATCHED, ReservationState.UNKNOWN_OUTCOME):
                raise BudgetError("BUDGET_INVALID_TRANSITION", f"Cannot settle reservation in state {res.state.value}")

            released = max(0, res.reserved_micro_usd - actual)
            overrun = actual > res.reserved_micro_usd
            breaker_tripped = overrun
            suffix = " FOR UPDATE" if tx.is_postgres else ""

            # Validate ALL scope updates BEFORE mutating ANY row
            updates: List[Tuple[str, str, int, int, bool]] = []
            for st, sid in sorted(res.scopes):
                srow = tx.fetchone(
                    f"SELECT committed_micro_usd, reserved_micro_usd, breaker_tripped FROM {tx.t_scopes} WHERE scope_type = ? AND scope_id = ?{suffix}",
                    (st, sid),
                )
                if srow is None:
                    raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Missing scope row ({st}, {sid}) during settle")
                new_comm = int(srow[0]) + actual
                if new_comm > INT64_MAX:
                    raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", f"Committed balance overflow in {st}:{sid}")
                cur_resv = int(srow[1])
                if cur_resv < res.reserved_micro_usd:
                    raise BudgetError("BUDGET_INTEGRITY_ERROR", f"Reserved underflow in {st}:{sid} during settle")
                updates.append((st, sid, new_comm, cur_resv - res.reserved_micro_usd, bool(srow[2]) or breaker_tripped))

            for st, sid, new_comm, new_resv, new_brk in updates:
                brk_val = new_brk if tx.is_postgres else (1 if new_brk else 0)
                tx.execute_raw(
                    f"UPDATE {tx.t_scopes} SET committed_micro_usd = ?, reserved_micro_usd = ?, breaker_tripped = ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ?",
                    (new_comm, new_resv, brk_val, now_ms, st, sid),
                )
            ov_val = overrun if tx.is_postgres else (1 if overrun else 0)
            bt_val = breaker_tripped if tx.is_postgres else (1 if breaker_tripped else 0)
            tx.execute_raw(
                f"""
                UPDATE {tx.t_res}
                SET state = ?, actual_micro_usd = ?, released_micro_usd = ?,
                    overrun = ?, breaker_tripped = ?, updated_at_ms = ?,
                    settled_at_ms = ?, reconciliation_note = COALESCE(?, reconciliation_note)
                WHERE reservation_id = ?
                """,
                (ReservationState.SETTLED.value, actual, released, ov_val, bt_val, now_ms, now_ms, note[:512] if note else None, reservation_id),
            )
            return SettlementReceipt(
                reservation_id=res.reservation_id,
                state=ReservationState.SETTLED,
                reserved_micro_usd=res.reserved_micro_usd,
                actual_micro_usd=actual,
                released_micro_usd=released,
                overrun=overrun,
                breaker_tripped=breaker_tripped,
                idempotent_replay=False,
                settled_at_ms=now_ms,
            )

    def get_reservation(self, reservation_id: str) -> BudgetReservation:
        with self.atomic_tx() as tx:
            return self._row_to_reservation(self._load_reservation(tx, reservation_id))

    def has_nonce(self, nonce: str) -> bool:
        with self.atomic_tx() as tx:
            return tx.fetchone(f"SELECT 1 FROM {tx.t_nonces} WHERE nonce = ?", (nonce,)) is not None

    def consume_nonce_atomic(self, nonce: str, reservation_id: Optional[str] = None) -> bool:
        now_ms = self._now_ms()
        with self.atomic_tx() as tx:
            if tx.is_postgres:
                cur = tx.execute_raw(
                    f"INSERT INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?) ON CONFLICT (nonce) DO NOTHING",
                    (nonce, reservation_id, now_ms),
                )
            else:
                cur = tx.execute_raw(
                    f"INSERT OR IGNORE INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?)",
                    (nonce, reservation_id, now_ms),
                )
            return cur.rowcount == 1


__all__ = [
    "BudgetError",
    "ReservationState",
    "BudgetReservation",
    "SettlementReceipt",
    "is_sqlite_wal_reset_safe",
    "check_sqlite_wal_safety",
    "ceil_micro_usd",
    "PostgresBudgetBackend",
    "BudgetLedgerV2",
]
