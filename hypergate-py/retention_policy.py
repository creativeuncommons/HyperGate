#!/usr/bin/env python3
"""
HyperGate v2.0 — RetentionPolicy Attestation Manifest & Evaluator
=================================================================
Immutable, RFC 8785-digested operator eligibility manifest (`ADR-018` Decision 7):
- Requires first-party `zeromcp_jcs.jcs_sha256` (no non-RFC-8785 fallback).
- Distinguishes `configured` (e.g., `store=false` declared) from `externally_attested`
  (explicit non-blank external contract/attestation reference).
- Rejects missing routes (`absent`), expired attestations (`stale`, unconditionally),
  future-dated `verified_at_ms` (`unverified`), account/project/model mismatch, and
  unapproved features.
- Enforces strictly same-protocol, acyclic `authorized_fallbacks`.
- Deeply immutable container (`MappingProxyType` + read-only `manifest_sha256`).

Zero third-party runtime dependencies: 100% Python standard library.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, FrozenSet, Mapping, Optional, Sequence, Tuple

try:
    from zeromcp_jcs import jcs_sha256  # Fail-closed: RFC 8785 implementation required
except ImportError:
    from zeromcp.zeromcp_jcs import jcs_sha256  # Fail-closed: RFC 8785 implementation required


_INT64_MAX = (1 << 63) - 1
_ALLOWED_PROTOCOL_ENDPOINTS = {
    "openai": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
    "anthropic": "/v1/messages",
}
_PROTOCOL_ENDPOINT_PATTERNS = {
    "azure_openai": re.compile(r"^/openai/deployments/[A-Za-z0-9._-]+/(chat/completions|responses)$"),
    "bedrock": re.compile(r"^/model/[A-Za-z0-9._:@/-]+/(converse|converse-stream)$"),
    "vertex": re.compile(
        r"^/(v1beta1|v1)/projects/[A-Za-z0-9._-]+/locations/[A-Za-z0-9._-]+/"
        r"(endpoints/openapi/chat/completions|publishers/[A-Za-z0-9._-]+/models/[A-Za-z0-9._-]+:(generateContent|streamGenerateContent))$"
    ),
}
_ALL_SUPPORTED_PROTOCOLS = frozenset(_ALLOWED_PROTOCOL_ENDPOINTS) | frozenset(_PROTOCOL_ENDPOINT_PATTERNS)


def _has_cc(s: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in s)


def _req_str(val: object, field_name: str) -> str:
    if type(val) is not str or not val.strip() or _has_cc(val):
        raise ValueError(f"{field_name} must be a non-blank, control-free built-in str")
    return val


def _req_str_tuple(val: object, field_name: str) -> Tuple[str, ...]:
    if type(val) not in (list, tuple, set, frozenset):
        raise ValueError(f"{field_name} must be a sequence/set of strings (bare str/bytes rejected)")
    items: list[str] = []
    for x in val:
        items.append(_req_str(x, f"{field_name}[]"))
    return tuple(items)


@dataclass(frozen=True, slots=True)
class RetentionAttestation:
    """Operator-declared retention eligibility entry for one provider route."""

    route_id: str
    protocol: str  # "openai" | "anthropic"
    provider: str
    account_or_project: str
    endpoint: str
    model: str
    region: str
    owner: str
    verified_at_ms: int
    expires_at_ms: int
    feature_eligibility: FrozenSet[str] = field(default_factory=frozenset)
    authorized_fallbacks: Tuple[str, ...] = ()
    zdr_contractual_attestation_ref: Optional[str] = None

    def __post_init__(self) -> None:
        for fname in ("route_id", "provider", "account_or_project", "endpoint", "model", "region", "owner"):
            _req_str(getattr(self, fname), fname)
        if type(self.protocol) is not str or self.protocol not in _ALL_SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {self.protocol!r}; expected one of {sorted(_ALL_SUPPORTED_PROTOCOLS)}")
        if self.protocol in _ALLOWED_PROTOCOL_ENDPOINTS:
            expected_ep = _ALLOWED_PROTOCOL_ENDPOINTS[self.protocol]
            if self.endpoint != expected_ep:
                raise ValueError(f"Protocol {self.protocol!r} requires endpoint {expected_ep!r}, got {self.endpoint!r}")
        else:
            pat = _PROTOCOL_ENDPOINT_PATTERNS[self.protocol]
            if not pat.fullmatch(self.endpoint):
                raise ValueError(f"Protocol {self.protocol!r} endpoint {self.endpoint!r} does not match expected pattern")
        if type(self.verified_at_ms) is not int or type(self.expires_at_ms) is not int:
            raise ValueError("verified_at_ms and expires_at_ms must be exact ints")
        if self.verified_at_ms < 0 or self.expires_at_ms > _INT64_MAX or self.verified_at_ms >= self.expires_at_ms:
            raise ValueError("Require 0 <= verified_at_ms < expires_at_ms <= int64 max")
        feats = _req_str_tuple(self.feature_eligibility, "feature_eligibility")
        object.__setattr__(self, "feature_eligibility", frozenset(feats))
        if type(self.authorized_fallbacks) not in (list, tuple):
            raise ValueError("authorized_fallbacks must be a list or tuple of route_ids")
        fbs = tuple(_req_str(x, "authorized_fallbacks[]") for x in self.authorized_fallbacks)
        if len(set(fbs)) != len(fbs):
            raise ValueError("authorized_fallbacks contains duplicate route_id entries")
        object.__setattr__(self, "authorized_fallbacks", fbs)
        if self.zdr_contractual_attestation_ref is not None:
            _req_str(self.zdr_contractual_attestation_ref, "zdr_contractual_attestation_ref")

    def to_digest_dict(self) -> Dict[str, object]:
        return {
            "route_id": self.route_id,
            "protocol": self.protocol,
            "provider": self.provider,
            "account_or_project": self.account_or_project,
            "endpoint": self.endpoint,
            "model": self.model,
            "region": self.region,
            "owner": self.owner,
            "verified_at_ms": str(self.verified_at_ms),
            "expires_at_ms": str(self.expires_at_ms),
            "feature_eligibility": sorted(self.feature_eligibility),
            "authorized_fallbacks": list(self.authorized_fallbacks),
            "zdr_contractual_attestation_ref": self.zdr_contractual_attestation_ref,
        }


@dataclass(frozen=True, slots=True)
class RetentionDecision:
    allowed: bool
    error_code: Optional[str]
    evidence_state: str  # "configured"|"externally_attested"|"absent"|"stale"|"unverified"|"failed"
    reason: str
    route_id: str
    authorized_fallbacks: Tuple[str, ...] = ()


class RetentionPolicy:
    """Deeply immutable validated RetentionPolicy manifest with RFC 8785 digest."""

    __slots__ = ("_attestations", "_manifest_sha256")

    def __init__(self, attestations: Sequence[RetentionAttestation]):
        if type(attestations) not in (list, tuple):
            raise ValueError("attestations must be a list or tuple of RetentionAttestation")
        by_id: Dict[str, RetentionAttestation] = {}
        for att in attestations:
            if type(att) is not RetentionAttestation:
                raise TypeError("Expected exact RetentionAttestation instances (subclasses rejected)")
            if att.route_id in by_id:
                raise ValueError(f"Duplicate route_id in RetentionPolicy: {att.route_id!r}")
            # Detached immutable snapshot prevents caller-side dict/slot tampering
            snap = RetentionAttestation(
                route_id=att.route_id,
                protocol=att.protocol,
                provider=att.provider,
                account_or_project=att.account_or_project,
                endpoint=att.endpoint,
                model=att.model,
                region=att.region,
                owner=att.owner,
                verified_at_ms=att.verified_at_ms,
                expires_at_ms=att.expires_at_ms,
                feature_eligibility=frozenset(att.feature_eligibility),
                authorized_fallbacks=tuple(att.authorized_fallbacks),
                zdr_contractual_attestation_ref=att.zdr_contractual_attestation_ref,
            )
            by_id[snap.route_id] = snap

        # Validate fallback existence, same-protocol restriction, and acyclicity
        for rid, att in by_id.items():
            for fb in att.authorized_fallbacks:
                if fb == rid:
                    raise ValueError(f"Self-loop fallback forbidden on route {rid!r}")
                target = by_id.get(fb)
                if target is None:
                    raise ValueError(f"Fallback route {fb!r} referenced by {rid!r} does not exist")
                if target.protocol != att.protocol:
                    raise ValueError(
                        f"Cross-protocol fallback forbidden: {rid!r} ({att.protocol}) -> {fb!r} ({target.protocol})"
                    )

        # Cycle detection (DFS 3-color)
        state: Dict[str, int] = {}

        def _visit(node: str) -> None:
            st = state.get(node, 0)
            if st == 1:
                raise ValueError(f"Cycle detected in authorized_fallbacks involving {node!r}")
            if st == 2:
                return
            state[node] = 1
            for nxt in by_id[node].authorized_fallbacks:
                _visit(nxt)
            state[node] = 2

        for rid in sorted(by_id):
            _visit(rid)

        digest = jcs_sha256(
            {"routes": {rid: by_id[rid].to_digest_dict() for rid in sorted(by_id)}}
        )
        object.__setattr__(self, "_attestations", MappingProxyType(by_id))
        object.__setattr__(self, "_manifest_sha256", digest)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("RetentionPolicy is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("RetentionPolicy is immutable")

    @staticmethod
    def _clone_att(att: RetentionAttestation) -> RetentionAttestation:
        return RetentionAttestation(
            route_id=att.route_id,
            protocol=att.protocol,
            provider=att.provider,
            account_or_project=att.account_or_project,
            endpoint=att.endpoint,
            model=att.model,
            region=att.region,
            owner=att.owner,
            verified_at_ms=att.verified_at_ms,
            expires_at_ms=att.expires_at_ms,
            feature_eligibility=frozenset(att.feature_eligibility),
            authorized_fallbacks=tuple(att.authorized_fallbacks),
            zdr_contractual_attestation_ref=att.zdr_contractual_attestation_ref,
        )

    @property
    def attestations(self) -> Mapping[str, RetentionAttestation]:
        return MappingProxyType({k: self._clone_att(v) for k, v in self._attestations.items()})

    @property
    def manifest_sha256(self) -> str:
        return self._manifest_sha256

    def get(self, route_id: str) -> Optional[RetentionAttestation]:
        if type(route_id) is not str:
            return None
        att = self._attestations.get(route_id)
        return self._clone_att(att) if att is not None else None

    def evaluate(
        self,
        route_id: str,
        *,
        requested_features: Sequence[str] = (),
        now_ms: int,
        account_or_project: Optional[str] = None,
        model: Optional[str] = None,
    ) -> RetentionDecision:
        if type(route_id) is not str or not route_id.strip() or _has_cc(route_id):
            return RetentionDecision(False, "RETENTION_POLICY_DENIED", "absent", "Invalid route_id", "")
        if type(now_ms) is not int or now_ms < 0 or now_ms > _INT64_MAX:
            return RetentionDecision(False, "RETENTION_ATTESTATION_INVALID", "unverified", "Invalid now_ms timestamp", route_id)
        if type(requested_features) not in (list, tuple, set, frozenset):
            return RetentionDecision(False, "RETENTION_FEATURE_DENIED", "failed", "requested_features must be a collection", route_id)
        for f in requested_features:
            if type(f) is not str or not f.strip() or _has_cc(f):
                return RetentionDecision(False, "RETENTION_FEATURE_DENIED", "failed", "Invalid requested feature token", route_id)

        att = self._attestations.get(route_id)
        if att is None:
            return RetentionDecision(
                False,
                "RETENTION_POLICY_DENIED",
                "absent",
                f"No RetentionAttestation configured for route {route_id!r}",
                route_id,
            )
        if account_or_project is not None:
            if type(account_or_project) is not str or account_or_project != att.account_or_project:
                return RetentionDecision(
                    False,
                    "RETENTION_POLICY_DENIED",
                    "failed",
                    "account_or_project does not match attested route",
                    route_id,
                )
        if model is not None:
            if type(model) is not str or model != att.model:
                return RetentionDecision(
                    False,
                    "RETENTION_MODEL_MISMATCH",
                    "failed",
                    f"Requested model {model!r} does not match attested model {att.model!r}",
                    route_id,
                )
        if now_ms < att.verified_at_ms:
            return RetentionDecision(
                False,
                "RETENTION_ATTESTATION_INVALID",
                "unverified",
                "Attestation verified_at_ms is in the future",
                route_id,
            )
        # Expired attestations are ALWAYS rejected (no strict=False allow path)
        if now_ms >= att.expires_at_ms:
            return RetentionDecision(
                False,
                "RETENTION_ATTESTATION_EXPIRED",
                "stale",
                "Retention attestation has expired",
                route_id,
            )
        missing = sorted(set(requested_features) - att.feature_eligibility)
        if missing:
            return RetentionDecision(
                False,
                "RETENTION_FEATURE_DENIED",
                "failed",
                f"Unattested features requested: {missing}",
                route_id,
            )

        ev_state = (
            "externally_attested"
            if (att.zdr_contractual_attestation_ref is not None and att.zdr_contractual_attestation_ref.strip())
            else "configured"
        )
        return RetentionDecision(
            True,
            None,
            ev_state,
            "Retention policy satisfied",
            route_id,
            att.authorized_fallbacks,
        )


__all__ = [
    "RetentionAttestation",
    "RetentionDecision",
    "RetentionPolicy",
]
