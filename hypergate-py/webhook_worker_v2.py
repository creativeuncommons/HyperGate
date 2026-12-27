#!/usr/bin/env python3
"""
HyperGate v2.0 — Signed Webhook Worker with Replay Deduplication
================================================================
Pure Python standard library implementation for Gate G3:
- Constant-time HMAC-SHA256 verification over `f"{timestamp_s}.{body}"` or
  (when `delivery_id` is bound) `f"{timestamp_s}.{delivery_id}.{body}"`.
- Bounded timestamp grammar (`<= 19` digits, signed i64) + skew window (`<= 300s`).
- Maximum payload byte cap (`1 MiB`).
- Strict JSON parsing via `zeromcp_jcs.parse_json_strict` when available.
- Durable delivery lifecycle states (`PENDING` -> `COMPLETED` / `UNKNOWN_OUTCOME`)
  so pre-dispatch denials roll back cleanly without burning `delivery_id`.
- Fail-closed `AuthoritativeEnforcer` check requiring explicit `ALLOW_LIVE`.
- Fail-closed budget reservation (unless `allow_unbudgeted=True`) with strict
  exact non-negative i64 cost validation.
- Sanitized public error messages (zero raw exception strings leaked).

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

INT64_MAX = (1 << 63) - 1
MIN_WEBHOOK_SECRET_BYTES = 32
DEFAULT_MAX_SKEW_SECONDS = 300
DEFAULT_MAX_PAYLOAD_BYTES = 1 * 1024 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9_:-]{1,128}$")
_NONNEG_TS_RE = re.compile(r"^(?:0|[1-9][0-9]{0,18})$")


@dataclass(frozen=True)
class WebhookProcessResult:
    accepted: bool
    status: int
    error_code: Optional[str] = None
    reason: str = ""
    delivery_id: Optional[str] = None
    handler_result: Any = None


def sign_webhook_payload(
    secret: bytes,
    timestamp_s: int,
    body: bytes,
    *,
    delivery_id: Optional[str] = None,
) -> str:
    """Computes lowercase hex HMAC-SHA256 over `ts.body` (or `ts.delivery_id.body` when bound)."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_WEBHOOK_SECRET_BYTES:
        raise ValueError(f"Webhook secret must be >= {MIN_WEBHOOK_SECRET_BYTES} bytes")
    if delivery_id is not None:
        if type(delivery_id) is not str or not _SAFE_DELIVERY_ID_RE.fullmatch(delivery_id):
            raise ValueError("Invalid delivery_id")
        msg = f"{int(timestamp_s)}.{delivery_id}.".encode("ascii") + body
    else:
        msg = f"{int(timestamp_s)}.".encode("ascii") + body
    return hmac.new(bytes(secret), msg, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    secret: bytes,
    timestamp_raw: str,
    signature_hex: str,
    body: bytes,
    *,
    delivery_id: Optional[str] = None,
    now_s: Optional[int] = None,
    max_skew_s: int = DEFAULT_MAX_SKEW_SECONDS,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> Tuple[bool, Optional[str], str]:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_WEBHOOK_SECRET_BYTES:
        return False, "WEBHOOK_CONFIG_INVALID", "Webhook secret too short"
    if not isinstance(body, (bytes, bytearray)):
        return False, "WEBHOOK_PAYLOAD_INVALID", "Body must be bytes"
    if len(body) > max_payload_bytes:
        return False, "WEBHOOK_PAYLOAD_TOO_LARGE", f"Body exceeds {max_payload_bytes} bytes"
    if type(timestamp_raw) is not str or not _NONNEG_TS_RE.fullmatch(timestamp_raw):
        return False, "WEBHOOK_TIMESTAMP_INVALID", "Malformed timestamp header"
    ts = int(timestamp_raw)
    if ts > INT64_MAX:
        return False, "WEBHOOK_TIMESTAMP_INVALID", "Timestamp exceeds i64::MAX"
    cur_s = int(time.time()) if now_s is None else int(now_s)
    if max_skew_s < 0 or max_skew_s > DEFAULT_MAX_SKEW_SECONDS:
        return False, "WEBHOOK_CONFIG_INVALID", "max_skew_s must be in [0, 300]"
    if abs(cur_s - ts) > int(max_skew_s):
        return False, "WEBHOOK_TIMESTAMP_EXPIRED", "Timestamp outside allowed skew window"
    if type(signature_hex) is not str:
        return False, "WEBHOOK_SIGNATURE_INVALID", "Missing signature"
    sig_norm = signature_hex.strip()
    if sig_norm.startswith("sha256="):
        sig_norm = sig_norm[7:]
    sig_norm = sig_norm.lower()
    if not _HEX64_RE.fullmatch(sig_norm):
        return False, "WEBHOOK_SIGNATURE_INVALID", "Malformed HMAC-SHA256 hex digest"
    if delivery_id is not None and (type(delivery_id) is not str or not _SAFE_DELIVERY_ID_RE.fullmatch(delivery_id)):
        return False, "WEBHOOK_DELIVERY_ID_INVALID", "Malformed delivery_id"
    expected = sign_webhook_payload(bytes(secret), ts, bytes(body), delivery_id=delivery_id)
    if not hmac.compare_digest(expected.encode("ascii"), sig_norm.encode("ascii")):
        return False, "WEBHOOK_SIGNATURE_INVALID", "HMAC-SHA256 verification failed"
    return True, None, ""


class SignedWebhookWorker:
    """
    Fail-closed signed webhook ingress worker with durable delivery lifecycle,
    atomic replay deduplication, enforcer authorization, killswitch, and budget.
    """

    def __init__(
        self,
        *,
        secret: bytes,
        dedupe_db_path: Optional[str] = None,
        budget_ledger: Optional[Any] = None,
        killswitch_client: Optional[Any] = None,
        enforcer: Optional[Any] = None,
        bind_delivery_id: bool = True,
        allow_unbudgeted: Optional[bool] = None,
        deployment_profile: str = "Solo/Local",
        fixed_cost_handler: bool = False,
        single_coordinator: bool = False,
        vendor_backport_attested: bool = False,
        max_skew_s: int = DEFAULT_MAX_SKEW_SECONDS,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        clock_s: Optional[Callable[[], int]] = None,
    ):
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_WEBHOOK_SECRET_BYTES:
            raise ValueError(f"Webhook secret must be >= {MIN_WEBHOOK_SECRET_BYTES} bytes")
        if type(max_skew_s) is not int or max_skew_s < 0 or max_skew_s > 300:
            raise ValueError("max_skew_s must be an exact int in [0, 300]")
        if allow_unbudgeted is None:
            eff_allow_unbudgeted = (deployment_profile == "Solo/Local")
        else:
            eff_allow_unbudgeted = allow_unbudgeted
        if type(bind_delivery_id) is not bool or type(eff_allow_unbudgeted) is not bool or type(fixed_cost_handler) is not bool:
            raise ValueError("bind_delivery_id, allow_unbudgeted, and fixed_cost_handler must be strict booleans")
        if deployment_profile != "Solo/Local":
            if not bind_delivery_id:
                raise ValueError("Enterprise SignedWebhookWorker requires bind_delivery_id=True")
            if enforcer is None:
                raise ValueError("Enterprise SignedWebhookWorker requires AuthoritativeEnforcer")
            if killswitch_client is None:
                raise ValueError("Enterprise SignedWebhookWorker requires KillswitchClient")
            if not eff_allow_unbudgeted and budget_ledger is None:
                raise ValueError("Enterprise SignedWebhookWorker requires BudgetLedgerV2 unless allow_unbudgeted=True")
        self._secret = bytes(secret)
        self.budget_ledger = budget_ledger
        self.killswitch_client = killswitch_client
        self.enforcer = enforcer
        self.bind_delivery_id = bind_delivery_id
        self.allow_unbudgeted = eff_allow_unbudgeted
        self.deployment_profile = str(deployment_profile)
        self.fixed_cost_handler = fixed_cost_handler
        self.max_skew_s = int(max_skew_s)
        self.max_payload_bytes = int(max_payload_bytes)
        self._clock_s = clock_s or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None
        pg_b = getattr(budget_ledger, "_pg_backend", None) if budget_ledger is not None else None
        self._t_deliveries = f"{pg_b.table_prefix}webhook_deliveries" if pg_b is not None else "webhook_deliveries"

        if dedupe_db_path is not None:
            from budget_v2 import check_sqlite_wal_safety
            check_sqlite_wal_safety(
                single_coordinator=single_coordinator,
                vendor_backport_attested=vendor_backport_attested,
            )
            parent = os.path.dirname(os.path.abspath(dedupe_db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._conn = sqlite3.connect(dedupe_db_path, timeout=5.0, isolation_level=None, check_same_thread=False)
            jm_row = self._conn.execute("PRAGMA journal_mode=WAL;").fetchone()
            jm = str(jm_row[0]).lower() if jm_row else ""
            if jm != "wal":
                self._conn.close()
                raise RuntimeError(f"SQLITE_WAL_UNSAFE: Failed to enable SQLite WAL journal_mode (got {jm!r})")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA busy_timeout=500;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._t_deliveries} (
                    delivery_id TEXT PRIMARY KEY,
                    payload_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'DISPATCHED',
                    received_at_s INTEGER NOT NULL
                )
                """
            )
        elif budget_ledger is not None:
            with budget_ledger.atomic_tx() as tx:
                tx.execute_raw(
                    f"""
                    CREATE TABLE IF NOT EXISTS {self._t_deliveries} (
                        delivery_id TEXT PRIMARY KEY,
                        payload_sha256 TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'DISPATCHED',
                        received_at_s BIGINT NOT NULL
                    )
                    """
                )
        else:
            raise ValueError("Provide dedupe_db_path or budget_ledger for durable replay deduplication")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def _claim_delivery(self, delivery_id: str, payload_sha256: str, now_s: int) -> bool:
        with self._lock:
            if self._conn is not None:
                cur = self._conn.execute(
                    f"INSERT OR IGNORE INTO {self._t_deliveries} (delivery_id, payload_sha256, status, received_at_s) VALUES (?, ?, 'DISPATCHED', ?)",
                    (delivery_id, payload_sha256, now_s),
                )
                return cur.rowcount == 1
            assert self.budget_ledger is not None
            with self.budget_ledger.atomic_tx() as tx:
                if tx.is_postgres:
                    cur = tx.execute_raw(
                        f"INSERT INTO {self._t_deliveries} (delivery_id, payload_sha256, status, received_at_s) VALUES (?, ?, 'DISPATCHED', ?) ON CONFLICT (delivery_id) DO NOTHING",
                        (delivery_id, payload_sha256, now_s),
                    )
                else:
                    cur = tx.execute_raw(
                        f"INSERT OR IGNORE INTO {self._t_deliveries} (delivery_id, payload_sha256, status, received_at_s) VALUES (?, ?, 'DISPATCHED', ?)",
                        (delivery_id, payload_sha256, now_s),
                    )
                return cur.rowcount == 1

    def _release_delivery_claim(self, delivery_id: str) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.execute(f"DELETE FROM {self._t_deliveries} WHERE delivery_id = ?", (delivery_id,))
                return
            assert self.budget_ledger is not None
            with self.budget_ledger.atomic_tx() as tx:
                tx.execute_raw(f"DELETE FROM {self._t_deliveries} WHERE delivery_id = ?", (delivery_id,))

    def _mark_delivery_status(self, delivery_id: str, status: str) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.execute(f"UPDATE {self._t_deliveries} SET status = ? WHERE delivery_id = ?", (status, delivery_id))
                return
            assert self.budget_ledger is not None
            with self.budget_ledger.atomic_tx() as tx:
                tx.execute_raw(f"UPDATE {self._t_deliveries} SET status = ? WHERE delivery_id = ?", (status, delivery_id))

    def process(
        self,
        *,
        body: bytes,
        timestamp_header: str,
        signature_header: str,
        delivery_id: str,
        handler: Callable[[Dict[str, Any]], Any],
        operation: Optional[Any] = None,
        identity: Optional[Any] = None,
        killswitch_scopes: Optional[Mapping[str, str]] = None,
        budget_scopes: Optional[Mapping[str, str]] = None,
        estimated_micro_usd: int = 0,
        actual_micro_usd_fn: Optional[Callable[[Any], int]] = None,
    ) -> WebhookProcessResult:
        now_s = int(self._clock_s())
        if type(delivery_id) is not str or not _SAFE_DELIVERY_ID_RE.fullmatch(delivery_id):
            return WebhookProcessResult(False, 400, "WEBHOOK_DELIVERY_ID_INVALID", "Malformed delivery_id")

        bound_did = delivery_id if self.bind_delivery_id else None
        ok, err_code, err_reason = verify_webhook_signature(
            self._secret,
            timestamp_header,
            signature_header,
            body,
            delivery_id=bound_did,
            now_s=now_s,
            max_skew_s=self.max_skew_s,
            max_payload_bytes=self.max_payload_bytes,
        )
        if not ok:
            status = 413 if err_code == "WEBHOOK_PAYLOAD_TOO_LARGE" else 401
            return WebhookProcessResult(False, status, err_code, err_reason, delivery_id=delivery_id)

        if self.killswitch_client is not None:
            eff_ks = dict(killswitch_scopes) if killswitch_scopes is not None else {}
            # Always merge mandatory bound scopes so callers cannot omit/override them
            eff_ks["global"] = "all"
            if operation is not None:
                t_val = getattr(operation, "tenant_id", None)
                tool_val = getattr(operation, "tool_name", None)
                if t_val:
                    eff_ks["tenant"] = str(t_val)
                if tool_val:
                    eff_ks["tool"] = str(tool_val)
            if identity is not None:
                p_val = getattr(identity, "principal_id", None)
                if p_val:
                    eff_ks["agent"] = str(p_val)
            ks_dec = self.killswitch_client.check(
                eff_ks,
                is_sensitive_or_mutating=True,
            )
            if not ks_dec.allowed:
                return WebhookProcessResult(False, 503, ks_dec.error_code, ks_dec.reason, delivery_id=delivery_id)

        try:
            body_text = body.decode("utf-8")
            try:
                from zeromcp_jcs import parse_json_strict
            except ImportError:
                from zeromcp.zeromcp_jcs import parse_json_strict
            payload = parse_json_strict(body_text)
        except Exception:
            return WebhookProcessResult(False, 400, "WEBHOOK_PAYLOAD_INVALID", "Invalid strict JSON payload", delivery_id=delivery_id)
        if not isinstance(payload, dict):
            return WebhookProcessResult(False, 400, "WEBHOOK_PAYLOAD_INVALID", "Payload must be a JSON object", delivery_id=delivery_id)

        # Require AuthoritativeEnforcer explicit ALLOW_LIVE before any dedupe/budget mutation
        if self.enforcer is not None:
            if operation is None or identity is None:
                return WebhookProcessResult(False, 403, "AUTH_REQUIRED", "operation and identity required", delivery_id=delivery_id)
            dec = self.enforcer.authorize(operation, identity)
            if not dec.allowed or str(getattr(dec.decision, "value", dec.decision)) != "ALLOW_LIVE":
                return WebhookProcessResult(False, 403, dec.error_code or "DEFAULT_DENY", "Operation denied by policy", delivery_id=delivery_id)

        # Validate budget policy strictly (fail closed if mandatory budgeting lacks ledger)
        if not self.allow_unbudgeted and self.budget_ledger is None:
            return WebhookProcessResult(False, 403, "BUDGET_REQUIRED", "BudgetLedgerV2 required when allow_unbudgeted=False", delivery_id=delivery_id)
        if self.budget_ledger is not None:
            try:
                self.budget_ledger.require_outermost_tx()
            except Exception:
                return WebhookProcessResult(False, 409, "BUDGET_NESTED_TX_FORBIDDEN", "Webhook dispatch cannot run inside outer transaction", delivery_id=delivery_id)
            if type(estimated_micro_usd) is not int or estimated_micro_usd < 0 or estimated_micro_usd > INT64_MAX:
                return WebhookProcessResult(False, 400, "BUDGET_INVALID_AMOUNT", "estimated_micro_usd must be exact non-negative i64", delivery_id=delivery_id)
            if not self.allow_unbudgeted and (not budget_scopes or estimated_micro_usd == 0):
                return WebhookProcessResult(False, 403, "BUDGET_REQUIRED", "Explicit budget_scopes and estimated_micro_usd > 0 required", delivery_id=delivery_id)

        payload_sha = hashlib.sha256(body).hexdigest()
        res = None
        if self.budget_ledger is not None and budget_scopes and estimated_micro_usd > 0 and self._conn is None:
            # Single atomic TX: delivery claim + budget reserve + mark_dispatched (zero split-TX window)
            try:
                with self.budget_ledger.atomic_tx() as tx:
                    now_ms = self.budget_ledger._now_ms()
                    if tx.is_postgres:
                        cur = tx.execute_raw(
                            f"INSERT INTO {self._t_deliveries} (delivery_id, payload_sha256, status, received_at_s) VALUES (?, ?, 'DISPATCHED', ?) ON CONFLICT (delivery_id) DO NOTHING",
                            (delivery_id, payload_sha, now_s),
                        )
                    else:
                        cur = tx.execute_raw(
                            f"INSERT OR IGNORE INTO {self._t_deliveries} (delivery_id, payload_sha256, status, received_at_s) VALUES (?, ?, 'DISPATCHED', ?)",
                            (delivery_id, payload_sha, now_s),
                        )
                    if cur.rowcount != 1:
                        return WebhookProcessResult(
                            False, 409, "WEBHOOK_REPLAYED", f"Duplicate delivery_id {delivery_id!r}", delivery_id=delivery_id
                        )
                    res = self.budget_ledger._reserve_in_tx(
                        tx, budget_scopes, estimated_micro_usd,
                        ttl_ms=self.budget_ledger._default_ttl_ms,
                        now_ms=now_ms,
                        idempotency_key=f"wh:{delivery_id}",
                    )
                    res = self.budget_ledger._mark_dispatched_in_tx(
                        tx, res.reservation_id,
                        audit_intent={"delivery_id": delivery_id, "payload_sha256": payload_sha},
                        now_ms=None,
                    )
            except Exception as exc:
                code = getattr(exc, "code", "BUDGET_EXCEEDED")
                return WebhookProcessResult(False, 429, code, "Budget reservation failed", delivery_id=delivery_id)
        else:
            if not self._claim_delivery(delivery_id, payload_sha, now_s):
                return WebhookProcessResult(
                    False, 409, "WEBHOOK_REPLAYED", f"Duplicate delivery_id {delivery_id!r}", delivery_id=delivery_id
                )
            if self.budget_ledger is not None and budget_scopes and estimated_micro_usd > 0:
                import uuid as _uuid
                try:
                    attempt_key = f"wh:{delivery_id}:{_uuid.uuid4().hex[:12]}"
                    res = self.budget_ledger.reserve(budget_scopes, estimated_micro_usd, idempotency_key=attempt_key)
                    res = self.budget_ledger.mark_dispatched(
                        res.reservation_id,
                        audit_intent={"delivery_id": delivery_id, "payload_sha256": payload_sha},
                    )
                except Exception as exc:
                    if res is not None:
                        try:
                            self.budget_ledger.release(res.reservation_id)
                        except Exception:
                            pass
                    self._release_delivery_claim(delivery_id)
                    code = getattr(exc, "code", "BUDGET_EXCEEDED")
                    return WebhookProcessResult(False, 429, code, "Budget reservation failed", delivery_id=delivery_id)

        try:
            handler_out = handler(payload)
        except Exception:
            try:
                self._mark_delivery_status(delivery_id, "UNKNOWN_OUTCOME")
            except Exception:
                pass
            if res is not None and self.budget_ledger is not None:
                try:
                    self.budget_ledger.mark_unknown_outcome(res.reservation_id, reason="webhook_handler_error")
                except Exception:
                    pass
            return WebhookProcessResult(False, 500, "WEBHOOK_HANDLER_ERROR", "Webhook handler failed", delivery_id=delivery_id)

        if res is not None and self.budget_ledger is not None:
            try:
                if actual_micro_usd_fn is not None:
                    raw_actual = actual_micro_usd_fn(handler_out)
                    if type(raw_actual) is not int or raw_actual < 0 or raw_actual > INT64_MAX:
                        raise ValueError("Invalid actual_micro_usd")
                    actual = raw_actual
                    self.budget_ledger.settle(res.reservation_id, actual)
                elif self.fixed_cost_handler or self.deployment_profile == "Solo/Local":
                    self.budget_ledger.settle(res.reservation_id, estimated_micro_usd)
                else:
                    # Variable-cost Enterprise handler with no actual_micro_usd_fn: preserve liability
                    self.budget_ledger.mark_unknown_outcome(res.reservation_id, reason="actual_cost_missing")
                    try:
                        self._mark_delivery_status(delivery_id, "UNKNOWN_OUTCOME")
                    except Exception:
                        pass
                    return WebhookProcessResult(
                        False, 202, "BUDGET_UNKNOWN_OUTCOME",
                        "Handler completed without authoritative actual cost; liability retained",
                        delivery_id=delivery_id, handler_result=handler_out,
                    )
            except Exception:
                try:
                    self._mark_delivery_status(delivery_id, "UNKNOWN_OUTCOME")
                except Exception:
                    pass
                try:
                    self.budget_ledger.mark_unknown_outcome(res.reservation_id, reason="settlement_failed")
                except Exception:
                    pass
                return WebhookProcessResult(False, 500, "BUDGET_SETTLEMENT_ERROR", "Post-dispatch settlement failed", delivery_id=delivery_id)

        try:
            self._mark_delivery_status(delivery_id, "COMPLETED")
        except Exception:
            pass
        return WebhookProcessResult(
            True, 200, None, "Webhook processed", delivery_id=delivery_id, handler_result=handler_out
        )


__all__ = [
    "WebhookProcessResult",
    "sign_webhook_payload",
    "verify_webhook_signature",
    "SignedWebhookWorker",
]
