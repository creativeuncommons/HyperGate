#!/usr/bin/env python3
"""
HyperGate v2.0 — Private Loopback/UDS Dual-Protocol Gateway
===========================================================
Implements ZeroStack v2.0 Gate G2 (`ADR-018` Decision 7):
- Private backend only: canonical numeric loopback (`127.0.0.1`/`::1` via `AF_INET6`)
  or permission-restricted Unix Domain Socket (`0o600` set BEFORE `server_activate`,
  exclusive `flock` lock file, `(st_dev, st_ino)` bind ownership checked in `stop()`,
  symlinked target/parent/non-root ancestors, group/world-writable parents, foreign owners,
  and live sockets rejected).
- Endpoint allowlist: `POST /v1/chat/completions`, `POST /v1/messages`, `GET /health`.
  Strictly parses `raw_requestline` (single-space delimiter, never falls back to `self.path`),
  rejects `self.headers.defects`, non-allowlisted endpoints BEFORE body reading, and
  enforces common ASCII framing checks across ALL methods (including GET).
- Concurrency semaphore acquired in `process_request()` BEFORE thread creation (covering
  header parsing and slow-client stalls), released in `finally` on thread exit.
- Strict nested allowlists for messages, roles, content blocks, `system` arrays, tool calls,
  tool schemas, and `response_format`; exact bool `stream`; rejects server tools, remote
  URL/file blocks, control chars in tool names, and unallowlisted `anthropic-beta` flags.
- Fail-closed `stream: true` rejection (`501 STREAMING_NOT_IMPLEMENTED`) until Gate G3 SSE
  transport integration wires `StructuredStreamUnmasker.process_event()` / `finalize()`.
- Unconditional unguessable internal vault trace isolation per dispatch + guaranteed
  `vault.purge` inside `finally` covering the full lifecycle (including early errors).
- Comprehensive `mask_provider_request` masking system, messages, `name`, `refusal`, `stop`,
  `stop_sequences`, `tool_result` lists, `tool_use.input`, `input_examples`, OpenAI
  `tool_calls[].function.arguments`, inline text `document` (`data`, `title`, `context`),
  `user`, tool descriptions, `response_format.json_schema`, and full recursive JSON Schema
  annotations (`$defs`, `definitions`, `patternProperties`, `prefixItems`, `enum`, `const`,
  `examples`, `default`, `title`, `description`, etc.); rejects PII in non-maskable JSON keys
  or numeric literals; preserves Anthropic `thinking`/`redacted_thinking` decoded values
  untouched (`ensure_ascii=False`).
- Unambiguous `egress_policy` enforcement (exact object/rule identity, never bypassed by
  ambiguous custom transport), post-first-byte errors strictly terminal (no failover),
  fresh `clock_ms()` per attempt, mandatory account binding (fail-closed on `None`/blank),
  optional per-route provider credential hook, HTTP `502` mapping for upstream/DNS errors,
  and runtime Unicode 15.0.0 version check at startup.

Zero third-party runtime dependencies: 100% Python standard library.
"""

from __future__ import annotations

import errno
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import socketserver
import stat
import threading
import unicodedata
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Tuple

_LOGGER = logging.getLogger("hypergate.gateway_v2")

try:
    from .egress_policy import EgressError, EgressPolicy, EgressPostFirstByteError, EgressRedirectError, PinnedEgressHTTPAdapter
    from .retention_policy import RetentionPolicy
except ImportError:
    from egress_policy import EgressError, EgressPolicy, EgressPostFirstByteError, EgressRedirectError, PinnedEgressHTTPAdapter
    from retention_policy import RetentionPolicy

try:
    from zeromcp_jcs import JCSValidationError, clone_strict_json, parse_json_strict  # Fail-closed: required
except ImportError:
    from zeromcp.zeromcp_jcs import JCSValidationError, clone_strict_json, parse_json_strict  # Fail-closed: required

try:
    from zeromcp_identity import IdentityContext, TokenValidator
except ImportError:
    try:
        from zeromcp.zeromcp_identity import IdentityContext, TokenValidator
    except ImportError:  # pragma: no cover
        IdentityContext = Any  # type: ignore[misc,assignment]
        TokenValidator = None  # type: ignore[misc,assignment]

from zeroleak import ZeroLeakInputLimitExceeded
try:
    from zeroleak_v2 import (
        StreamProtocolError,
        StreamToolJsonError,
        StructuredStreamUnmasker,
        TextDeltaUnmasker,
        ThreeRepMasker,
        UNICODE_VERSION_EXPECTED,
        UnmappableProvenanceError,
        _restore_json_values_iterative,
        build_shadow_segments,
    )
    try:
        from zeroleak_v2 import SUPPORTED_UNICODE_VERSIONS
    except ImportError:
        SUPPORTED_UNICODE_VERSIONS = frozenset({"13.0.0", "14.0.0", "15.0.0", "15.1.0"})
except ImportError:
    from zeroleak.zeroleak_v2 import (
        StreamProtocolError,
        StreamToolJsonError,
        StructuredStreamUnmasker,
        TextDeltaUnmasker,
        ThreeRepMasker,
        UNICODE_VERSION_EXPECTED,
        UnmappableProvenanceError,
        _restore_json_values_iterative,
        build_shadow_segments,
    )
    try:
        from zeroleak.zeroleak_v2 import SUPPORTED_UNICODE_VERSIONS
    except ImportError:
        SUPPORTED_UNICODE_VERSIONS = frozenset({"13.0.0", "14.0.0", "15.0.0", "15.1.0"})


DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_CONCURRENT = 64
DEFAULT_HANDLER_TIMEOUT_S = 10.0

_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,10}")
_RAW_REQUESTLINE_RE = re.compile(r"^([A-Z]+) ([^ \t\r\n]+) HTTP/1\.[01]\r?\n?$")

_ALLOWED_ENDPOINTS = {
    ("POST", "/v1/chat/completions"): "openai",
    ("POST", "/v1/responses"): "openai_responses",
    ("POST", "/v1/messages"): "anthropic",
    ("GET", "/health"): "health",
}
_AZURE_ENDPOINT_RE = re.compile(r"^/openai/deployments/[A-Za-z0-9._-]+/(chat/completions|responses)$")
_AZURE_API_VER_RE = re.compile(r"^api-version=[0-9]{4}-[0-9]{2}-[0-9]{2}(-[a-z]+)?$")
_BEDROCK_ENDPOINT_RE = re.compile(r"^/model/[A-Za-z0-9._:@/-]+/(converse|converse-stream)$")
_VERTEX_ENDPOINT_RE = re.compile(
    r"^/(v1beta1|v1)/projects/[A-Za-z0-9._-]+/locations/[A-Za-z0-9._-]+/"
    r"(endpoints/openapi/chat/completions|publishers/[A-Za-z0-9._-]+/models/[A-Za-z0-9._-]+:(generateContent|streamGenerateContent))$"
)


def _match_endpoint(method: str, raw_target: str) -> Optional[Tuple[str, str]]:
    """
    Strictly match `(method, raw_target)` against allowlisted paths and query strings.
    Returns `(protocol, path_without_query)` or `None`.
    """
    if not raw_target or "#" in raw_target or ".." in raw_target or "//" in raw_target:
        return None
    m_up = method.upper()
    if "?" in raw_target:
        path, query = raw_target.split("?", 1)
        if "?" in query:
            return None
        if m_up == "POST" and path == "/v1/messages" and query == "beta=true":
            return ("anthropic", path)
        if m_up == "POST" and _AZURE_ENDPOINT_RE.fullmatch(path) and _AZURE_API_VER_RE.fullmatch(query):
            return ("azure_openai", path)
        if m_up == "POST" and _VERTEX_ENDPOINT_RE.fullmatch(path) and query == "alt=sse":
            return ("vertex", path)
        return None
    direct = _ALLOWED_ENDPOINTS.get((m_up, raw_target))
    if direct is not None:
        return (direct, raw_target)
    if m_up == "POST" and _BEDROCK_ENDPOINT_RE.fullmatch(raw_target):
        return ("bedrock", raw_target)
    if m_up == "POST" and _VERTEX_ENDPOINT_RE.fullmatch(raw_target):
        return ("vertex", raw_target)
    return None

_OPENAI_ALLOWED_FIELDS = frozenset({
    "model", "messages", "tools", "tool_choice", "parallel_tool_calls",
    "temperature", "top_p", "n", "stream", "stream_options", "stop",
    "max_tokens", "max_completion_tokens", "presence_penalty",
    "frequency_penalty", "logit_bias", "seed", "response_format",
    "reasoning_effort", "user", "store",
})
_OPENAI_ROLES = frozenset({"system", "developer", "user", "assistant", "tool"})
_OPENAI_MSG_KEYS = frozenset({"role", "content", "name", "tool_calls", "tool_call_id", "refusal"})
_OPENAI_BLOCK_KEYS = frozenset({"type", "text"})
_OPENAI_TOOL_CALL_KEYS = frozenset({"id", "type", "function"})
_OPENAI_FN_KEYS = frozenset({"name", "arguments"})

_ANTHROPIC_ALLOWED_FIELDS = frozenset({
    "model", "messages", "system", "max_tokens", "tools", "tool_choice",
    "temperature", "top_p", "top_k", "stop_sequences", "stream", "thinking",
})
_ANTHROPIC_ROLES = frozenset({"user", "assistant"})
_ANTHROPIC_MSG_KEYS = frozenset({"role", "content"})
_ANTHROPIC_SERVER_FIELDS = frozenset({"mcp_servers", "container"})
_ANTHROPIC_TEXT_BLOCK_KEYS = frozenset({"type", "text", "cache_control"})
_ANTHROPIC_THINKING_KEYS = frozenset({"type", "thinking", "signature"})
_ANTHROPIC_REDACTED_THINKING_KEYS = frozenset({"type", "data"})
_ANTHROPIC_TOOL_USE_KEYS = frozenset({"type", "id", "name", "input", "cache_control"})
_ANTHROPIC_TOOL_RESULT_KEYS = frozenset({"type", "tool_use_id", "content", "is_error", "cache_control"})
_ANTHROPIC_DOCUMENT_KEYS = frozenset({"type", "source", "title", "context", "cache_control"})
_ANTHROPIC_DOC_SOURCE_KEYS = frozenset({"type", "media_type", "data"})
_ANTHROPIC_SYSTEM_BLOCK_KEYS = frozenset({"type", "text", "cache_control"})

_ALLOWED_OUTBOUND_HEADERS = frozenset({
    "content-type", "accept", "anthropic-version", "anthropic-beta", "x-request-id", "traceparent",
})
_FORBIDDEN_INBOUND_HEADERS = frozenset({"cookie", "proxy-authorization", "proxy-connection"})
_ALLOWED_RESPONSE_HEADER_PREFIXES = ("x-ratelimit-", "anthropic-ratelimit-")
_ALLOWED_RESPONSE_HEADERS = frozenset({"x-request-id", "request-id", "retry-after"})

_ALLOWED_AUTH_HEADERS = frozenset({
    "authorization", "x-api-key", "api-key",
    "x-amz-date", "x-amz-security-token", "x-amz-content-sha256", "x-amz-target",
})
_OPENAI_TOOL_KEYS = frozenset({"type", "function"})
_OPENAI_TOOL_DEF_FN_KEYS = frozenset({"name", "description", "parameters", "strict"})
_OPENAI_TC_FN_KEYS = frozenset({"name"})
_OPENAI_RF_SCHEMA_KEYS = frozenset({"name", "description", "schema", "strict"})
_OPENAI_STREAM_OPT_KEYS = frozenset({"include_usage"})
_ANTHROPIC_TOOL_KEYS = frozenset({"name", "type", "description", "input_schema", "input_examples", "cache_control"})
_ANTHROPIC_CACHE_CTRL_KEYS = frozenset({"type", "ttl"})
_ANTHROPIC_THINKING_OPT_KEYS = frozenset({"type", "budget_tokens"})

_EGRESS_502_CODES = frozenset({
    "EGRESS_DNS_ERROR", "EGRESS_INCOMPLETE_RESPONSE", "EGRESS_RESPONSE_TOO_LARGE",
    "EGRESS_POST_FIRST_BYTE", "EGRESS_POST_SEND_IO",
})


def _is_vertex_openapi_chat(protocol: str, norm_path: str) -> bool:
    return protocol == "vertex" and norm_path.endswith("/endpoints/openapi/chat/completions")


def _has_cc(s: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in s)


class GatewayValidationError(ValueError):
    """Raised when an inbound gateway request violates endpoint, field, header, or tool allowlists."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message


def _detach_dict(payload: Any) -> Dict[str, Any]:
    if type(payload) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Request body must be a JSON object")
    try:
        return clone_strict_json(payload)
    except (JCSValidationError, TypeError, ValueError) as exc:
        raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid request JSON structure: {exc}") from exc


def sanitize_inbound_headers(
    headers: Mapping[str, str],
    *,
    protocol: str,
    allowed_anthropic_betas: FrozenSet[str] = frozenset(),
) -> Tuple[Dict[str, str], List[str]]:
    """Allowlists safe outbound headers and returns `(safe_headers, accepted_beta_tokens)`."""
    out: Dict[str, str] = {}
    accepted_betas: List[str] = []
    for k, v in headers.items():
        if type(k) is not str or type(v) is not str or _has_cc(k) or _has_cc(v):
            raise GatewayValidationError(400, "HEADER_DENIED", "Invalid header name or value")
        kl = k.lower()
        if kl in _FORBIDDEN_INBOUND_HEADERS:
            continue
        if kl not in _ALLOWED_OUTBOUND_HEADERS:
            continue
        if kl == "anthropic-beta":
            if protocol != "anthropic":
                raise GatewayValidationError(403, "HEADER_DENIED", "anthropic-beta permitted only on Anthropic route")
            tokens = [t.strip() for t in v.split(",")]
            if not tokens or any(not t for t in tokens):
                raise GatewayValidationError(400, "HEADER_DENIED", "Malformed anthropic-beta header")
            disallowed = [t for t in tokens if t not in allowed_anthropic_betas]
            if disallowed:
                raise GatewayValidationError(
                    403, "SERVER_TOOL_DENIED", f"Unallowlisted anthropic-beta feature(s): {disallowed}"
                )
            accepted_betas.extend(tokens)
        out[kl] = v
    return out, accepted_betas


def _validate_anthropic_tool_choice(tc: Any) -> None:
    if type(tc) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool_choice must be an object")
    ttype = tc.get("type")
    if ttype in ("auto", "any", "none"):
        extra = set(tc.keys()) - {"type", "disable_parallel_tool_use"}
        if extra:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Unexpected tool_choice keys: {sorted(extra)}")
    elif ttype == "tool":
        extra = set(tc.keys()) - {"type", "name", "disable_parallel_tool_use"}
        if extra:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Unexpected tool_choice keys: {sorted(extra)}")
        name = tc.get("name")
        if type(name) is not str or not name.strip() or _has_cc(name):
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool_choice 'name' must be non-blank")
    else:
        raise GatewayValidationError(403, "SERVER_TOOL_DENIED", f"Disallowed Anthropic tool_choice type: {ttype!r}")
    if "disable_parallel_tool_use" in tc and type(tc["disable_parallel_tool_use"]) is not bool:
        raise GatewayValidationError(400, "REQUEST_INVALID", "disable_parallel_tool_use must be a real bool")


def _is_real_number(v: Any) -> bool:
    return type(v) is int or type(v) is float


def _validate_cache_control(cc: Any) -> None:
    if cc is None:
        return
    if type(cc) is not dict or set(cc.keys()) - _ANTHROPIC_CACHE_CTRL_KEYS:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed cache_control object")
    if cc.get("type") != "ephemeral":
        raise GatewayValidationError(400, "REQUEST_INVALID", "cache_control.type must be 'ephemeral'")
    if "ttl" in cc and type(cc["ttl"]) is not str:
        raise GatewayValidationError(400, "REQUEST_INVALID", "cache_control.ttl must be a str")


def _validate_openai_response_format(rf: Any) -> None:
    if rf is None:
        return
    if type(rf) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "response_format must be an object")
    rtype = rf.get("type")
    if rtype in ("text", "json_object"):
        if set(rf.keys()) != {"type"}:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Unexpected keys in response_format {rtype!r}")
    elif rtype == "json_schema":
        if set(rf.keys()) != {"type", "json_schema"}:
            raise GatewayValidationError(400, "REQUEST_INVALID", "response_format json_schema requires exact keys")
        js = rf.get("json_schema")
        if type(js) is not dict or set(js.keys()) - _OPENAI_RF_SCHEMA_KEYS:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed response_format.json_schema")
        name = js.get("name")
        if type(name) is not str or not name.strip() or _has_cc(name):
            raise GatewayValidationError(400, "REQUEST_INVALID", "response_format.json_schema.name invalid")
        if "description" in js and type(js["description"]) is not str:
            raise GatewayValidationError(400, "REQUEST_INVALID", "response_format.json_schema.description must be str")
        if "schema" in js and type(js["schema"]) is not dict:
            raise GatewayValidationError(400, "REQUEST_INVALID", "response_format.json_schema.schema must be object")
        if "strict" in js and type(js["strict"]) is not bool:
            raise GatewayValidationError(400, "REQUEST_INVALID", "response_format.json_schema.strict must be bool")
    else:
        raise GatewayValidationError(400, "REQUEST_INVALID", f"Unsupported response_format type: {rtype!r}")


def _validate_openai_messages_strict(messages: List[Any]) -> None:
    for msg in messages:
        if type(msg) is not dict:
            raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI message entry must be an object")
        extra = set(msg.keys()) - _OPENAI_MSG_KEYS
        if extra:
            if "function_call" in extra:
                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Legacy OpenAI function_call is disallowed")
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Unexpected OpenAI message key(s): {sorted(extra)}")
        role = msg.get("role")
        if type(role) is not str or role not in _OPENAI_ROLES:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid OpenAI message role: {role!r}")
        for sf in ("name", "refusal", "tool_call_id"):
            if sf in msg and msg[sf] is not None and type(msg[sf]) is not str:
                raise GatewayValidationError(400, "REQUEST_INVALID", f"OpenAI message '{sf}' must be a str")
        if "content" in msg and msg["content"] is not None:
            content = msg["content"]
            if type(content) is str:
                pass
            elif type(content) is list:
                for blk in content:
                    if type(blk) is not dict:
                        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI content block must be an object")
                    btype = blk.get("type")
                    if btype == "image_url" or "image_url" in blk:
                        raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Remote image_url fetching is disallowed")
                    if btype == "file" or "file_id" in blk:
                        raise GatewayValidationError(403, "REQUEST_FIELD_DENIED", "Stored file references are disallowed")
                    if btype != "text":
                        raise GatewayValidationError(400, "REQUEST_INVALID", f"Unsupported OpenAI content block: {btype!r}")
                    b_extra = set(blk.keys()) - _OPENAI_BLOCK_KEYS
                    if b_extra or type(blk.get("text")) is not str:
                        raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI text block")
            else:
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI message content must be str, list, or null")
        if "tool_calls" in msg and msg["tool_calls"] is not None:
            tcs = msg["tool_calls"]
            if type(tcs) is not list:
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI message tool_calls must be a list")
            for tc in tcs:
                if type(tc) is not dict or set(tc.keys()) - _OPENAI_TOOL_CALL_KEYS:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI tool_call entry")
                if tc.get("type") != "function":
                    raise GatewayValidationError(403, "SERVER_TOOL_DENIED", f"Disallowed OpenAI tool_call type: {tc.get('type')!r}")
                fn = tc.get("function")
                if type(fn) is not dict or set(fn.keys()) - _OPENAI_FN_KEYS:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI tool_call.function")
                if type(fn.get("name")) is not str or not fn["name"].strip() or _has_cc(fn["name"]):
                    raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool_call function.name invalid")
                if "arguments" not in fn or type(fn["arguments"]) is not str or not fn["arguments"].strip():
                    raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool_call function.arguments must be non-empty JSON object str")
                try:
                    _parsed_args = parse_json_strict(fn["arguments"])
                except (JCSValidationError, ValueError, TypeError) as exc:
                    raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid tool_call arguments JSON: {exc}") from exc
                if type(_parsed_args) is not dict:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool_call function.arguments must decode to JSON object")


def _validate_anthropic_system_strict(system: Any) -> None:
    if type(system) is str:
        return
    if type(system) is not list:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'system' must be a str or list")
    for blk in system:
        if type(blk) is not dict:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic system block must be an object")
        if blk.get("type") != "text" or type(blk.get("text")) is not str:
            raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Only text blocks permitted in Anthropic system")
        if set(blk.keys()) - _ANTHROPIC_SYSTEM_BLOCK_KEYS:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in Anthropic system block")


def _validate_anthropic_messages_strict(messages: List[Any]) -> None:
    for msg in messages:
        if type(msg) is not dict or set(msg.keys()) - _ANTHROPIC_MSG_KEYS:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic message entry")
        role = msg.get("role")
        if type(role) is not str or role not in _ANTHROPIC_ROLES:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid Anthropic message role: {role!r}")
        content = msg.get("content")
        if type(content) is str:
            continue
        if type(content) is not list:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic message content must be str or list")
        for blk in content:
            if type(blk) is not dict:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic content block must be an object")
            btype = blk.get("type")
            if btype == "text":
                if set(blk.keys()) - _ANTHROPIC_TEXT_BLOCK_KEYS or type(blk.get("text")) is not str:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic text block")
            elif btype == "thinking":
                if set(blk.keys()) - _ANTHROPIC_THINKING_KEYS or type(blk.get("thinking")) is not str:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic thinking block")
                if "signature" in blk and type(blk["signature"]) is not str:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic thinking signature must be str")
            elif btype == "redacted_thinking":
                if set(blk.keys()) - _ANTHROPIC_REDACTED_THINKING_KEYS or type(blk.get("data")) is not str:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic redacted_thinking block")
            elif btype == "tool_use":
                if set(blk.keys()) - _ANTHROPIC_TOOL_USE_KEYS:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in Anthropic tool_use block")
                if type(blk.get("id")) is not str or not blk["id"].strip() or _has_cc(blk["id"]) or type(blk.get("name")) is not str or not blk["name"].strip() or _has_cc(blk["name"]):
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic tool_use id/name")
                if "cache_control" in blk:
                    _validate_cache_control(blk["cache_control"])
                if type(blk.get("input")) is not dict:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool_use 'input' must be an object")
            elif btype == "tool_result":
                if set(blk.keys()) - _ANTHROPIC_TOOL_RESULT_KEYS or type(blk.get("tool_use_id")) is not str:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic tool_result block")
                rc = blk.get("content")
                if rc is None or type(rc) is str:
                    pass
                elif type(rc) is list:
                    for sub in rc:
                        if type(sub) is not dict or sub.get("type") != "text" or type(sub.get("text")) is not str:
                            raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Only text blocks permitted inside tool_result")
                        if set(sub.keys()) - _ANTHROPIC_TEXT_BLOCK_KEYS:
                            raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in tool_result text block")
                else:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool_result content must be str, list, or null")
            elif btype == "document":
                if set(blk.keys()) - _ANTHROPIC_DOCUMENT_KEYS:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in Anthropic document block")
                src = blk.get("source")
                if (
                    type(src) is not dict
                    or set(src.keys()) - _ANTHROPIC_DOC_SOURCE_KEYS
                    or src.get("type") != "text"
                    or type(src.get("data")) is not str
                ):
                    raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Only inline text document sources permitted")
                for mf in ("title", "context"):
                    if mf in blk and blk[mf] is not None and type(blk[mf]) is not str:
                        raise GatewayValidationError(400, "REQUEST_INVALID", f"Anthropic document '{mf}' must be str")
            else:
                raise GatewayValidationError(400, "REQUEST_INVALID", f"Unsupported Anthropic content block: {btype!r}")


def validate_openai_chat_request(
    payload: Dict[str, Any],
    *,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Validates OpenAI `POST /v1/chat/completions` and unconditionally injects `"store": false`."""
    body = _detach_dict(payload)
    unknown = sorted(set(body.keys()) - _OPENAI_ALLOWED_FIELDS)
    if unknown:
        raise GatewayValidationError(403, "REQUEST_FIELD_DENIED", f"Disallowed OpenAI request field(s): {unknown}")
    if "model" not in body or type(body["model"]) is not str or not body["model"].strip() or _has_cc(body["model"]):
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI request requires non-blank string 'model'")
    if "messages" not in body or type(body["messages"]) is not list or not body["messages"]:
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI request requires non-empty 'messages' list")
    if "stream" in body and type(body["stream"]) is not bool:
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'stream' must be a real bool")
    if "store" in body:
        if type(body["store"]) is not bool:
            raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'store' must be a real bool")
        if body["store"] is True:
            raise GatewayValidationError(403, "RETENTION_STORE_FORBIDDEN", "OpenAI store=true is strictly forbidden")
    body["store"] = False

    _validate_openai_messages_strict(body["messages"])

    # Validate scalar/nested types of allowlisted top-level OpenAI fields
    if "seed" in body and body["seed"] is not None and type(body["seed"]) is not int:
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'seed' must be an exact int")
    if "user" in body and body["user"] is not None and type(body["user"]) is not str:
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'user' must be a str")
    if "parallel_tool_calls" in body and type(body["parallel_tool_calls"]) is not bool:
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'parallel_tool_calls' must be a bool")
    if "stop" in body and body["stop"] is not None:
        if type(body["stop"]) is str:
            pass
        elif type(body["stop"]) is list and all(type(s) is str for s in body["stop"]):
            pass
        else:
            raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'stop' must be str or list of str")
    for nf in ("temperature", "top_p", "presence_penalty", "frequency_penalty"):
        if nf in body and body[nf] is not None and not _is_real_number(body[nf]):
            raise GatewayValidationError(400, "REQUEST_INVALID", f"OpenAI '{nf}' must be a number")
    for inf in ("n", "max_tokens", "max_completion_tokens"):
        if inf in body and body[inf] is not None and type(body[inf]) is not int:
            raise GatewayValidationError(400, "REQUEST_INVALID", f"OpenAI '{inf}' must be an exact int")
    if "n" in body and body["n"] is not None and (body["n"] < 1 or body["n"] > 16):
        raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'n' must be between 1 and 16")
    if "stream_options" in body and body["stream_options"] is not None:
        so = body["stream_options"]
        if type(so) is not dict or set(so.keys()) - _OPENAI_STREAM_OPT_KEYS:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI stream_options")
        if "include_usage" in so and type(so["include_usage"]) is not bool:
            raise GatewayValidationError(400, "REQUEST_INVALID", "stream_options.include_usage must be a bool")
    if "logit_bias" in body and body["logit_bias"] is not None:
        lb = body["logit_bias"]
        if type(lb) is not dict or not all(type(k) is str and _is_real_number(v) for k, v in lb.items()):
            raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI logit_bias")
    if "reasoning_effort" in body and body["reasoning_effort"] is not None and body["reasoning_effort"] not in ("low", "medium", "high", "minimal"):
        raise GatewayValidationError(400, "REQUEST_INVALID", "Invalid OpenAI reasoning_effort")
    if "response_format" in body:
        _validate_openai_response_format(body["response_format"])

    requested_features: List[str] = ["chat_completions"]
    if body.get("stream") is True:
        requested_features.append("streaming")

    if "tools" in body and body["tools"] is not None:
        tools = body["tools"]
        if type(tools) is not list:
            raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI 'tools' must be a list")
        for tool in tools:
            if type(tool) is not dict:
                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "OpenAI tool entry must be an object")
            if set(tool.keys()) - _OPENAI_TOOL_KEYS:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in OpenAI tool entry")
            if tool.get("type") != "function":
                raise GatewayValidationError(
                    403, "SERVER_TOOL_DENIED", f"Disallowed OpenAI provider/server-side tool type: {tool.get('type')!r}"
                )
            fn = tool.get("function")
            if type(fn) is not dict or set(fn.keys()) - _OPENAI_TOOL_DEF_FN_KEYS:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI tool.function definition")
            if type(fn.get("name")) is not str or not fn["name"].strip() or _has_cc(fn["name"]):
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI function tool requires valid function.name")
            if "description" in fn and type(fn["description"]) is not str:
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool.function.description must be str")
            if "parameters" in fn and type(fn["parameters"]) is not dict:
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool.function.parameters must be object")
            if "strict" in fn and type(fn["strict"]) is not bool:
                raise GatewayValidationError(400, "REQUEST_INVALID", "OpenAI tool.function.strict must be bool")
        requested_features.append("tools")

    if "tool_choice" in body and body["tool_choice"] is not None:
        tc = body["tool_choice"]
        if type(tc) is str:
            if tc not in ("none", "auto", "required"):
                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", f"Disallowed tool_choice: {tc!r}")
        elif type(tc) is dict:
            if set(tc.keys()) != {"type", "function"} or tc.get("type") != "function":
                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Only function tool_choice is permitted")
            tcf = tc.get("function")
            if (
                type(tcf) is not dict
                or set(tcf.keys()) != _OPENAI_TC_FN_KEYS
                or type(tcf.get("name")) is not str
                or not tcf["name"].strip()
                or _has_cc(tcf["name"])
            ):
                raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed OpenAI tool_choice.function")
        else:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Invalid tool_choice type")

    if headers is not None:
        sanitize_inbound_headers(headers, protocol="openai")
    return body, requested_features


def validate_anthropic_messages_request(
    payload: Dict[str, Any],
    *,
    headers: Optional[Mapping[str, str]] = None,
    allowed_anthropic_betas: FrozenSet[str] = frozenset(),
) -> Tuple[Dict[str, Any], List[str]]:
    """Validates Anthropic `POST /v1/messages` against strict nested field/tool/content/beta allowlists."""
    body = _detach_dict(payload)
    server_hits = sorted(set(body.keys()) & _ANTHROPIC_SERVER_FIELDS)
    if server_hits:
        raise GatewayValidationError(403, "SERVER_TOOL_DENIED", f"Disallowed Anthropic server field(s): {server_hits}")
    unknown = sorted(set(body.keys()) - _ANTHROPIC_ALLOWED_FIELDS)
    if unknown:
        raise GatewayValidationError(403, "REQUEST_FIELD_DENIED", f"Disallowed Anthropic request field(s): {unknown}")
    if "model" not in body or type(body["model"]) is not str or not body["model"].strip() or _has_cc(body["model"]):
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic request requires non-blank string 'model'")
    if "messages" not in body or type(body["messages"]) is not list or not body["messages"]:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic request requires non-empty 'messages' list")
    if "stream" in body and type(body["stream"]) is not bool:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'stream' must be a real bool")
    if "max_tokens" in body and (type(body["max_tokens"]) is not int or body["max_tokens"] < 1):
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'max_tokens' must be a positive exact int")

    if "system" in body and body["system"] is not None:
        _validate_anthropic_system_strict(body["system"])
    _validate_anthropic_messages_strict(body["messages"])

    if "stop_sequences" in body and body["stop_sequences"] is not None:
        if type(body["stop_sequences"]) is not list or not all(type(s) is str for s in body["stop_sequences"]):
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'stop_sequences' must be list of str")
    for nf in ("temperature", "top_p"):
        if nf in body and body[nf] is not None and not _is_real_number(body[nf]):
            raise GatewayValidationError(400, "REQUEST_INVALID", f"Anthropic '{nf}' must be a number")
    if "top_k" in body and body["top_k"] is not None and type(body["top_k"]) is not int:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'top_k' must be an exact int")
    if "thinking" in body and body["thinking"] is not None:
        th = body["thinking"]
        if type(th) is not dict or set(th.keys()) - _ANTHROPIC_THINKING_OPT_KEYS:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed Anthropic thinking config")
        if th.get("type") not in ("enabled", "disabled"):
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic thinking.type must be 'enabled' or 'disabled'")
        if "budget_tokens" in th and (type(th["budget_tokens"]) is not int or th["budget_tokens"] < 0):
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic thinking.budget_tokens must be non-negative int")

    requested_features: List[str] = ["messages"]
    if body.get("stream") is True:
        requested_features.append("streaming")
    if "thinking" in body and body["thinking"] is not None:
        requested_features.append("thinking")

    if "tools" in body and body["tools"] is not None:
        tools = body["tools"]
        if type(tools) is not list:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic 'tools' must be a list")
        for tool in tools:
            if type(tool) is not dict:
                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Anthropic tool entry must be an object")
            if set(tool.keys()) - _ANTHROPIC_TOOL_KEYS:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in Anthropic tool definition")
            ttype = tool.get("type")
            if ttype is not None and ttype != "custom":
                raise GatewayValidationError(
                    403, "SERVER_TOOL_DENIED", f"Disallowed Anthropic provider/server-side tool type: {ttype!r}"
                )
            if type(tool.get("name")) is not str or not tool["name"].strip() or _has_cc(tool["name"]):
                raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool requires valid name")
            if "description" in tool and type(tool["description"]) is not str:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool.description must be str")
            if "input_schema" in tool and type(tool["input_schema"]) is not dict:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool.input_schema must be object")
            if "input_examples" in tool and type(tool["input_examples"]) is not list:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool.input_examples must be list")
            if "cache_control" in tool:
                _validate_cache_control(tool["cache_control"])
        requested_features.append("tools")

    if "tool_choice" in body and body["tool_choice"] is not None:
        _validate_anthropic_tool_choice(body["tool_choice"])

    if headers is not None:
        _hdrs, betas = sanitize_inbound_headers(
            headers, protocol="anthropic", allowed_anthropic_betas=allowed_anthropic_betas
        )
        for b in betas:
            requested_features.append(f"beta:{b}")
    return body, requested_features


def _check_non_maskable_pii(text: str, masker: ThreeRepMasker) -> None:
    if masker.engine.scan_entities(text):
        raise GatewayValidationError(400, "REQUEST_INVALID", "PII detected in non-maskable JSON key, identifier, or numeric literal")
    try:
        shadow = build_shadow_segments(text).detection_shadow
    except (UnmappableProvenanceError, ZeroLeakInputLimitExceeded):
        raise GatewayValidationError(400, "REQUEST_INVALID", "Unmappable non-maskable identifier or key")
    if shadow != text and masker.engine.scan_entities(shadow):
        raise GatewayValidationError(400, "REQUEST_INVALID", "PII detected in NFKC/Cf shadow of non-maskable key or identifier")


def _mask_json_strings_iterative(val: Any, mask_str: Callable[[str], str], masker: ThreeRepMasker) -> Any:
    t = type(val)
    if t is str:
        return mask_str(val)
    if val is None or t is bool:
        return val
    if t is int or t is float:
        _check_non_maskable_pii(str(val), masker)
        return val
    if t is list:
        return [_mask_json_strings_iterative(item, mask_str, masker) for item in val]
    if t is dict:
        out: Dict[str, Any] = {}
        for k, v in val.items():
            if type(k) is str:
                _check_non_maskable_pii(k, masker)
            out[k] = _mask_json_strings_iterative(v, mask_str, masker)
        return out
    return val


_SCHEMA_MAP_KEYWORDS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies")
_SCHEMA_SINGLE_KEYWORDS = (
    "additionalProperties", "unevaluatedProperties", "unevaluatedItems",
    "additionalItems", "contentSchema", "contains", "propertyNames", "not", "if", "then", "else",
)
_SCHEMA_LIST_KEYWORDS = ("anyOf", "oneOf", "allOf", "prefixItems")
_SCHEMA_STRUCTURAL_KEYS = frozenset({"pattern", "$ref", "required", "format", "type", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "uniqueItems"})


def _scan_structural_value(v: Any, masker: ThreeRepMasker) -> None:
    t = type(v)
    if t is str:
        _check_non_maskable_pii(v, masker)
    elif t is int or t is float:
        _check_non_maskable_pii(str(v), masker)
    elif t is list:
        for x in v:
            _scan_structural_value(x, masker)


def _mask_schema_annotations(schema: Any, mask_str: Callable[[str], str], masker: ThreeRepMasker) -> Any:
    """Fail-closed recursive JSON Schema masker checking ALL keys (incl. map keys) via NFKC/Cf shadow."""
    t = type(schema)
    if t is dict:
        out: Dict[str, Any] = {}
        for k, v in schema.items():
            if type(k) is str:
                _check_non_maskable_pii(k, masker)
            if k in ("description", "title", "$comment") and type(v) is str:
                out[k] = mask_str(v)
            elif k in ("default", "const", "example"):
                out[k] = _mask_json_strings_iterative(v, mask_str, masker)
            elif k in ("examples", "enum") and type(v) is list:
                out[k] = _mask_json_strings_iterative(v, mask_str, masker)
            elif k == "items":
                if type(v) is dict:
                    out[k] = _mask_schema_annotations(v, mask_str, masker)
                elif type(v) is list:
                    out[k] = [_mask_schema_annotations(sub, mask_str, masker) for sub in v]
                else:
                    _scan_structural_value(v, masker)
                    out[k] = v
            elif k in _SCHEMA_MAP_KEYWORDS and type(v) is dict:
                new_m: Dict[str, Any] = {}
                for pk, pv in v.items():
                    if type(pk) is str:
                        _check_non_maskable_pii(pk, masker)
                    if type(pv) is dict:
                        new_m[pk] = _mask_schema_annotations(pv, mask_str, masker)
                    else:
                        new_m[pk] = _mask_json_strings_iterative(pv, mask_str, masker)
                out[k] = new_m
            elif k in _SCHEMA_SINGLE_KEYWORDS and type(v) is dict:
                out[k] = _mask_schema_annotations(v, mask_str, masker)
            elif k in _SCHEMA_LIST_KEYWORDS and type(v) is list:
                out[k] = [_mask_schema_annotations(sub, mask_str, masker) for sub in v]
            elif k in _SCHEMA_STRUCTURAL_KEYS:
                _scan_structural_value(v, masker)
                out[k] = v
            else:
                # Fail-closed fallback: mask any unknown annotation string/container instead of copying verbatim
                out[k] = _mask_json_strings_iterative(v, mask_str, masker)
        return out
    if t is list:
        return [_mask_schema_annotations(item, mask_str, masker) for item in schema]
    return schema


_OPENAI_RESPONSES_ALLOWED_FIELDS = frozenset({
    "model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls",
    "temperature", "top_p", "max_output_tokens", "stream", "store", "metadata",
    "text", "reasoning", "truncation", "user", "include", "service_tier",
    "top_logprobs", "safety_identifier", "prompt_cache_key",
})
_OPENAI_RESPONSES_TOOL_ALLOWED_KEYS = frozenset({
    "type", "name", "description", "parameters", "strict", "function",
})
_BEDROCK_ALLOWED_FIELDS = frozenset({
    "messages", "system", "inferenceConfig", "toolConfig", "guardrailConfig",
    "additionalModelRequestFields", "additionalModelResponseFieldPaths",
    "promptVariables", "requestMetadata", "performanceConfig", "stream",
})
_VERTEX_ALLOWED_FIELDS = frozenset({
    "contents", "systemInstruction", "system_instruction", "tools", "toolConfig",
    "tool_config", "safetySettings", "safety_settings", "generationConfig",
    "generation_config", "labels", "model", "stream",
})
_VERTEX_FORBIDDEN_HOSTED_TOOLS = frozenset({
    "googleSearchRetrieval", "google_search_retrieval", "googleSearch", "google_search",
    "codeExecution", "code_execution", "urlContext", "url_context",
    "enterpriseWebSearch", "enterprise_web_search",
})
_CLOUD_NON_MASKABLE_SCALAR_KEYS = frozenset({
    "model", "stream", "store", "temperature", "top_p", "top_k", "n",
    "max_tokens", "max_completion_tokens", "max_output_tokens", "seed",
    "truncation", "service_tier", "top_logprobs",
})
_CLOUD_STRUCTURAL_STR_KEYS = frozenset({
    "role", "type", "name", "mimeType", "mime_type", "tool_call_id", "toolUseId", "call_id", "id",
})


def _mask_cloud_value(
    val: Any,
    mask_str: Callable[[str], str],
    masker: ThreeRepMasker,
    *,
    parent_key: Optional[str] = None,
) -> Any:
    """Fail-closed recursive masker for Responses, Azure, Bedrock, and Vertex payloads."""
    t = type(val)
    if t is str:
        return mask_str(val)
    if val is None or t is bool:
        return val
    if t is int or t is float:
        _check_non_maskable_pii(str(val), masker)
        return val
    if t is list:
        return [_mask_cloud_value(item, mask_str, masker, parent_key=parent_key) for item in val]
    if t is dict:
        out: Dict[str, Any] = {}
        for k, v in val.items():
            if type(k) is str:
                _check_non_maskable_pii(k, masker)
            if k in _CLOUD_STRUCTURAL_STR_KEYS and type(v) is str:
                _check_non_maskable_pii(v, masker)
                out[k] = v
            elif k == "arguments" and type(v) is str:
                try:
                    parsed = json.loads(v)
                except Exception:
                    parsed = None
                if type(parsed) in (dict, list):
                    masked_args = _mask_json_strings_iterative(parsed, mask_str, masker)
                    out[k] = json.dumps(masked_args, ensure_ascii=False, separators=(",", ":"))
                else:
                    out[k] = mask_str(v)
            else:
                out[k] = _mask_cloud_value(v, mask_str, masker, parent_key=k if type(k) is str else None)
        return out
    return val


def validate_openai_responses_request(payload: Any) -> Tuple[Dict[str, Any], FrozenSet[str]]:
    """Strict Zero-Data-Retention / SSRF validation for `/v1/responses` payloads."""
    if type(payload) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "Responses payload must be a dict")
    if payload.get("store") is True:
        raise GatewayValidationError(
            403,
            "RETENTION_STORE_FORBIDDEN",
            "openai_responses requests must not set store=true under Zero-Data-Retention",
        )
    for stateful_key in ("previous_response_id", "conversation", "prompt"):
        if payload.get(stateful_key) is not None and payload.get(stateful_key) != "":
            raise GatewayValidationError(
                403,
                "RETENTION_STATEFUL_FORBIDDEN",
                f"openai_responses requests must not set {stateful_key} under Zero-Data-Retention",
            )
    if payload.get("background") is True:
        raise GatewayValidationError(
            403,
            "RETENTION_BACKGROUND_FORBIDDEN",
            "openai_responses requests must not set background=true under Zero-Data-Retention",
        )
    unknown = sorted(set(payload.keys()) - _OPENAI_RESPONSES_ALLOWED_FIELDS)
    if unknown:
        raise GatewayValidationError(
            403,
            "REQUEST_FIELD_DENIED",
            f"Disallowed openai_responses request field(s): {unknown}",
        )
    if "max_output_tokens" in payload and payload["max_output_tokens"] is not None:
        if type(payload["max_output_tokens"]) is not int or payload["max_output_tokens"] < 1:
            raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses 'max_output_tokens' must be a positive exact int")
    tools = payload.get("tools")
    if tools is not None:
        if type(tools) is not list:
            raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses 'tools' must be a list")
        for tool in tools:
            if type(tool) is not dict:
                raise GatewayValidationError(403, "SERVER_SIDE_TOOL_FORBIDDEN", "openai_responses tool entry must be an object")
            if set(tool.keys()) - _OPENAI_RESPONSES_TOOL_ALLOWED_KEYS:
                raise GatewayValidationError(400, "REQUEST_INVALID", "Unexpected key in openai_responses tool entry")
            tt = str(tool.get("type") or "").strip().lower()
            if tt != "function":
                raise GatewayValidationError(
                    403,
                    "SERVER_SIDE_TOOL_FORBIDDEN",
                    f"Only 'function' tools are permitted on Zero-Data-Retention Responses routes (got {tt!r})",
                )
            if "function" in tool:
                if set(tool.keys()) & {"name", "description", "parameters", "strict"}:
                    raise GatewayValidationError(
                        400,
                        "REQUEST_INVALID",
                        "openai_responses tool must not mix 'function' with top-level function fields",
                    )
                fn_obj = tool["function"]
                if type(fn_obj) is not dict or set(fn_obj.keys()) - _OPENAI_TOOL_DEF_FN_KEYS:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Malformed openai_responses tool.function definition")
            else:
                fn_obj = tool
            tname = fn_obj.get("name")
            if type(tname) is not str or not tname.strip() or _has_cc(tname):
                raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses function tool requires non-blank string 'name'")
            if "description" in fn_obj and type(fn_obj["description"]) is not str:
                raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses tool 'description' must be str")
            if "parameters" in fn_obj and type(fn_obj["parameters"]) is not dict:
                raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses tool 'parameters' must be object")
            if "strict" in fn_obj and type(fn_obj["strict"]) is not bool:
                raise GatewayValidationError(400, "REQUEST_INVALID", "openai_responses tool 'strict' must be bool")

    tc = payload.get("tool_choice")
    if tc is not None:
        if type(tc) is str:
            if tc not in ("auto", "none", "required"):
                raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid tool_choice string: {tc!r}")
        elif type(tc) is dict:
            tct = str(tc.get("type") or "").strip().lower()
            if tct != "function":
                raise GatewayValidationError(
                    403,
                    "SERVER_SIDE_TOOL_FORBIDDEN",
                    f"Only 'function' tool_choice is permitted on Responses routes (got {tct!r})",
                )
        else:
            raise GatewayValidationError(400, "REQUEST_INVALID", "tool_choice must be str or object")

    def _scan_refs(obj: Any) -> None:
        if isinstance(obj, dict):
            if obj.get("file_id") is not None and obj.get("file_id") != "":
                raise GatewayValidationError(403, "REMOTE_FILE_FORBIDDEN", "file_id references are forbidden under ZDR")
            if obj.get("file_data") is not None and obj.get("file_data") != "":
                raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", "Opaque base64 file_data blobs are forbidden under ZeroLeak PII policy")
            if obj.get("input_audio") is not None:
                raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", "Opaque input_audio media payloads are forbidden under ZeroLeak PII policy")
            for k in ("image_url", "file_url", "audio_url"):
                v = obj.get(k)
                if v is not None and v != "":
                    url_val = v.get("url") if isinstance(v, dict) else v
                    if isinstance(url_val, str) and "".join(ch for ch in url_val if ch not in " \t\r\n").lower().startswith("data:"):
                        raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", f"Opaque data: URI in {k} forbidden under ZeroLeak PII policy")
                    raise GatewayValidationError(403, "REMOTE_URL_FORBIDDEN", f"Remote or inline {k} references are forbidden under SSRF/ZDR policy")
            otype = str(obj.get("type") or "").strip().lower()
            if otype in ("input_image", "input_file", "input_audio", "image_url", "audio", "image"):
                raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", f"Opaque media block type {otype!r} is forbidden under ZeroLeak PII/SSRF policy")
            for val in obj.values():
                _scan_refs(val)
        elif isinstance(obj, list):
            for item in obj:
                _scan_refs(item)

    _scan_refs(payload)
    out = _detach_dict(payload)
    out["store"] = False
    feats = {"responses"}
    if payload.get("stream") is True:
        feats.add("streaming")
    if isinstance(tools, list) and tools:
        feats.add("tools")
    return out, frozenset(feats)


def validate_bedrock_converse_request(payload: Any, norm_path: str) -> Tuple[Dict[str, Any], FrozenSet[str]]:
    """Strict allowlist & remote-URI guard for AWS Bedrock Converse routes."""
    if type(payload) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "bedrock payload must be a dict")
    unknown = sorted(set(payload.keys()) - _BEDROCK_ALLOWED_FIELDS)
    if unknown:
        raise GatewayValidationError(
            403,
            "REQUEST_FIELD_DENIED",
            f"Disallowed bedrock request field(s): {unknown}",
        )

    tc_obj = payload.get("toolConfig")
    if tc_obj is not None:
        if type(tc_obj) is not dict:
            raise GatewayValidationError(400, "REQUEST_INVALID", "bedrock 'toolConfig' must be an object")
        b_tools = tc_obj.get("tools")
        if b_tools is not None:
            if type(b_tools) is not list:
                raise GatewayValidationError(400, "REQUEST_INVALID", "bedrock 'toolConfig.tools' must be a list")
            for bt in b_tools:
                if type(bt) is not dict or not bt or set(bt.keys()) - {"toolSpec", "cachePoint"}:
                    raise GatewayValidationError(
                        403,
                        "SERVER_SIDE_TOOL_FORBIDDEN",
                        "Only 'toolSpec' (and 'cachePoint') entries are permitted in Bedrock toolConfig.tools",
                    )
                if "toolSpec" in bt:
                    ts = bt["toolSpec"]
                    if type(ts) is not dict or type(ts.get("name")) is not str or not ts["name"].strip() or _has_cc(ts["name"]):
                        raise GatewayValidationError(400, "REQUEST_INVALID", "Bedrock toolSpec requires non-blank string 'name'")

    def _scan_bedrock(obj: Any) -> None:
        if isinstance(obj, dict):
            if "systemTool" in obj and obj["systemTool"] is not None:
                raise GatewayValidationError(403, "SERVER_SIDE_TOOL_FORBIDDEN", "Bedrock hosted systemTool entries are forbidden")
            if "s3Location" in obj and obj["s3Location"] is not None:
                raise GatewayValidationError(403, "REMOTE_URL_FORBIDDEN", "Bedrock s3Location references are forbidden under ZDR/SSRF policy")
            for mk in ("image", "video", "audio"):
                if mk in obj and obj[mk] is not None:
                    raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", f"Opaque Bedrock {mk!r} media blocks are forbidden under ZeroLeak PII policy")
            src = obj.get("source")
            if isinstance(src, dict) and src.get("bytes") is not None:
                raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", "Opaque Bedrock source.bytes media blobs are forbidden under ZeroLeak PII policy")
            for val in obj.values():
                _scan_bedrock(val)
        elif isinstance(obj, list):
            for item in obj:
                _scan_bedrock(item)

    _scan_bedrock(payload)
    is_stream = payload.get("stream") is True or norm_path.endswith("/converse-stream")
    feats = {"bedrock"} | ({"streaming"} if is_stream else set()) | ({"tools"} if payload.get("toolConfig") else set())
    return _detach_dict(payload), frozenset(feats)


_VERTEX_ALLOWED_TOOL_KEYS = frozenset({"functionDeclarations", "function_declarations"})
_VERTEX_ALLOWED_TOOL_CONFIG_KEYS = frozenset({"functionCallingConfig", "function_calling_config"})


def validate_vertex_request(
    payload: Any,
    norm_path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Any], FrozenSet[str]]:
    """Strict ZDR, SSRF, hosted-tool & allowlist validation for Vertex AI routes."""
    if type(payload) is not dict:
        raise GatewayValidationError(400, "REQUEST_INVALID", "vertex payload must be a dict")
    if norm_path.endswith("/endpoints/openapi/chat/completions"):
        if payload.get("store") is True:
            raise GatewayValidationError(
                403,
                "RETENTION_STORE_FORBIDDEN",
                "vertex OpenAPI chat completions requests must not set store=true under Zero-Data-Retention",
            )
        validated_body, base_feats = validate_openai_chat_request(payload, headers=headers)
        validated_body["store"] = False
        return validated_body, frozenset((set(base_feats) - {"chat_completions"}) | {"vertex"})

    for cached_key in ("cachedContent", "cached_content"):
        if payload.get(cached_key) is not None and payload.get(cached_key) != "":
            raise GatewayValidationError(
                403,
                "RETENTION_STATEFUL_FORBIDDEN",
                f"vertex requests must not set {cached_key} under Zero-Data-Retention",
            )
    unknown = sorted(set(payload.keys()) - _VERTEX_ALLOWED_FIELDS)
    if unknown:
        raise GatewayValidationError(
            403,
            "REQUEST_FIELD_DENIED",
            f"Disallowed vertex request field(s): {unknown}",
        )
    for camel_k, snake_k in (
        ("generationConfig", "generation_config"),
        ("toolConfig", "tool_config"),
        ("safetySettings", "safety_settings"),
        ("systemInstruction", "system_instruction"),
    ):
        if camel_k in payload and snake_k in payload:
            raise GatewayValidationError(
                400,
                "REQUEST_INVALID",
                f"Vertex request must not mix camelCase {camel_k!r} and snake_case {snake_k!r}",
            )
    for gc_key in ("generationConfig", "generation_config"):
        gcfg = payload.get(gc_key)
        if isinstance(gcfg, dict):
            if "candidateCount" in gcfg and "candidate_count" in gcfg:
                raise GatewayValidationError(
                    400,
                    "REQUEST_INVALID",
                    f"Vertex {gc_key} must not mix 'candidateCount' and 'candidate_count'",
                )
            for c_key in ("candidateCount", "candidate_count"):
                if c_key in gcfg and gcfg[c_key] is not None:
                    c_raw = gcfg[c_key]
                    if type(c_raw) is bool:
                        raise GatewayValidationError(400, "REQUEST_INVALID", f"Vertex {gc_key}.{c_key} must be an integer between 1 and 16")
                    if type(c_raw) is int:
                        c_val = c_raw
                    elif type(c_raw) is str and c_raw.isascii() and c_raw.isdigit():
                        c_val = int(c_raw)
                    else:
                        raise GatewayValidationError(400, "REQUEST_INVALID", f"Vertex {gc_key}.{c_key} must be an integer between 1 and 16")
                    if c_val < 1 or c_val > 16:
                        raise GatewayValidationError(400, "REQUEST_INVALID", f"Vertex {gc_key}.{c_key} must be between 1 and 16")

    tools = payload.get("tools")
    if tools is not None:
        if type(tools) is not list:
            raise GatewayValidationError(400, "REQUEST_INVALID", "vertex 'tools' must be a list")
        for tool in tools:
            if type(tool) is not dict:
                raise GatewayValidationError(403, "SERVER_SIDE_TOOL_FORBIDDEN", "vertex tool entry must be an object")
            bad_tkeys = sorted(set(tool.keys()) - _VERTEX_ALLOWED_TOOL_KEYS)
            if bad_tkeys:
                raise GatewayValidationError(
                    403,
                    "SERVER_SIDE_TOOL_FORBIDDEN",
                    f"Disallowed Vertex hosted/server-side tool key(s): {bad_tkeys}",
                )
            if "functionDeclarations" in tool and "function_declarations" in tool:
                raise GatewayValidationError(
                    400,
                    "REQUEST_INVALID",
                    "Vertex tool entry must not mix camelCase 'functionDeclarations' and snake_case 'function_declarations'",
                )

    for tc_key in ("toolConfig", "tool_config"):
        tcfg = payload.get(tc_key)
        if tcfg is not None:
            if type(tcfg) is not dict:
                raise GatewayValidationError(400, "REQUEST_INVALID", f"vertex '{tc_key}' must be an object")
            bad_ckeys = sorted(set(tcfg.keys()) - _VERTEX_ALLOWED_TOOL_CONFIG_KEYS)
            if bad_ckeys:
                raise GatewayValidationError(
                    403,
                    "SERVER_SIDE_TOOL_FORBIDDEN",
                    f"Disallowed Vertex {tc_key} key(s): {bad_ckeys}",
                )

    def _scan_vertex(obj: Any) -> None:
        if isinstance(obj, dict):
            for fd_key in ("fileData", "file_data"):
                if fd_key in obj and obj[fd_key] is not None:
                    raise GatewayValidationError(403, "REMOTE_URL_FORBIDDEN", f"Vertex {fd_key} references are forbidden under ZDR/SSRF policy")
            for id_key in ("inlineData", "inline_data"):
                if id_key in obj and obj[id_key] is not None:
                    raise GatewayValidationError(403, "RAW_MEDIA_FORBIDDEN", f"Opaque Vertex {id_key} base64 blobs are forbidden under ZeroLeak PII policy")
            for val in obj.values():
                _scan_vertex(val)
        elif isinstance(obj, list):
            for item in obj:
                _scan_vertex(item)

    _scan_vertex(payload)
    is_stream = payload.get("stream") is True or norm_path.endswith(":streamGenerateContent")
    has_tools = bool(payload.get("tools") or payload.get("toolConfig") or payload.get("tool_config"))
    feats = {"vertex"} | ({"streaming"} if is_stream else set()) | ({"tools"} if has_tools else set())
    return _detach_dict(payload), frozenset(feats)


def _invoke_route_selector(
    route_selector: Callable[..., str],
    protocol: str,
    body: Dict[str, Any],
    norm_path: str,
) -> str:
    """Calls 3-arg route_selector(protocol, body, norm_path) with 2-arg fallback for custom callers."""
    try:
        return route_selector(protocol, body, norm_path)
    except TypeError:
        return route_selector(protocol, body)


def mask_provider_request(
    body: Dict[str, Any],
    protocol: str,
    masker: Optional[ThreeRepMasker],
    trace_id: str,
) -> Dict[str, Any]:
    """Masks ALL PII-bearing fields (`escape_all_tokens=True`) while keeping Anthropic thinking values untouched."""
    if masker is None:
        return body
    out = _detach_dict(body)

    def _mask_str(s: str) -> str:
        try:
            return masker.mask(s, trace_id, escape_all_tokens=True).redacted_transport
        except ZeroLeakInputLimitExceeded as exc:
            raise GatewayValidationError(413, "REQUEST_TOO_LARGE", str(exc)) from exc
        except UnmappableProvenanceError as exc:
            raise GatewayValidationError(400, "MASKING_FAILED", str(exc)) from exc

    if protocol in ("openai_responses", "azure_openai", "bedrock", "vertex"):
        masked_out: Dict[str, Any] = {}
        for k, val in out.items():
            if type(k) is str:
                _check_non_maskable_pii(k, masker)
            if k in _CLOUD_NON_MASKABLE_SCALAR_KEYS and (val is None or type(val) in (bool, int, float, str)):
                if type(val) is str:
                    _check_non_maskable_pii(val, masker)
                elif type(val) in (int, float):
                    _check_non_maskable_pii(str(val), masker)
                masked_out[k] = val
            else:
                masked_out[k] = _mask_cloud_value(val, _mask_str, masker, parent_key=k if type(k) is str else None)
        return masked_out

    if protocol == "openai":
        if type(out.get("user")) is str:
            out["user"] = _mask_str(out["user"])
        if type(out.get("stop")) is str:
            out["stop"] = _mask_str(out["stop"])
        elif type(out.get("stop")) is list:
            out["stop"] = [_mask_str(s) if type(s) is str else s for s in out["stop"]]
        if type(out.get("response_format")) is dict:
            nrf = dict(out["response_format"])
            if type(nrf.get("json_schema")) is dict:
                njs = dict(nrf["json_schema"])
                if type(njs.get("description")) is str:
                    njs["description"] = _mask_str(njs["description"])
                if type(njs.get("schema")) is dict:
                    njs["schema"] = _mask_schema_annotations(njs["schema"], _mask_str, masker)
                nrf["json_schema"] = njs
            out["response_format"] = nrf
        if type(out.get("tools")) is list:
            new_tools = []
            for tool in out["tools"]:
                if type(tool) is dict and type(tool.get("function")) is dict:
                    nt = dict(tool)
                    nfn = dict(tool["function"])
                    if type(nfn.get("description")) is str:
                        nfn["description"] = _mask_str(nfn["description"])
                    if type(nfn.get("parameters")) is dict:
                        nfn["parameters"] = _mask_schema_annotations(nfn["parameters"], _mask_str, masker)
                    nt["function"] = nfn
                    new_tools.append(nt)
                else:
                    new_tools.append(tool)
            out["tools"] = new_tools

    if protocol == "anthropic":
        if type(out.get("stop_sequences")) is list:
            out["stop_sequences"] = [_mask_str(s) if type(s) is str else s for s in out["stop_sequences"]]
        if type(out.get("system")) is str:
            out["system"] = _mask_str(out["system"])
        elif type(out.get("system")) is list:
            new_sys = []
            for blk in out["system"]:
                if type(blk) is dict and blk.get("type") == "text" and type(blk.get("text")) is str:
                    nb = dict(blk)
                    nb["text"] = _mask_str(blk["text"])
                    new_sys.append(nb)
                else:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Unsupported Anthropic system block")
            out["system"] = new_sys
        if type(out.get("tools")) is list:
            new_tools = []
            for tool in out["tools"]:
                if type(tool) is dict:
                    nt = dict(tool)
                    if type(nt.get("description")) is str:
                        nt["description"] = _mask_str(nt["description"])
                    if type(nt.get("input_schema")) is dict:
                        nt["input_schema"] = _mask_schema_annotations(nt["input_schema"], _mask_str, masker)
                    if type(nt.get("input_examples")) is list:
                        nt["input_examples"] = _mask_json_strings_iterative(nt["input_examples"], _mask_str, masker)
                    new_tools.append(nt)
                else:
                    new_tools.append(tool)
            out["tools"] = new_tools

    new_msgs = []
    for msg in out.get("messages", []):
        if type(msg) is not dict:
            raise GatewayValidationError(400, "REQUEST_INVALID", "Message entry must be an object")
        nm = dict(msg)
        if protocol == "openai":
            if type(msg.get("name")) is str:
                nm["name"] = _mask_str(msg["name"])
            if type(msg.get("refusal")) is str:
                nm["refusal"] = _mask_str(msg["refusal"])
            if type(msg.get("tool_calls")) is list:
                new_tcs = []
                for tc in msg["tool_calls"]:
                    if type(tc) is dict and type(tc.get("function")) is dict:
                        ntc = dict(tc)
                        nfn = dict(tc["function"])
                        args = nfn.get("arguments")
                        if type(args) is str and args.strip():
                            try:
                                parsed_args = parse_json_strict(args)
                            except (JCSValidationError, ValueError, TypeError) as exc:
                                raise GatewayValidationError(400, "REQUEST_INVALID", f"Invalid tool_call arguments JSON: {exc}") from exc
                            masked_args = _mask_json_strings_iterative(parsed_args, _mask_str, masker)
                            nfn["arguments"] = json.dumps(masked_args, ensure_ascii=False, separators=(",", ":"))
                        ntc["function"] = nfn
                        new_tcs.append(ntc)
                    else:
                        new_tcs.append(tc)
                nm["tool_calls"] = new_tcs

        content = msg.get("content")
        if type(content) is str:
            nm["content"] = _mask_str(content)
        elif type(content) is list:
            new_blocks = []
            for blk in content:
                if type(blk) is not dict:
                    raise GatewayValidationError(400, "REQUEST_INVALID", "Content block must be an object")
                btype = blk.get("type")
                if protocol == "anthropic" and btype in ("thinking", "redacted_thinking"):
                    new_blocks.append(dict(blk))
                elif btype == "text" and type(blk.get("text")) is str:
                    nb = dict(blk)
                    nb["text"] = _mask_str(blk["text"])
                    new_blocks.append(nb)
                elif protocol == "anthropic" and btype == "tool_use":
                    nb = dict(blk)
                    if type(blk.get("input")) is dict:
                        nb["input"] = _mask_json_strings_iterative(blk["input"], _mask_str, masker)
                    else:
                        raise GatewayValidationError(400, "REQUEST_INVALID", "Anthropic tool_use 'input' must be an object")
                    new_blocks.append(nb)
                elif protocol == "anthropic" and btype == "tool_result":
                    nb = dict(blk)
                    rc = blk.get("content")
                    if type(rc) is str:
                        nb["content"] = _mask_str(rc)
                    elif type(rc) is list:
                        new_sub = []
                        for sub in rc:
                            if type(sub) is dict and sub.get("type") == "text" and type(sub.get("text")) is str:
                                ns = dict(sub)
                                ns["text"] = _mask_str(sub["text"])
                                new_sub.append(ns)
                            else:
                                raise GatewayValidationError(403, "SERVER_TOOL_DENIED", "Unsupported block inside tool_result")
                        nb["content"] = new_sub
                    new_blocks.append(nb)
                elif protocol == "anthropic" and btype == "document":
                    nb = dict(blk)
                    for mf in ("title", "context"):
                        if type(blk.get(mf)) is str:
                            nb[mf] = _mask_str(blk[mf])
                    src = blk.get("source")
                    if type(src) is dict and src.get("type") == "text" and type(src.get("data")) is str:
                        ns = dict(src)
                        ns["data"] = _mask_str(src["data"])
                        nb["source"] = ns
                    new_blocks.append(nb)
                else:
                    raise GatewayValidationError(400, "REQUEST_INVALID", f"Unsupported content block type: {btype!r}")
            nm["content"] = new_blocks
        new_msgs.append(nm)
    out["messages"] = new_msgs
    return out


@dataclass(frozen=True)
class UpstreamAttemptResult:
    """Result from a single upstream attempt (distinguishes pre-first-byte failure for failover)."""

    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[Dict[str, Any]] = None
    first_byte_received: bool = True
    error: Optional[str] = None


@dataclass(frozen=True)
class GatewayResponse:
    status: int
    body: Dict[str, Any]
    headers: Dict[str, str] = field(default_factory=dict)
    route_used: Optional[str] = None
    attempts: int = 0
    outbound_bodies: Tuple[Dict[str, Any], ...] = ()


def _filter_response_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if type(k) is not str or type(v) is not str or _has_cc(k) or _has_cc(v):
            continue
        kl = k.lower()
        if kl in _ALLOWED_RESPONSE_HEADERS or kl.startswith(_ALLOWED_RESPONSE_HEADER_PREFIXES):
            out[kl] = v
    return out


def _restore_tool_args_json_strict(
    raw_json: str,
    trace_id: str,
    engine: Any,
    auth: Optional[Callable[[str, str, str], bool]],
) -> str:
    """Strictly parse JSON tool arguments, unmask values with field_kind='tool_arg', and re-encode safely."""
    if not raw_json or not raw_json.strip(" \t\r\n"):
        return raw_json
    try:
        parsed = parse_json_strict(raw_json) if parse_json_strict is not None else json.loads(raw_json)
    except Exception as exc:
        raise StreamToolJsonError(f"Malformed cloud tool-call JSON arguments: {exc}") from exc
    if type(parsed) not in (dict, list):
        raise StreamToolJsonError("Cloud tool-call JSON arguments must decode to object or array")
    restored = _restore_json_values_iterative(
        parsed,
        trace_id,
        engine,
        "tool_arg",
        auth,
    )
    return json.dumps(restored, ensure_ascii=False, separators=(",", ":"))


def _restore_cloud_response_strict(
    obj: Any,
    trace_id: str,
    engine: Any,
    auth: Optional[Callable[[str, str, str], bool]],
) -> Any:
    """Recursively restore non-streaming cloud/Responses payloads with strict JSON tool_arg encoding."""
    t = type(obj)
    if t is str:
        return _restore_json_values_iterative(obj, trace_id, engine, "text", auth)
    if t is list:
        return [_restore_cloud_response_strict(x, trace_id, engine, auth) for x in obj]
    if t is dict:
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if k == "arguments" and type(v) is str and (obj.get("type") == "function_call" or "name" in obj or "call_id" in obj):
                out[k] = _restore_tool_args_json_strict(v, trace_id, engine, auth)
            elif k == "toolUse" and isinstance(v, dict):
                tu = dict(v)
                if "input" in tu:
                    tu["input"] = _restore_json_values_iterative(tu["input"], trace_id, engine, "tool_arg", auth)
                out[k] = tu
            elif k in ("functionCall", "function_call") and isinstance(v, dict):
                fc = dict(v)
                if "args" in fc:
                    fc["args"] = _restore_json_values_iterative(fc["args"], trace_id, engine, "tool_arg", auth)
                out[k] = fc
            else:
                out[k] = _restore_cloud_response_strict(v, trace_id, engine, auth)
        return out
    return obj


class _CloudEventStreamUnmasker:
    """
    Stateful split-chunk surrogate unmasker for `openai_responses`, `bedrock`, and `vertex`
    streaming SSE / binary event-stream events, backed by `TextDeltaUnmasker` and strict
    buffered JSON `tool_arg` unmasking for streamed tool-call argument deltas.
    """

    _MAX_TOOL_ARG_BYTES = 262_144

    def __init__(
        self,
        zeroleak_engine: Any,
        trace_id: str,
        protocol: str,
        *,
        disclosure_authorizer: Optional[Callable[[str, str, str], bool]] = None,
    ):
        self._engine = zeroleak_engine
        self._trace_id = trace_id
        self._protocol = protocol
        self._auth = disclosure_authorizer
        self._unmaskers: Dict[Tuple[Any, ...], TextDeltaUnmasker] = {}
        self._tool_arg_bufs: Dict[Tuple[Any, ...], bytearray] = {}

    def _get_u(self, key: Tuple[Any, ...], field_kind: str = "text") -> TextDeltaUnmasker:
        u = self._unmaskers.get(key)
        if u is None:
            u = TextDeltaUnmasker(
                self._engine,
                self._trace_id,
                field_kind=field_kind,
                disclosure_authorizer=self._auth,
            )
            self._unmaskers[key] = u
        return u

    def _buf_append(self, key: Tuple[Any, ...], frag: str) -> None:
        buf = self._tool_arg_bufs.setdefault(key, bytearray())
        raw = frag.encode("utf-8")
        if len(buf) + len(raw) > self._MAX_TOOL_ARG_BYTES:
            raise StreamToolJsonError(f"Cloud stream tool argument buffer exceeded {self._MAX_TOOL_ARG_BYTES} bytes")
        buf.extend(raw)

    def _buf_flush_strict(self, key: Tuple[Any, ...], fallback_str: Optional[str] = None) -> Optional[str]:
        buf = self._tool_arg_bufs.pop(key, None)
        raw_s = buf.decode("utf-8") if buf is not None else fallback_str
        if raw_s is None:
            return None
        return _restore_tool_args_json_strict(raw_s, self._trace_id, self._engine, self._auth)

    def process_event(self, raw_ev: Any) -> List[Any]:
        if not isinstance(raw_ev, dict):
            return [raw_ev]
        ev = _detach_dict(raw_ev)
        if self._protocol == "openai_responses":
            ev_type = str(ev.get("type") or "")
            if ev_type == "response.output_text.delta" and isinstance(ev.get("delta"), str):
                key = ("oa_resp_text", ev.get("output_index", 0), ev.get("content_index", 0))
                ev["delta"] = self._get_u(key, "text").feed_text(ev["delta"])
                return [ev]
            if (
                ev_type in ("response.function_call_arguments.delta", "response.mcp_call_arguments.delta")
                or ev_type.endswith("_arguments.delta")
                or ev_type.endswith(".arguments.delta")
            ) and isinstance(ev.get("delta"), str):
                key = ("oa_resp_args", ev.get("output_index", 0), ev.get("item_id", ""))
                self._buf_append(key, ev["delta"])
                return []
            if (
                ev_type in ("response.function_call_arguments.done", "response.mcp_call_arguments.done")
                or ev_type.endswith("_arguments.done")
                or ev_type.endswith(".arguments.done")
            ):
                key = ("oa_resp_args", ev.get("output_index", 0), ev.get("item_id", ""))
                restored = self._buf_flush_strict(key, ev.get("arguments") if isinstance(ev.get("arguments"), str) else None)
                if restored is not None:
                    ev["arguments"] = restored
                    delta_ev = {
                        "type": ev_type[:-5] + ".delta",
                        "output_index": ev.get("output_index", 0),
                        "item_id": ev.get("item_id", ""),
                        "delta": restored,
                    }
                    return [delta_ev, ev]
                return [ev]
        elif self._protocol == "bedrock":
            cbd = ev.get("contentBlockDelta")
            if isinstance(cbd, dict):
                idx = cbd.get("contentBlockIndex", 0)
                delta = cbd.get("delta")
                if isinstance(delta, dict):
                    if isinstance(delta.get("text"), str):
                        delta["text"] = self._get_u(("bedrock_text", idx), "text").feed_text(delta["text"])
                        return [ev]
                    tu = delta.get("toolUse")
                    if isinstance(tu, dict) and isinstance(tu.get("input"), str):
                        self._buf_append(("bedrock_tool", idx), tu["input"])
                        return []
            cbs = ev.get("contentBlockStop")
            if isinstance(cbs, dict):
                idx = cbs.get("contentBlockIndex", 0)
                key = ("bedrock_tool", idx)
                if key in self._tool_arg_bufs:
                    restored = self._buf_flush_strict(key)
                    if restored is not None:
                        return [
                            {"contentBlockDelta": {"contentBlockIndex": idx, "delta": {"toolUse": {"input": restored}}}},
                            ev,
                        ]
                return [ev]
        elif self._protocol == "vertex":
            cands = ev.get("candidates")
            if isinstance(cands, list):
                for ci, cand in enumerate(cands):
                    if not isinstance(cand, dict):
                        continue
                    content = cand.get("content")
                    if not isinstance(content, dict):
                        continue
                    parts = content.get("parts")
                    if not isinstance(parts, list):
                        continue
                    for pi, part in enumerate(parts):
                        if not isinstance(part, dict):
                            continue
                        if isinstance(part.get("text"), str):
                            part["text"] = self._get_u(("vertex_text", ci, pi), "text").feed_text(part["text"])
                        else:
                            for fck in ("functionCall", "function_call"):
                                if isinstance(part.get(fck), dict) and "args" in part[fck]:
                                    part[fck]["args"] = _restore_json_values_iterative(
                                        part[fck]["args"],
                                        self._trace_id,
                                        self._engine,
                                        "tool_arg",
                                        self._auth,
                                    )
                return [ev]
        return [
            _restore_cloud_response_strict(
                ev,
                self._trace_id,
                self._engine,
                self._auth,
            )
        ]

    def finalize(self) -> List[Dict[str, Any]]:
        flushed: List[Dict[str, Any]] = []
        for key, u in list(self._unmaskers.items()):
            tail = u.finish()
            if not tail:
                continue
            kind = key[0]
            if kind == "oa_resp_text":
                flushed.append({"type": "response.output_text.delta", "output_index": key[1], "content_index": key[2], "delta": tail})
            elif kind == "bedrock_text":
                flushed.append({"contentBlockDelta": {"contentBlockIndex": key[1], "delta": {"text": tail}}})
            elif kind == "vertex_text":
                flushed.append({"candidates": [{"index": key[1], "content": {"parts": [{"text": tail}]}}]})
        for key in list(self._tool_arg_bufs.keys()):
            restored = self._buf_flush_strict(key)
            if restored is None:
                continue
            kind = key[0]
            if kind == "oa_resp_args":
                flushed.append({"type": "response.function_call_arguments.done", "output_index": key[1], "item_id": key[2], "arguments": restored})
            elif kind == "bedrock_tool":
                flushed.append({"contentBlockDelta": {"contentBlockIndex": key[1], "delta": {"toolUse": {"input": restored}}}})
        self._unmaskers.clear()
        self._tool_arg_bufs.clear()
        return flushed


class GatewayV2Dispatcher:
    """Authoritative Gate G2 dispatcher enforcing auth, RetentionPolicy, EgressPolicy, ZeroLeak, budget, and failover."""

    def __init__(
        self,
        *,
        retention_policy: RetentionPolicy,
        egress_policy: Optional[EgressPolicy] = None,
        egress_adapter: Optional[PinnedEgressHTTPAdapter] = None,
        route_selector: Optional[Callable[[str, Dict[str, Any]], str]] = None,
        route_account_resolver: Optional[Callable[[str], Optional[str]]] = None,
        route_url_resolver: Optional[Callable[[str], str]] = None,
        route_auth_headers_resolver: Optional[Callable[[str], Dict[str, str]]] = None,
        upstream_transport: Optional[Callable[[str, str, Dict[str, Any], Dict[str, str]], UpstreamAttemptResult]] = None,
        stream_transport: Optional[Callable[[str, str, Dict[str, Any], Dict[str, str]], Any]] = None,
        token_validator: Optional[TokenValidator] = None,
        masker: Optional[ThreeRepMasker] = None,
        disclosure_authorizer: Optional[Callable[[str, str, str], bool]] = None,
        identity_disclosure_authorizer: Optional[Callable[[Optional[IdentityContext], str, str, str], bool]] = None,
        reserve_attempt_fn: Optional[Callable[[int, str, Optional[IdentityContext]], bool]] = None,
        stream_accounting_hooks: Optional[Mapping[str, Callable[..., Any]]] = None,
        request_accounting_hooks: Optional[Mapping[str, Callable[..., Any]]] = None,
        model_alias_resolver: Optional[Callable[[str], str]] = None,
        guard_engine: Optional[Any] = None,
        killswitch_client: Optional[Any] = None,
        otlp_exporter: Optional[Any] = None,
        audit_outbox: Optional[Any] = None,
        max_raw_stream_events: int = 20_000,
        max_raw_stream_bytes: int = 8 * 1024 * 1024,
        max_single_event_bytes: int = 512 * 1024,
        stream_timeout_s: float = 120.0,
        clock_ms: Optional[Callable[[], int]] = None,
        allowed_anthropic_betas: FrozenSet[str] = frozenset(),
        require_auth: bool = True,
        allow_unbudgeted: bool = False,
        allow_unmasked: bool = False,
        allow_self_account_binding: bool = False,
        transport_enforces_egress: bool = False,
        strict_unicode_version: bool = True,
        exact_rust_unicode_parity: bool = False,
    ):
        for flag in (
            require_auth,
            allow_unbudgeted,
            allow_unmasked,
            allow_self_account_binding,
            transport_enforces_egress,
            strict_unicode_version,
            exact_rust_unicode_parity,
        ):
            if type(flag) is not bool:
                raise ValueError("Boolean flags must be exact bools")
        if exact_rust_unicode_parity and unicodedata.unidata_version != UNICODE_VERSION_EXPECTED:
            raise RuntimeError(
                f"Runtime Unicode version {unicodedata.unidata_version!r} != expected {UNICODE_VERSION_EXPECTED!r}"
            )
        if strict_unicode_version and unicodedata.unidata_version not in SUPPORTED_UNICODE_VERSIONS:
            raise RuntimeError(
                f"Runtime Unicode version {unicodedata.unidata_version!r} not in supported matrix {sorted(SUPPORTED_UNICODE_VERSIONS)}"
            )
        if upstream_transport is not None and not transport_enforces_egress:
            raise ValueError("Custom upstream_transport must declare transport_enforces_egress=True")
        if stream_transport is not None and not transport_enforces_egress:
            raise ValueError("Custom stream_transport must declare transport_enforces_egress=True")
        if egress_policy is not None and egress_adapter is not None and egress_adapter.policy is not egress_policy:
            raise ValueError("egress_adapter.policy must be the exact same object as egress_policy")
        self.retention_policy = retention_policy
        self.egress_policy = egress_policy
        self.egress_adapter = egress_adapter
        self.route_selector = route_selector
        self.route_account_resolver = route_account_resolver
        self.route_url_resolver = route_url_resolver
        self.route_auth_headers_resolver = route_auth_headers_resolver
        self.upstream_transport = upstream_transport
        self.stream_transport = stream_transport
        self.token_validator = token_validator
        self.masker = masker
        self.disclosure_authorizer = disclosure_authorizer
        self.identity_disclosure_authorizer = identity_disclosure_authorizer
        self.reserve_attempt_fn = reserve_attempt_fn
        self.stream_accounting_hooks = dict(stream_accounting_hooks) if stream_accounting_hooks is not None else None
        self.request_accounting_hooks = dict(request_accounting_hooks) if request_accounting_hooks is not None else None
        self.model_alias_resolver = model_alias_resolver
        self.guard_engine = guard_engine
        self.killswitch_client = killswitch_client
        self.otlp_exporter = otlp_exporter
        self.audit_outbox = audit_outbox
        self.max_raw_stream_events = int(max_raw_stream_events)
        self.max_raw_stream_bytes = int(max_raw_stream_bytes)
        self.max_single_event_bytes = int(max_single_event_bytes)
        self.stream_timeout_s = float(stream_timeout_s)
        self.clock_ms = clock_ms
        self.allowed_anthropic_betas = frozenset(allowed_anthropic_betas)
        self.require_auth = require_auth
        self.allow_unbudgeted = allow_unbudgeted
        self.allow_unmasked = allow_unmasked
        self.allow_self_account_binding = allow_self_account_binding

    def _err(self, status: int, code: str, message: str, *, attempts: int = 0) -> GatewayResponse:
        return GatewayResponse(status=status, body={"error": {"code": code, "message": message}}, attempts=attempts)

    def _record_audit_event(
        self,
        event_type: str,
        identity: Optional[IdentityContext],
        details: Mapping[str, Any],
    ) -> None:
        """Emit sanitized metadata-only audit events into AuditOutboxV2 (never prompts or PII)."""
        outbox = self.audit_outbox
        if outbox is None or not hasattr(outbox, "append"):
            return
        tenant = str(getattr(identity, "tenant_id", None) or "default")
        actor = str(getattr(identity, "principal_id", None) or "anonymous")
        try:
            outbox.append(
                event_type=event_type,
                tenant_id=tenant,
                actor_principal=actor,
                payload=dict(details),
            )
        except Exception:
            pass

    def _read_clock_ms(self) -> Optional[int]:
        if self.clock_ms is None:
            return None
        val = self.clock_ms()
        return val if type(val) is int and val >= 0 else None

    def _check_runtime_controls(
        self,
        identity: Optional[IdentityContext],
        validated_body: Dict[str, Any],
    ) -> Optional[GatewayResponse]:
        """Enforce wired KillswitchClient and ZeroGuardEngine checks prior to upstream dispatch."""
        if self.killswitch_client is not None:
            scopes: Dict[str, str] = {"global": "all"}
            if identity is not None:
                tid = getattr(identity, "tenant_id", None)
                if tid:
                    scopes["tenant"] = str(tid)
                pid = getattr(identity, "principal_id", None)
                if pid:
                    scopes["agent"] = str(pid)
            try:
                try:
                    ks_dec = self.killswitch_client.check(
                        scopes,
                        is_sensitive_or_mutating=True,
                        required_lease_scopes=("global:all",),
                    )
                except TypeError:
                    ks_dec = self.killswitch_client.check(scopes, is_sensitive_or_mutating=True)
            except Exception as exc:
                return self._err(503, "KILLSWITCH_CHECK_ERROR", f"Killswitch check failed closed: {type(exc).__name__}")
            if not getattr(ks_dec, "allowed", False):
                return self._err(
                    503,
                    getattr(ks_dec, "error_code", None) or "KILLSWITCH_ACTIVE",
                    getattr(ks_dec, "reason", None) or "Killswitch denied request",
                )
        return self._check_guard_controls(identity, validated_body)

    def _check_guard_controls(
        self,
        identity: Optional[IdentityContext],
        body: Dict[str, Any],
    ) -> Optional[GatewayResponse]:
        """Evaluate ZeroGuardEngine tool rules (run pre-masking AND post-masking for block_surrogate_egress)."""
        if self.guard_engine is not None:
            sid = str(getattr(identity, "jti", None) or getattr(identity, "principal_id", None) or "gateway")

            def _eval_tool(tname: Any, targs: Any, label: str = "tool") -> Optional[GatewayResponse]:
                name_s = str(tname or "")
                if not name_s:
                    return None
                if isinstance(targs, str):
                    try:
                        parsed_args = json.loads(targs)
                    except Exception:
                        parsed_args = {"raw": targs}
                elif isinstance(targs, dict):
                    parsed_args = targs
                else:
                    parsed_args = {}
                v = self.guard_engine.evaluate_tool_call(name_s, parsed_args if isinstance(parsed_args, dict) else {}, session_id=sid)
                if not getattr(v, "allowed", True):
                    reason_s = getattr(v, "reason", "") or getattr(v, "message", "")
                    return self._err(403, "POLICY_DENIED", f"ZeroGuard denied {label} {name_s!r}: {reason_s}")
                return None

            # OpenAI / Azure / Anthropic / Responses top-level `tools` & Vertex `functionDeclarations` / `function_declarations`
            # Evaluate EVERY shape unconditionally (never short-circuit on empty Vertex declaration lists or nested `function`).
            for tool in (body.get("tools") or []):
                if not isinstance(tool, dict):
                    continue
                for vdk in ("functionDeclarations", "function_declarations"):
                    v_decls = tool.get(vdk)
                    if isinstance(v_decls, list):
                        for fd in v_decls:
                            if isinstance(fd, dict):
                                err = _eval_tool(fd.get("name"), fd.get("parameters"), "functionDeclaration")
                                if err is not None:
                                    return err
                nested_fn = tool.get("function")
                if isinstance(nested_fn, dict):
                    n_args = nested_fn.get("parameters") or nested_fn.get("input_schema") or {}
                    err = _eval_tool(nested_fn.get("name"), n_args, "tool")
                    if err is not None:
                        return err
                if "name" in tool:
                    t_args = tool.get("parameters") or tool.get("input_schema") or {}
                    err = _eval_tool(tool.get("name"), t_args, "tool")
                    if err is not None:
                        return err

            # Bedrock `toolConfig.tools[].toolSpec`
            tc_obj = body.get("toolConfig")
            if isinstance(tc_obj, dict):
                for bt in (tc_obj.get("tools") or []):
                    if isinstance(bt, dict) and isinstance(bt.get("toolSpec"), dict):
                        ts = bt["toolSpec"]
                        err = _eval_tool(ts.get("name"), ts.get("inputSchema"), "toolSpec")
                        if err is not None:
                            return err

            # OpenAI/Azure `messages[].tool_calls`, Anthropic `tool_use`, Bedrock `toolUse`
            for msg in (body.get("messages") or []):
                if not isinstance(msg, dict):
                    continue
                for tc in (msg.get("tool_calls") or []):
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                    err = _eval_tool(fn.get("name"), fn.get("arguments"), "tool_call")
                    if err is not None:
                        return err
                content = msg.get("content")
                if isinstance(content, list):
                    for blk in content:
                        if not isinstance(blk, dict):
                            continue
                        if blk.get("type") == "tool_use":
                            err = _eval_tool(blk.get("name"), blk.get("input"), "tool_use")
                            if err is not None:
                                return err
                        if isinstance(blk.get("toolUse"), dict):
                            tu = blk["toolUse"]
                            err = _eval_tool(tu.get("name"), tu.get("input"), "toolUse")
                            if err is not None:
                                return err

            # Vertex AI `contents[].parts[].functionCall` / `function_call`
            for c_item in (body.get("contents") or []):
                if not isinstance(c_item, dict):
                    continue
                for part in (c_item.get("parts") or []):
                    if not isinstance(part, dict):
                        continue
                    for fck in ("functionCall", "function_call"):
                        if isinstance(part.get(fck), dict):
                            fc = part[fck]
                            err = _eval_tool(fc.get("name"), fc.get("args"), fck)
                            if err is not None:
                                return err

            # OpenAI Responses `input[]` items with `type == "function_call"`
            inp_items = body.get("input")
            if isinstance(inp_items, list):
                for item in inp_items:
                    if isinstance(item, dict) and item.get("type") == "function_call":
                        err = _eval_tool(item.get("name"), item.get("arguments"), "function_call")
                        if err is not None:
                            return err
        return None

    def _build_stream_unmasker(
        self,
        protocol: str,
        vault_trace_id: str,
        identity: Optional[IdentityContext],
        norm_path: str = "",
    ) -> Any:
        if self.masker is None:
            return None
        auth = self._build_disclosure_authorizer(identity)
        if protocol == "azure_openai" and norm_path.endswith("/responses"):
            return _CloudEventStreamUnmasker(
                self.masker.engine,
                vault_trace_id,
                "openai_responses",
                disclosure_authorizer=auth,
            )
        if protocol in ("openai", "azure_openai", "anthropic") or _is_vertex_openapi_chat(protocol, norm_path):
            unm_proto = "anthropic" if protocol == "anthropic" else "openai"
            return StructuredStreamUnmasker(
                self.masker.engine,
                vault_trace_id,
                unm_proto,
                disclosure_authorizer=auth,
            )
        return _CloudEventStreamUnmasker(
            self.masker.engine,
            vault_trace_id,
            protocol,
            disclosure_authorizer=auth,
        )

    def _resolve_route_account(self, route_id: str, att_account: str) -> Optional[str]:
        if self.route_account_resolver is not None:
            acct = self.route_account_resolver(route_id)
            if type(acct) is not str or not acct.strip() or _has_cc(acct):
                return None
            return acct
        if self.allow_self_account_binding:
            return att_account
        return None

    def authenticate_headers(
        self, headers: Mapping[str, str]
    ) -> Tuple[Optional[IdentityContext], Optional[GatewayResponse]]:
        if not self.require_auth:
            return None, None
        if self.token_validator is None:
            return None, self._err(401, "INVALID_SIGNATURE", "Authentication required but no TokenValidator configured")
        auth_hdr = ""
        for k, v in headers.items():
            if k.lower() == "authorization":
                auth_hdr = v
                break
        if not auth_hdr.startswith("Bearer "):
            return None, self._err(401, "MISSING_CLAIM", "Missing Bearer Authorization header")
        token = auth_hdr[7:].strip()
        now_ms_auth = self._read_clock_ms()
        now_s = (now_ms_auth // 1000) if now_ms_auth is not None else None
        outcome = self.token_validator.validate(token, now_seconds=now_s)
        if not outcome.allowed:
            return None, self._err(401, outcome.error_code or "INVALID_SIGNATURE", outcome.reason)
        return outcome.identity, None

    def _build_disclosure_authorizer(
        self, identity: Optional[IdentityContext]
    ) -> Optional[Callable[[str, str, str], bool]]:
        if self.identity_disclosure_authorizer is not None:
            id_auth = self.identity_disclosure_authorizer

            def _bound(tid: str, tok: str, fkind: str) -> bool:
                try:
                    return id_auth(identity, tid, tok, fkind) is True
                except Exception:
                    return False

            return _bound
        return self.disclosure_authorizer

    def _invoke_egress_adapter(
        self, route_id: str, attempt_body: Dict[str, Any], safe_headers: Dict[str, str]
    ) -> UpstreamAttemptResult:
        if self.egress_adapter is None or self.route_url_resolver is None:
            return UpstreamAttemptResult(
                status=503, first_byte_received=False, error="No egress_adapter/route_url_resolver configured"
            )
        url = self.route_url_resolver(route_id)
        hdrs = dict(safe_headers)
        hdrs["content-type"] = "application/json"
        if self.route_auth_headers_resolver is not None:
            resolved_auth = self.route_auth_headers_resolver(route_id)
            if type(resolved_auth) is not dict:
                return UpstreamAttemptResult(status=503, first_byte_received=False, error="Invalid auth headers map")
            for ak, av in resolved_auth.items():
                if type(ak) is not str or type(av) is not str or _has_cc(ak) or _has_cc(av):
                    return UpstreamAttemptResult(status=503, first_byte_received=False, error="Malformed provider credential header")
                akl = ak.lower()
                if akl not in _ALLOWED_AUTH_HEADERS:
                    return UpstreamAttemptResult(status=503, first_byte_received=False, error=f"Disallowed credential header: {ak!r}")
                hdrs[akl] = av
        raw_req = json.dumps(attempt_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            resp = self.egress_adapter.request("POST", url, headers=hdrs, body=raw_req)
        except EgressPostFirstByteError as exc:
            return UpstreamAttemptResult(status=502, first_byte_received=True, error=str(exc))
        except (EgressRedirectError, EgressError):
            raise
        except OSError as exc:
            # Adapter only raises raw OSError strictly prior to getresponse() returning
            return UpstreamAttemptResult(status=502, first_byte_received=False, error=str(exc))
        try:
            parsed = parse_json_strict(resp.body.decode("utf-8"))
        except Exception as exc:
            return UpstreamAttemptResult(status=502, first_byte_received=True, error=f"Invalid upstream JSON: {exc}")
        if type(parsed) is not dict:
            return UpstreamAttemptResult(status=502, first_byte_received=True, error="Upstream JSON must be an object")
        return UpstreamAttemptResult(
            status=resp.status,
            headers=resp.headers,
            body=parsed,
            first_byte_received=True,
            error=None if 200 <= resp.status < 300 else f"Upstream returned HTTP {resp.status}",
        )

    def dispatch(
        self,
        method: str,
        raw_path: str,
        payload: Optional[Dict[str, Any]],
        headers: Optional[Mapping[str, str]] = None,
        *,
        trace_id: Optional[str] = None,
        purge_vault_on_exit: bool = True,
        _preauthenticated_identity: Optional[IdentityContext] = None,
        _already_authenticated: bool = False,
    ) -> GatewayResponse:
        if purge_vault_on_exit is not True:
            return self._err(400, "REQUEST_INVALID", "purge_vault_on_exit cannot be disabled")
        if self.egress_policy is not None and self.egress_adapter is not None and self.egress_adapter.policy is not self.egress_policy:
            return self._err(403, "EGRESS_POLICY_CHANGED", "Adapter policy diverged from dispatcher egress_policy")
        # Always isolate internal vault namespace per dispatch (never reuse caller-controlled IDs)
        _correlation_id = trace_id
        vault_trace_id = f"gw-{secrets.token_hex(16)}"

        try:
            if type(method) is not str or type(raw_path) is not str or _has_cc(method) or _has_cc(raw_path):
                return self._err(400, "REQUEST_INVALID", "Invalid method or path")
            ep_match = _match_endpoint(method, raw_path)
            if ep_match is None:
                return self._err(403, "ENDPOINT_DENIED", f"Endpoint {method.upper()} {raw_path} is not allowlisted")
            protocol, norm_path = ep_match
            if protocol == "health":
                return GatewayResponse(status=200, body={"status": "healthy", "gateway_version": "2.1.0"})

            req_headers = dict(headers or {})
            if _already_authenticated:
                identity: Optional[IdentityContext] = _preauthenticated_identity
            else:
                identity, auth_err = self.authenticate_headers(req_headers)
                if auth_err is not None:
                    self._record_audit_event("GATEWAY_AUTH_DENIED", None, {
                        "method": method.upper(), "path": norm_path, "protocol": protocol,
                        "status": auth_err.status, "code": auth_err.body.get("error", {}).get("code", ""),
                    })
                    return auth_err

            if payload is None:
                return self._err(400, "REQUEST_INVALID", "Missing JSON request body")
            try:
                eff_proto = "anthropic" if protocol == "anthropic" else "openai"
                safe_headers, _betas = sanitize_inbound_headers(
                    req_headers, protocol=eff_proto, allowed_anthropic_betas=self.allowed_anthropic_betas
                )
                if protocol == "openai":
                    validated_body, features = validate_openai_chat_request(payload, headers=req_headers)
                elif protocol == "openai_responses":
                    validated_body, features = validate_openai_responses_request(payload)
                elif protocol == "azure_openai":
                    if type(payload) is dict and payload.get("store") is True:
                        raise GatewayValidationError(403, "RETENTION_STORE_FORBIDDEN", "azure_openai requests must not set store=true under Zero-Data-Retention")
                    if norm_path.endswith("/responses"):
                        validated_body, base_feats = validate_openai_responses_request(payload)
                        validated_body["store"] = False
                        features = frozenset((set(base_feats) - {"responses"}) | {"azure_openai"})
                    else:
                        validated_body, base_feats = validate_openai_chat_request(payload, headers=req_headers)
                        validated_body["store"] = False
                        features = frozenset((set(base_feats) - {"chat_completions"}) | {"azure_openai"})
                elif protocol == "bedrock":
                    validated_body, features = validate_bedrock_converse_request(payload, norm_path)
                elif protocol == "vertex":
                    validated_body, features = validate_vertex_request(payload, norm_path, headers=req_headers)
                else:
                    validated_body, features = validate_anthropic_messages_request(
                        payload, headers=req_headers, allowed_anthropic_betas=self.allowed_anthropic_betas
                    )
            except GatewayValidationError as exc:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": exc.status, "code": exc.code,
                })
                return self._err(exc.status, exc.code, exc.message)

            ctrl_err = self._check_runtime_controls(identity, validated_body)
            if ctrl_err is not None:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": ctrl_err.status, "code": ctrl_err.body.get("error", {}).get("code", ""),
                })
                return ctrl_err

            if (
                validated_body.get("stream") is True
                or norm_path.endswith("/converse-stream")
                or norm_path.endswith(":streamGenerateContent")
            ):
                if self.stream_transport is None:
                    return self._err(
                        501,
                        "STREAMING_NOT_IMPLEMENTED",
                        "Streaming SSE transport is not yet enabled on GatewayV2Dispatcher (use StructuredStreamUnmasker directly)",
                    )
                active_egress_s = self.egress_adapter.policy if self.egress_adapter is not None else self.egress_policy
                if active_egress_s is not None and not active_egress_s.rules:
                    return self._err(403, "EGRESS_DEFAULT_DENY", "Configured EgressPolicy denies all outbound targets")
                if self.masker is None and not self.allow_unmasked:
                    return self._err(503, "MASKER_REQUIRED", "ThreeRepMasker is required unless allow_unmasked=True")
                if (
                    self.reserve_attempt_fn is None
                    and self.stream_accounting_hooks is None
                    and not self.allow_unbudgeted
                ):
                    return self._err(503, "BUDGET_RESERVATION_REQUIRED", "reserve_attempt_fn or stream_accounting_hooks is required unless allow_unbudgeted=True")
                now_ms_s = self._read_clock_ms()
                if now_ms_s is None:
                    return self._err(503, "RETENTION_ATTESTATION_INVALID", "Trusted clock_ms is required")
                if self.route_selector is None:
                    return self._err(403, "RETENTION_POLICY_DENIED", "No route_selector configured")
                s_route = _invoke_route_selector(self.route_selector, protocol, validated_body, norm_path)
                s_att = self.retention_policy.get(s_route)
                if s_att is None or s_att.protocol != protocol:
                    return self._err(403, "RETENTION_POLICY_DENIED", f"Unknown or mismatched route {s_route!r}")
                s_acct = self._resolve_route_account(s_route, s_att.account_or_project)
                if s_acct is None:
                    return self._err(403, "RETENTION_POLICY_DENIED", "Route credential account binding unavailable")
                raw_model_s = validated_body.get("model")
                eval_model_s = (
                    self.model_alias_resolver(raw_model_s)
                    if (self.model_alias_resolver is not None and isinstance(raw_model_s, str))
                    else raw_model_s
                )
                s_ret = self.retention_policy.evaluate(
                    s_route, requested_features=features, now_ms=now_ms_s,
                    account_or_project=s_acct, model=eval_model_s,
                )
                if not s_ret.allowed:
                    return self._err(403, s_ret.error_code or "RETENTION_POLICY_DENIED", s_ret.reason)
                # Fail closed if an EgressPolicy is active without a route_url_resolver
                if active_egress_s is not None and self.route_url_resolver is None:
                    return self._err(403, "EGRESS_DESTINATION_DENIED", "route_url_resolver is required when EgressPolicy is active on streaming routes")
                # P1-18: Enforce EgressPolicy target matching on streaming route URL when resolver is configured
                if self.route_url_resolver is not None:
                    try:
                        s_url = self.route_url_resolver(s_route)
                        from egress_policy import _parse_and_validate_url
                        scheme_s, host_s, port_s, _path_s = _parse_and_validate_url(s_url)
                    except Exception:
                        return self._err(403, "EGRESS_DESTINATION_DENIED", f"Invalid streaming route URL for {s_route!r}")
                    if active_egress_s is not None and not any(
                        r.matches_target(host_s, port_s, scheme_s) for r in active_egress_s.rules
                    ):
                        return self._err(403, "EGRESS_DESTINATION_DENIED", f"Streaming target {scheme_s}://{host_s}:{port_s} denied by EgressPolicy")
                # P1-19: Mask BEFORE reserving budget so masking errors never strand a hold
                try:
                    s_masked = mask_provider_request(validated_body, protocol, self.masker, vault_trace_id)
                except GatewayValidationError as exc:
                    return self._err(exc.status, exc.code, exc.message)
                post_mask_err_ds = self._check_guard_controls(identity, s_masked)
                if post_mask_err_ds is not None:
                    self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                        "method": method.upper(), "path": norm_path, "protocol": protocol,
                        "status": post_mask_err_ds.status, "code": post_mask_err_ds.body.get("error", {}).get("code", ""),
                    })
                    return post_mask_err_ds
                if protocol in ("openai", "openai_responses", "azure_openai", "anthropic") or "model" in s_masked:
                    s_masked["model"] = s_att.model
                if protocol in ("openai", "openai_responses", "azure_openai"):
                    s_masked["store"] = False
                if protocol == "bedrock" or (protocol == "vertex" and not _is_vertex_openapi_chat(protocol, norm_path)):
                    s_masked.pop("stream", None)

                s_hooks = self.stream_accounting_hooks
                if s_hooks is not None:
                    _req_hook_keys = ("reserve", "dispatch", "release", "settle", "mark_unknown_outcome")
                    missing_hk = [k for k in _req_hook_keys if not callable(s_hooks.get(k))]
                    if missing_hk:
                        return self._err(503, "BUDGET_HOOKS_INCOMPLETE", f"stream_accounting_hooks missing required callable(s): {missing_hk}")
                s_res_token = None
                s_dispatched = False
                if s_hooks is not None:
                    try:
                        s_res_token = s_hooks["reserve"](s_masked, s_route, identity)
                    except TypeError:
                        try:
                            s_res_token = s_hooks["reserve"](0, s_route, identity)
                        except Exception:
                            s_res_token = None
                    except Exception:
                        s_res_token = None
                    if not s_res_token:
                        return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for streaming route {s_route!r}", attempts=0)
                    try:
                        s_hooks["dispatch"](s_res_token, s_route, identity)
                        s_dispatched = True
                    except Exception:
                        try:
                            s_hooks["release"](s_res_token)
                        except Exception:
                            pass
                        return self._err(429, "BUDGET_DISPATCH_DENIED", f"Budget dispatch denied for streaming route {s_route!r}", attempts=0)
                elif self.reserve_attempt_fn is not None:
                    try:
                        ok_s_budget = self.reserve_attempt_fn(0, s_route, identity) is True
                    except Exception:
                        ok_s_budget = False
                    if not ok_s_budget:
                        return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for streaming route {s_route!r}", attempts=0)
                    s_dispatched = True

                out_events: List[Dict[str, Any]] = []
                stream_bytes = 0
                raw_events_seen = 0
                raw_bytes_seen = 0
                max_stream_events = 10_000
                max_stream_bytes = 4 * 1024 * 1024
                import time as _t_stream
                stream_deadline = _t_stream.monotonic() + self.stream_timeout_s
                stream_iter = None
                stream_failed_code: Optional[str] = None
                settle_failed = False
                try:
                    s_unmasker = self._build_stream_unmasker(protocol, vault_trace_id, identity, norm_path=norm_path)
                    s_bound_auth = self._build_disclosure_authorizer(identity) if self.masker is not None else None
                    stream_iter = iter(self.stream_transport(s_route, protocol, s_masked, safe_headers))
                    for raw_ev in stream_iter:
                        if _t_stream.monotonic() >= stream_deadline:
                            stream_failed_code = "STREAM_TIMEOUT"
                            return self._err(504, "STREAM_TIMEOUT", "Streaming wall-clock deadline exceeded", attempts=1)
                        raw_events_seen += 1
                        if raw_events_seen > self.max_raw_stream_events:
                            stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                            return self._err(502, "STREAM_LIMIT_EXCEEDED", "Raw stream event count cap exceeded", attempts=1)
                        ev_raw_len = len(json.dumps(raw_ev, separators=(",", ":")).encode("utf-8"))
                        if ev_raw_len > self.max_single_event_bytes:
                            stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                            return self._err(502, "STREAM_LIMIT_EXCEEDED", "Single raw stream event exceeded size cap", attempts=1)
                        raw_bytes_seen += ev_raw_len
                        if raw_bytes_seen > self.max_raw_stream_bytes:
                            stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                            return self._err(502, "STREAM_LIMIT_EXCEEDED", "Raw stream byte cap exceeded", attempts=1)
                        if s_unmasker is not None:
                            emitted = s_unmasker.process_event(raw_ev)
                        elif self.masker is not None:
                            emitted = [
                                _restore_json_values_iterative(
                                    raw_ev,
                                    vault_trace_id,
                                    self.masker.engine,
                                    "text",
                                    s_bound_auth,
                                )
                            ]
                        else:
                            emitted = [raw_ev]
                        for ev_item in emitted:
                            if len(out_events) >= max_stream_events:
                                stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                                return self._err(502, "STREAM_LIMIT_EXCEEDED", "Stream event count cap exceeded", attempts=1)
                            stream_bytes += len(json.dumps(ev_item, separators=(",", ":")).encode("utf-8"))
                            if stream_bytes > max_stream_bytes:
                                stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                                return self._err(502, "STREAM_LIMIT_EXCEEDED", "Stream byte cap exceeded", attempts=1)
                            out_events.append(ev_item)
                    if s_unmasker is not None:
                        flushed = s_unmasker.finalize()
                        if flushed:
                            for ev_item in flushed:
                                if len(out_events) >= max_stream_events:
                                    stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                                    return self._err(502, "STREAM_LIMIT_EXCEEDED", "Stream event count cap exceeded", attempts=1)
                                stream_bytes += len(json.dumps(ev_item, separators=(",", ":")).encode("utf-8"))
                                if stream_bytes > max_stream_bytes:
                                    stream_failed_code = "STREAM_LIMIT_EXCEEDED"
                                    return self._err(502, "STREAM_LIMIT_EXCEEDED", "Stream byte cap exceeded", attempts=1)
                                out_events.append(ev_item)
                except (StreamToolJsonError, StreamProtocolError, ZeroLeakInputLimitExceeded):
                    stream_failed_code = "STREAM_VALIDATION_FAILED"
                    return self._err(502, "STREAM_VALIDATION_FAILED", "Upstream stream validation failed", attempts=1)
                except Exception:
                    stream_failed_code = "UPSTREAM_ERROR"
                    return self._err(502, "UPSTREAM_ERROR", "Upstream streaming request failed", attempts=1)
                except BaseException:
                    stream_failed_code = "STREAM_ABORTED"
                    raise
                finally:
                    close_fn = getattr(stream_iter, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
                    if s_hooks is not None and s_res_token is not None and s_dispatched:
                        if stream_failed_code is None:
                            try:
                                try:
                                    s_hooks["settle"](s_res_token, out_events, s_route)
                                except TypeError:
                                    s_hooks["settle"](s_res_token, out_events)
                            except Exception:
                                settle_failed = True
                                try:
                                    s_hooks["mark_unknown_outcome"](s_res_token, "stream_settle_error")
                                except Exception:
                                    pass
                        else:
                            try:
                                s_hooks["mark_unknown_outcome"](s_res_token, stream_failed_code)
                            except Exception:
                                pass
                if settle_failed:
                    return self._err(502, "STREAM_SETTLE_FAILED", "Stream completed but budget settlement failed; liability retained", attempts=1)
                wire_proto_ds = "openai" if _is_vertex_openapi_chat(protocol, norm_path) else protocol
                return GatewayResponse(
                    status=200,
                    body={"events": out_events, "stream": True, "protocol": wire_proto_ds},
                    headers={"content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache"},
                    route_used=s_route,
                    attempts=1,
                    outbound_bodies=(s_masked,),
                )

            active_egress = self.egress_adapter.policy if self.egress_adapter is not None else self.egress_policy
            if active_egress is not None and not active_egress.rules:
                return self._err(403, "EGRESS_DEFAULT_DENY", "Configured EgressPolicy denies all outbound targets")

            if self.masker is None and not self.allow_unmasked:
                return self._err(503, "MASKER_REQUIRED", "ThreeRepMasker is required unless allow_unmasked=True")
            if self.reserve_attempt_fn is None and self.request_accounting_hooks is None and not self.allow_unbudgeted:
                return self._err(503, "BUDGET_RESERVATION_REQUIRED", "reserve_attempt_fn or request_accounting_hooks is required unless allow_unbudgeted=True")

            now_ms = self._read_clock_ms()
            if now_ms is None:
                return self._err(503, "RETENTION_ATTESTATION_INVALID", "Trusted clock_ms is required")

            if self.route_selector is None:
                return self._err(403, "RETENTION_POLICY_DENIED", "No route_selector configured")
            primary_route = _invoke_route_selector(self.route_selector, protocol, validated_body, norm_path)
            primary_att = self.retention_policy.get(primary_route)
            if primary_att is None:
                return self._err(403, "RETENTION_POLICY_DENIED", f"Unknown route {primary_route!r}")
            if primary_att.protocol != protocol:
                return self._err(403, "RETENTION_POLICY_DENIED", "Route protocol mismatch")

            primary_acct = self._resolve_route_account(primary_route, primary_att.account_or_project)
            if primary_acct is None:
                return self._err(403, "RETENTION_POLICY_DENIED", "Route credential account binding unavailable")

            raw_model_p = validated_body.get("model")
            eval_model_p = (
                self.model_alias_resolver(raw_model_p)
                if (self.model_alias_resolver is not None and isinstance(raw_model_p, str))
                else raw_model_p
            )
            primary_ret = self.retention_policy.evaluate(
                primary_route,
                requested_features=features,
                now_ms=now_ms,
                account_or_project=primary_acct,
                model=eval_model_p,
            )
            if not primary_ret.allowed:
                return self._err(403, primary_ret.error_code or "RETENTION_POLICY_DENIED", primary_ret.reason)

            use_adapter = self.upstream_transport is None and self.egress_adapter is not None and self.route_url_resolver is not None
            if self.upstream_transport is None and not use_adapter:
                return self._err(503, "UPSTREAM_UNAVAILABLE", "No upstream_transport configured")

            try:
                masked_body = mask_provider_request(validated_body, protocol, self.masker, vault_trace_id)
            except GatewayValidationError as exc:
                return self._err(exc.status, exc.code, exc.message)
            post_mask_err = self._check_guard_controls(identity, masked_body)
            if post_mask_err is not None:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": post_mask_err.status, "code": post_mask_err.body.get("error", {}).get("code", ""),
                })
                return post_mask_err
            if protocol == "openai":
                masked_body["store"] = False

            route_chain = [primary_route] + list(primary_ret.authorized_fallbacks)
            outbound_recorded: List[Dict[str, Any]] = []
            attempts = 0
            last_error = "Upstream request failed"
            bound_authorizer = self._build_disclosure_authorizer(identity)

            for route_id in route_chain:
                att = self.retention_policy.get(route_id)
                if att is None or att.protocol != protocol:
                    continue
                attempt_now_ms = self._read_clock_ms()
                if attempt_now_ms is None:
                    return self._err(503, "RETENTION_ATTESTATION_INVALID", "Trusted clock_ms unavailable", attempts=attempts)
                attempt_acct = self._resolve_route_account(route_id, att.account_or_project)
                if attempt_acct is None:
                    last_error = "Route credential account binding unavailable"
                    continue
                rdec = self.retention_policy.evaluate(
                    route_id,
                    requested_features=features,
                    now_ms=attempt_now_ms,
                    account_or_project=attempt_acct,
                    model=eval_model_p,
                )
                if not rdec.allowed:
                    last_error = rdec.reason
                    continue
                # Pre-check EgressPolicy BEFORE reserving budget (matching open_stream)
                if active_egress is not None and self.route_url_resolver is not None:
                    try:
                        from egress_policy import _parse_and_validate_url
                        r_sch, r_hst, r_prt, _r_pth = _parse_and_validate_url(self.route_url_resolver(route_id))
                    except Exception:
                        last_error = f"Invalid route URL for {route_id!r}"
                        continue
                    if not any(r.matches_target(r_hst, r_prt, r_sch) for r in active_egress.rules):
                        return self._err(403, "EGRESS_DESTINATION_DENIED", f"Target {r_sch}://{r_hst}:{r_prt} denied by EgressPolicy", attempts=attempts)
                req_res_token = None
                req_hooks = self.request_accounting_hooks
                req_dispatched = False
                if req_hooks is not None:
                    try:
                        req_res_token = req_hooks["reserve"](validated_body, route_id, identity)
                    except Exception:
                        req_res_token = None
                    if not req_res_token:
                        return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for route {route_id!r}", attempts=attempts)
                    # Persist DISPATCHED durably BEFORE transport so crash mid-call retains spend liability
                    try:
                        req_hooks["dispatch"](req_res_token, route_id, identity)
                        req_dispatched = True
                    except Exception:
                        try:
                            req_hooks["release"](req_res_token)
                        except Exception:
                            pass
                        return self._err(429, "BUDGET_DISPATCH_DENIED", f"Budget dispatch denied for route {route_id!r}", attempts=attempts)
                elif self.reserve_attempt_fn is not None:
                    try:
                        ok_budget = self.reserve_attempt_fn(attempts, route_id, identity) is True
                    except Exception:
                        ok_budget = False
                    if not ok_budget:
                        return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for route {route_id!r}", attempts=attempts)

                def _settle_zero_no_charge() -> None:
                    if req_hooks is None or req_res_token is None:
                        return
                    try:
                        if callable(req_hooks.get("settle_zero")):
                            req_hooks["settle_zero"](req_res_token, route_id)
                        elif not req_dispatched:
                            req_hooks["release"](req_res_token)
                        else:
                            req_hooks["settle"](req_res_token, {}, route_id)
                    except Exception:
                        try:
                            req_hooks["mark_unknown_outcome"](req_res_token, "zero_settle_error")
                        except Exception:
                            pass

                def _mark_dispatched_unknown(reason: str) -> None:
                    nonlocal req_dispatched
                    if req_hooks is None or req_res_token is None:
                        return
                    try:
                        if not req_dispatched:
                            req_hooks["dispatch"](req_res_token, route_id, identity)
                            req_dispatched = True
                        req_hooks["mark_unknown_outcome"](req_res_token, reason)
                    except Exception:
                        pass

                attempt_body = _detach_dict(masked_body)
                if protocol in ("openai", "openai_responses", "azure_openai", "anthropic") or "model" in attempt_body:
                    attempt_body["model"] = att.model
                if protocol in ("openai", "openai_responses", "azure_openai"):
                    attempt_body["store"] = False
                if protocol == "bedrock" or (protocol == "vertex" and not _is_vertex_openapi_chat(protocol, norm_path)):
                    attempt_body.pop("stream", None)
                outbound_recorded.append(attempt_body)
                attempts += 1

                try:
                    if use_adapter:
                        up_res = self._invoke_egress_adapter(route_id, attempt_body, safe_headers)
                    else:
                        up_res = self.upstream_transport(route_id, protocol, attempt_body, safe_headers)  # type: ignore[misc]
                except (EgressRedirectError, EgressError) as exc:
                    is_post_send = isinstance(exc, EgressPostFirstByteError)
                    if is_post_send:
                        _mark_dispatched_unknown(exc.code)
                    else:
                        _settle_zero_no_charge()
                    status_code = 502 if (is_post_send or exc.code in _EGRESS_502_CODES) else 403
                    return self._err(status_code, exc.code, exc.message, attempts=attempts)
                except Exception as exc:
                    _mark_dispatched_unknown(str(exc)[:160])
                    return self._err(502, "UPSTREAM_ERROR", str(exc), attempts=attempts)

                if up_res.error is None and 200 <= up_res.status < 300:
                    if req_hooks is not None and req_res_token is not None:
                        try:
                            if not req_dispatched:
                                req_hooks["dispatch"](req_res_token, route_id, identity)
                                req_dispatched = True
                            req_hooks["settle"](req_res_token, up_res.body or {}, route_id)
                        except Exception:
                            try:
                                req_hooks["mark_unknown_outcome"](req_res_token, "request_settle_error")
                            except Exception:
                                pass
                            return self._err(
                                502,
                                "REQUEST_SETTLE_FAILED",
                                "Request completed but budget settlement failed; liability retained",
                                attempts=attempts,
                            )
                    resp_body = up_res.body or {}
                    if self.masker is not None:
                        try:
                            if (
                                protocol in ("openai", "anthropic")
                                or (protocol == "azure_openai" and not norm_path.endswith("/responses"))
                                or _is_vertex_openapi_chat(protocol, norm_path)
                            ):
                                u_proto = "anthropic" if protocol == "anthropic" else "openai"
                                unmasker = StructuredStreamUnmasker(
                                    self.masker.engine,
                                    vault_trace_id,
                                    u_proto,
                                    disclosure_authorizer=bound_authorizer,
                                )
                                resp_body = unmasker.unmask_non_streaming_response(resp_body)
                            else:
                                resp_body = _restore_cloud_response_strict(
                                    resp_body,
                                    vault_trace_id,
                                    self.masker.engine,
                                    bound_authorizer,
                                )
                        except (StreamToolJsonError, StreamProtocolError, ZeroLeakInputLimitExceeded) as exc:
                            return self._err(502, "STREAM_VALIDATION_FAILED", str(exc), attempts=attempts)
                    resp_hdrs = _filter_response_headers(up_res.headers)
                    if type(_correlation_id) is str and _correlation_id.strip() and not _has_cc(_correlation_id):
                        resp_hdrs.setdefault("x-request-id", _correlation_id)
                    self._record_audit_event("GATEWAY_DISPATCH_COMPLETED", identity, {
                        "method": method.upper(), "path": norm_path, "protocol": protocol,
                        "status": up_res.status, "route": route_id, "attempts": attempts,
                    })
                    return GatewayResponse(
                        status=up_res.status,
                        body=resp_body,
                        headers=resp_hdrs,
                        route_used=route_id,
                        attempts=attempts,
                        outbound_bodies=tuple(outbound_recorded),
                    )

                last_error = up_res.error or f"Upstream returned HTTP {up_res.status}"
                if up_res.first_byte_received and up_res.status >= 500:
                    _mark_dispatched_unknown(last_error[:160])
                else:
                    _settle_zero_no_charge()
                if up_res.first_byte_received:
                    return self._err(
                        up_res.status if up_res.status >= 400 else 502,
                        "UPSTREAM_ERROR",
                        last_error,
                        attempts=attempts,
                    )

            return self._err(502, "UPSTREAM_EXHAUSTED", last_error, attempts=attempts)
        finally:
            if self.masker is not None:
                # Unconditional ephemeral vault session purge
                self.masker.engine.vault.purge(vault_trace_id)

    def open_stream(
        self,
        method: str,
        raw_path: str,
        payload: Optional[Dict[str, Any]],
        headers: Optional[Mapping[str, str]] = None,
        *,
        _preauthenticated_identity: Optional[IdentityContext] = None,
        _already_authenticated: bool = False,
    ) -> Any:
        """
        Validate, authenticate, check retention/egress/budget, mask, and return either:
        - a `GatewayResponse` error if pre-stream checks fail closed, OR
        - a tuple `(protocol, event_iterator, response_headers, finalize_cb)` where
          `event_iterator` yields unmasked SSE/event-stream events **incrementally**
          without buffering to EOF (`TTFT` equals upstream first-event latency).
        """
        vault_trace_id = f"gws-{secrets.token_hex(16)}"
        purged = False

        def _purge_vault() -> None:
            nonlocal purged
            if not purged and self.masker is not None:
                purged = True
                try:
                    self.masker.engine.vault.purge(vault_trace_id)
                except Exception:
                    pass

        try:
            ep_match = _match_endpoint(method, raw_path)
            if ep_match is None:
                _purge_vault()
                return self._err(403, "ENDPOINT_DENIED", f"Endpoint {method.upper()} {raw_path} is not allowlisted")
            protocol, norm_path = ep_match
            req_headers = dict(headers or {})
            if _already_authenticated:
                identity: Optional[IdentityContext] = _preauthenticated_identity
            else:
                identity, auth_err = self.authenticate_headers(req_headers)
                if auth_err is not None:
                    self._record_audit_event("GATEWAY_AUTH_DENIED", None, {
                        "method": method.upper(), "path": norm_path, "protocol": protocol,
                        "status": auth_err.status, "code": auth_err.body.get("error", {}).get("code", ""),
                    })
                    _purge_vault()
                    return auth_err
            if payload is None or type(payload) is not dict:
                _purge_vault()
                return self._err(400, "REQUEST_INVALID", "Missing JSON request body")

            eff_proto = "anthropic" if protocol == "anthropic" else "openai"
            safe_headers, _betas = sanitize_inbound_headers(
                req_headers, protocol=eff_proto, allowed_anthropic_betas=self.allowed_anthropic_betas
            )
            try:
                if protocol == "openai":
                    validated_body, features = validate_openai_chat_request(payload, headers=req_headers)
                elif protocol == "anthropic":
                    validated_body, features = validate_anthropic_messages_request(
                        payload, headers=req_headers, allowed_anthropic_betas=self.allowed_anthropic_betas
                    )
                elif protocol == "openai_responses":
                    validated_body, base_feats = validate_openai_responses_request(payload)
                    features = frozenset(set(base_feats) | {"streaming"})
                elif protocol == "azure_openai":
                    if payload.get("store") is True:
                        raise GatewayValidationError(403, "RETENTION_STORE_FORBIDDEN", "azure_openai requests must not set store=true under Zero-Data-Retention")
                    if norm_path.endswith("/responses"):
                        validated_body, base_feats = validate_openai_responses_request(payload)
                        validated_body["store"] = False
                        features = frozenset((set(base_feats) - {"responses"}) | {"azure_openai", "streaming"})
                    else:
                        validated_body, base_feats = validate_openai_chat_request(payload, headers=req_headers)
                        validated_body["store"] = False
                        features = frozenset((set(base_feats) - {"chat_completions"}) | {"azure_openai", "streaming"})
                elif protocol == "bedrock":
                    validated_body, base_feats = validate_bedrock_converse_request(payload, norm_path)
                    features = frozenset(set(base_feats) | {"streaming"})
                elif protocol == "vertex":
                    validated_body, base_feats = validate_vertex_request(payload, norm_path, headers=req_headers)
                    features = frozenset(set(base_feats) | {"streaming"})
                else:
                    validated_body = _detach_dict(payload)
                    features = frozenset({protocol, "streaming"})
            except GatewayValidationError as exc:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": exc.status, "code": exc.code,
                })
                _purge_vault()
                return self._err(exc.status, exc.code, exc.message)

            ctrl_err_s = self._check_runtime_controls(identity, validated_body)
            if ctrl_err_s is not None:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": ctrl_err_s.status, "code": ctrl_err_s.body.get("error", {}).get("code", ""),
                })
                _purge_vault()
                return ctrl_err_s

            active_egress_s = self.egress_adapter.policy if self.egress_adapter is not None else self.egress_policy
            if active_egress_s is not None and not active_egress_s.rules:
                _purge_vault()
                return self._err(403, "EGRESS_DEFAULT_DENY", "Configured EgressPolicy denies all outbound targets")
            if self.masker is None and not self.allow_unmasked:
                _purge_vault()
                return self._err(503, "MASKER_REQUIRED", "ThreeRepMasker is required unless allow_unmasked=True")
            if (
                self.reserve_attempt_fn is None
                and self.stream_accounting_hooks is None
                and not self.allow_unbudgeted
            ):
                _purge_vault()
                return self._err(503, "BUDGET_RESERVATION_REQUIRED", "Budget reservation required unless allow_unbudgeted=True")
            now_ms_s = self._read_clock_ms()
            if now_ms_s is None:
                _purge_vault()
                return self._err(503, "RETENTION_ATTESTATION_INVALID", "Trusted clock_ms is required")
            if self.route_selector is None:
                _purge_vault()
                return self._err(403, "RETENTION_POLICY_DENIED", "No route_selector configured")
            s_route = _invoke_route_selector(self.route_selector, protocol, validated_body, norm_path)
            s_att = self.retention_policy.get(s_route)
            if s_att is None or s_att.protocol != protocol:
                _purge_vault()
                return self._err(403, "RETENTION_POLICY_DENIED", f"Unknown or mismatched route {s_route!r}")
            s_acct = self._resolve_route_account(s_route, s_att.account_or_project)
            if s_acct is None:
                _purge_vault()
                return self._err(403, "RETENTION_POLICY_DENIED", "Route credential account binding unavailable")
            raw_model_os = validated_body.get("model")
            eval_model_os = (
                self.model_alias_resolver(raw_model_os)
                if (self.model_alias_resolver is not None and isinstance(raw_model_os, str))
                else raw_model_os
            )
            s_ret = self.retention_policy.evaluate(
                s_route, requested_features=features, now_ms=now_ms_s,
                account_or_project=s_acct, model=eval_model_os,
            )
            if not s_ret.allowed:
                _purge_vault()
                return self._err(403, s_ret.error_code or "RETENTION_POLICY_DENIED", s_ret.reason)
            if active_egress_s is not None and self.route_url_resolver is None:
                _purge_vault()
                return self._err(403, "EGRESS_DESTINATION_DENIED", "route_url_resolver required when EgressPolicy active")
            if self.route_url_resolver is not None:
                from egress_policy import _parse_and_validate_url
                scheme_s, host_s, port_s, _path_s = _parse_and_validate_url(self.route_url_resolver(s_route))
                if active_egress_s is not None and not any(
                    r.matches_target(host_s, port_s, scheme_s) for r in active_egress_s.rules
                ):
                    _purge_vault()
                    return self._err(403, "EGRESS_DESTINATION_DENIED", f"Streaming target {scheme_s}://{host_s}:{port_s} denied")

            s_masked = mask_provider_request(validated_body, protocol, self.masker, vault_trace_id)
            post_mask_err_os = self._check_guard_controls(identity, s_masked)
            if post_mask_err_os is not None:
                self._record_audit_event("GATEWAY_REQUEST_DENIED", identity, {
                    "method": method.upper(), "path": norm_path, "protocol": protocol,
                    "status": post_mask_err_os.status, "code": post_mask_err_os.body.get("error", {}).get("code", ""),
                })
                _purge_vault()
                return post_mask_err_os
            if protocol in ("openai", "openai_responses", "azure_openai", "anthropic") or "model" in s_masked:
                s_masked["model"] = s_att.model
            if protocol in ("openai", "openai_responses", "azure_openai"):
                s_masked["store"] = False
            if protocol == "bedrock" or (protocol == "vertex" and not _is_vertex_openapi_chat(protocol, norm_path)):
                s_masked.pop("stream", None)

            # Reserve AND persist DISPATCHED durably BEFORE upstream streaming transport
            # (matching non-streaming dispatch()) so crashes mid-handshake retain spend liability.
            s_hooks = self.stream_accounting_hooks
            s_res_token = None
            s_dispatched = False
            if s_hooks is not None:
                try:
                    try:
                        s_res_token = s_hooks["reserve"](s_masked, s_route, identity)
                    except TypeError:
                        s_res_token = s_hooks["reserve"](0, s_route, identity)
                except Exception:
                    s_res_token = None
                if not s_res_token:
                    _purge_vault()
                    return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for {s_route!r}", attempts=0)
                try:
                    s_hooks["dispatch"](s_res_token, s_route, identity)
                    s_dispatched = True
                except Exception as disp_exc:
                    _LOGGER.warning("open_stream pre-transport dispatch failed for route=%s: %s", s_route, disp_exc)
                    try:
                        s_hooks["release"](s_res_token)
                    except Exception as rel_exc:
                        _LOGGER.warning("open_stream release after dispatch failure failed for route=%s: %s", s_route, rel_exc)
                    _purge_vault()
                    return self._err(429, "BUDGET_DISPATCH_DENIED", f"Budget dispatch denied for {s_route!r}", attempts=0)
            elif self.reserve_attempt_fn is not None:
                ok_b = self.reserve_attempt_fn(0, s_route, identity) is True
                if not ok_b:
                    _purge_vault()
                    return self._err(429, "BUDGET_EXCEEDED", f"Budget reservation denied for {s_route!r}", attempts=0)
                s_dispatched = True

            def _mark_stream_unknown(reason: str) -> Optional[str]:
                if s_hooks is None or s_res_token is None:
                    return None
                try:
                    s_hooks["mark_unknown_outcome"](s_res_token, reason)
                    return None
                except Exception as unk_exc:
                    _LOGGER.warning(
                        "open_stream mark_unknown_outcome failed for route=%s reason=%s: %s (reservation retained DISPATCHED)",
                        s_route, reason, unk_exc,
                    )
                    try:
                        self._record_audit_event("GATEWAY_ACCOUNTING_ERROR", identity, {
                            "method": method.upper(), "path": norm_path, "protocol": protocol,
                            "route": s_route, "reason": str(reason)[:120], "error": type(unk_exc).__name__,
                        })
                    except Exception:
                        pass
                    return f"{type(unk_exc).__name__}"

            def _settle_zero_stream() -> Optional[str]:
                if s_hooks is None or s_res_token is None:
                    return None
                try:
                    if callable(s_hooks.get("settle_zero")):
                        s_hooks["settle_zero"](s_res_token, s_route)
                    elif not s_dispatched:
                        s_hooks["release"](s_res_token)
                    else:
                        s_hooks["settle"](s_res_token, {}, s_route)
                    return None
                except Exception as sz_exc:
                    _LOGGER.warning("open_stream zero-settle failed for route=%s: %s", s_route, sz_exc)
                    return _mark_stream_unknown("zero_settle_error")

            try:
                raw_iter = iter(self.stream_transport(s_route, protocol, s_masked, safe_headers))
            except (EgressRedirectError, EgressError) as exc:
                is_post_send_s = isinstance(exc, EgressPostFirstByteError)
                acct_err = _mark_stream_unknown(exc.code) if is_post_send_s else _settle_zero_stream()
                _purge_vault()
                status_s = 502 if (is_post_send_s or exc.code in _EGRESS_502_CODES or acct_err) else 403
                msg_s = str(exc) + (" [accounting_reconcile_failed: reservation retained DISPATCHED]" if acct_err else "")
                return self._err(status_s, exc.code or "EGRESS_IP_DENIED", msg_s)
            except GatewayValidationError as exc:
                if (400 <= exc.status < 500) or exc.code == "UPSTREAM_AUTH_ERROR":
                    acct_err = _settle_zero_stream()
                else:
                    acct_err = _mark_stream_unknown(exc.code)
                _purge_vault()
                msg_s = exc.message + (" [accounting_reconcile_failed: reservation retained DISPATCHED]" if acct_err else "")
                return self._err(502 if acct_err else exc.status, exc.code, msg_s)
            except Exception as exc:
                acct_err = _mark_stream_unknown(f"stream_open_error:{type(exc).__name__}")
                _purge_vault()
                msg_s = f"Streaming open failed: {type(exc).__name__}" + (" [accounting_reconcile_failed: reservation retained DISPATCHED]" if acct_err else "")
                return self._err(502, "UPSTREAM_ERROR", msg_s)

            s_bound_auth_live = self._build_disclosure_authorizer(identity) if self.masker is not None else None
            s_unmasker = self._build_stream_unmasker(protocol, vault_trace_id, identity, norm_path=norm_path)

            def _event_gen() -> Iterator[Dict[str, Any]]:
                try:
                    for raw_ev in raw_iter:
                        if s_unmasker is not None:
                            yield from s_unmasker.process_event(raw_ev)
                        elif self.masker is not None:
                            yield _restore_json_values_iterative(
                                raw_ev,
                                vault_trace_id,
                                self.masker.engine,
                                "text",
                                s_bound_auth_live,
                            )
                        else:
                            yield raw_ev
                    if s_unmasker is not None:
                        flushed = s_unmasker.finalize()
                        if flushed:
                            yield from flushed
                finally:
                    close_fn = getattr(raw_iter, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass

            def _finalize(ok: bool, err_code: Optional[str], emitted: List[Dict[str, Any]]) -> None:
                try:
                    self._record_audit_event("GATEWAY_STREAM_COMPLETED", identity, {
                        "method": method.upper(), "path": norm_path, "protocol": protocol,
                        "status": 200 if ok else 502, "route": s_route, "code": err_code or "",
                    })
                    if s_hooks is not None and s_res_token is not None and s_dispatched:
                        if ok:
                            try:
                                try:
                                    s_hooks["settle"](s_res_token, emitted, s_route)
                                except TypeError:
                                    s_hooks["settle"](s_res_token, emitted)
                            except Exception as st_exc:
                                _LOGGER.warning("open_stream settle failed for route=%s: %s", s_route, st_exc)
                                _mark_stream_unknown("stream_settle_error")
                        else:
                            _mark_stream_unknown(err_code or "stream_error")
                finally:
                    _purge_vault()

            wire_proto_os = "openai" if _is_vertex_openapi_chat(protocol, norm_path) else protocol
            return (
                wire_proto_os,
                _event_gen(),
                {"content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache"},
                _finalize,
            )
        except GatewayValidationError as exc:
            _purge_vault()
            return self._err(exc.status, exc.code, exc.message)
        except Exception as exc:
            _purge_vault()
            return self._err(502, "UPSTREAM_ERROR", f"Streaming open failed: {type(exc).__name__}")


def _canonical_loopback_ip(host: str) -> Optional[str]:
    if type(host) is not str or not host:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if addr.is_loopback and addr.compressed in ("127.0.0.1", "::1"):
        return addr.compressed
    return None


def _check_uds_dirs_safe(abs_path: str) -> str:
    cur = os.sep
    parts = [p for p in abs_path.split(os.sep) if p]
    parent_components = parts[:-1]
    for idx, part in enumerate(parent_components):
        cur = os.path.join(cur, part)
        st = os.lstat(cur)
        is_immediate_parent = idx == len(parent_components) - 1
        if stat.S_ISLNK(st.st_mode):
            if is_immediate_parent or st.st_uid != 0:
                raise ValueError(f"Refusing symlinked parent directory in UDS path: {cur!r}")
            target_st = os.stat(cur)
            if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0 or (target_st.st_mode & 0o002):
                raise ValueError(f"Refusing unsafe symlinked ancestor directory in UDS path: {cur!r}")
        elif not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"UDS parent component is not a directory: {cur!r}")
        elif not is_immediate_parent:
            if st.st_uid not in (os.getuid(), 0):
                raise ValueError(f"Refusing foreign-owned ancestor directory in UDS path: {cur!r}")
            if (st.st_mode & 0o022) and not (st.st_mode & 0o1000):
                raise ValueError(f"Refusing group/world-writable non-sticky ancestor directory in UDS path: {cur!r}")
    parent = os.path.dirname(abs_path)
    pst = os.lstat(parent)
    if pst.st_mode & 0o022:
        raise ValueError(f"Refusing group/world-writable UDS parent directory: {parent!r}")
    if pst.st_uid not in (os.getuid(), 0):
        raise ValueError(f"UDS parent directory must be owned by current user or root: {parent!r}")
    return abs_path


def _acquire_uds_lock_and_prepare(uds_path: str) -> Tuple[str, int]:
    if fcntl is None:
        raise NotImplementedError("Unix Domain Sockets require POSIX fcntl support (use TCP loopback on Windows)")
    if type(uds_path) is not str or not uds_path or _has_cc(uds_path):
        raise ValueError("uds_path must be a non-empty control-free str")
    if ".." in uds_path.split(os.sep):
        raise ValueError("uds_path must not contain '..' traversal segments")
    abs_path = _check_uds_dirs_safe(os.path.abspath(uds_path))

    lock_path = abs_path + ".lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        lst = os.fstat(lock_fd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.getuid() or stat.S_IMODE(lst.st_mode) != 0o600:
            raise ValueError(f"Unsafe UDS lock file metadata: {lock_path!r}")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError(f"Another gateway instance holds the UDS lock for {abs_path!r}") from exc

        if os.path.lexists(abs_path):
            st = os.lstat(abs_path)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("Refusing to bind Unix Domain Socket over a symlink")
            if not stat.S_ISSOCK(st.st_mode):
                raise ValueError(f"Refusing to unlink non-socket path: {abs_path!r}")
            if st.st_uid != os.getuid():
                raise ValueError(f"Refusing to unlink socket owned by another user: {abs_path!r}")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.2)
            try:
                probe.connect(abs_path)
                raise ValueError(f"Refusing to unlink live Unix Domain Socket: {abs_path!r}")
            except OSError as pexc:
                if pexc.errno != errno.ECONNREFUSED:
                    raise ValueError(f"Ambiguous probe result on existing UDS {abs_path!r}: {pexc}") from pexc
            finally:
                probe.close()
            os.unlink(abs_path)
        return abs_path, lock_fd
    except Exception:
        try:
            os.close(lock_fd)
        except OSError:
            pass
        raise


class _GatewayV2HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HyperGate/2.0-g2"
    timeout = DEFAULT_HANDLER_TIMEOUT_S

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _send(self, status: int, body: Dict[str, Any], headers: Optional[Mapping[str, str]] = None) -> None:
        is_sse = (
            status == 200
            and isinstance(body, dict)
            and body.get("stream") is True
            and isinstance(body.get("events"), list)
        )
        if is_sse:
            proto = str(body.get("protocol", "openai"))
            parts: List[str] = []
            for ev in body["events"]:
                ev_json = json.dumps(ev, ensure_ascii=True, separators=(",", ":"))
                if proto == "anthropic" and isinstance(ev, dict) and isinstance(ev.get("type"), str):
                    ev_type = ev["type"].replace("\r", "").replace("\n", "")
                    parts.append(f"event: {ev_type}\ndata: {ev_json}\n\n")
                else:
                    parts.append(f"data: {ev_json}\n\n")
            if proto == "openai":
                parts.append("data: [DONE]\n\n")
            raw = "".join(parts).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            if headers:
                for k, v in _filter_response_headers(headers).items():
                    if k.lower() not in ("content-type", "cache-control", "content-length", "connection"):
                        self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
            return

        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        if headers:
            for k, v in _filter_response_headers(headers).items():
                if k.lower() not in ("content-type", "content-length", "connection"):
                    self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_stream_chunked(
        self,
        protocol: str,
        event_iter: Iterator[Dict[str, Any]],
        headers: Optional[Mapping[str, str]] = None,
        on_done: Optional[Callable[[bool, Optional[str], List[Dict[str, Any]]], None]] = None,
    ) -> None:
        """
        True incremental HTTP/1.1 `Transfer-Encoding: chunked` SSE streaming writer.
        Flushes every unmasked event immediately to the client socket (`TTFT` equals
        upstream first-event latency) and handles client disconnects cleanly.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        if headers:
            for k, v in _filter_response_headers(headers).items():
                if k.lower() not in ("content-type", "cache-control", "content-length", "transfer-encoding", "connection"):
                    self.send_header(k, v)
        self.end_headers()
        emitted: List[Dict[str, Any]] = []
        ok = False
        err_code: Optional[str] = None
        try:
            for ev in event_iter:
                ev_json = json.dumps(ev, ensure_ascii=True, separators=(",", ":"))
                if protocol == "anthropic" and isinstance(ev, dict) and isinstance(ev.get("type"), str):
                    ev_type = ev["type"].replace("\r", "").replace("\n", "")
                    frame = f"event: {ev_type}\ndata: {ev_json}\n\n".encode("utf-8")
                else:
                    frame = f"data: {ev_json}\n\n".encode("utf-8")
                self.wfile.write(f"{len(frame):x}\r\n".encode("ascii") + frame + b"\r\n")
                self.wfile.flush()
                emitted.append(ev)
            if protocol in ("openai", "openai_responses", "azure_openai"):
                done_frame = b"data: [DONE]\n\n"
                self.wfile.write(f"{len(done_frame):x}\r\n".encode("ascii") + done_frame + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            ok = True
        except (BrokenPipeError, ConnectionResetError, OSError):
            err_code = "CLIENT_DISCONNECTED"
        except Exception:
            err_code = "STREAM_UPSTREAM_ERROR"
        finally:
            close_fn = getattr(event_iter, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
            if on_done is not None:
                try:
                    on_done(ok, err_code, emitted)
                except Exception:
                    pass

    def _raw_target(self) -> Optional[str]:
        raw_line = getattr(self, "raw_requestline", None)
        if isinstance(raw_line, (bytes, bytearray)):
            text = raw_line.decode("iso-8859-1")
        elif type(self.requestline) is str:
            text = self.requestline
        else:
            return None
        m = _RAW_REQUESTLINE_RE.fullmatch(text)
        if not m:
            return None
        return m.group(2)

    def _handle(self, method: str) -> None:
        import time as _t_deadline
        _deadline = _t_deadline.monotonic() + float(getattr(self.server, "request_deadline_s", DEFAULT_HANDLER_TIMEOUT_S))
        def _deadline_exceeded() -> bool:
            return _t_deadline.monotonic() >= _deadline
        try:
            dispatcher: GatewayV2Dispatcher = self.server.dispatcher  # type: ignore[attr-defined]
            max_body: int = self.server.max_body_bytes  # type: ignore[attr-defined]
            if _deadline_exceeded():
                self._send(408, {"error": {"code": "REQUEST_TIMEOUT", "message": "Request deadline exceeded"}})
                return
            raw_target = self._raw_target()
            if raw_target is None:
                self._send(403, {"error": {"code": "ENDPOINT_DENIED", "message": "Disallowed request target syntax"}})
                return
            if getattr(self.headers, "defects", None):
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Malformed HTTP headers"}})
                return

            if self.headers.get("Transfer-Encoding") is not None:
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Transfer-Encoding forbidden"}})
                return
            cl_values = self.headers.get_all("Content-Length") or []
            if len(cl_values) > 1:
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Duplicate Content-Length forbidden"}})
                return

            # Reject non-allowlisted endpoints BEFORE any body reading or parsing
            ep_match = _match_endpoint(method, raw_target)
            if ep_match is None:
                self._send(403, {"error": {"code": "ENDPOINT_DENIED", "message": f"Endpoint {method.upper()} {raw_target} is not allowlisted"}})
                return
            matched_proto, _matched_path = ep_match

            if method == "GET":
                if cl_values:
                    raw_cl = cl_values[0].strip(" \t")
                    if not raw_cl.isascii() or not _CONTENT_LENGTH_RE.fullmatch(raw_cl) or int(raw_cl) != 0:
                        self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "GET must not carry a request body"}})
                        return
                res = dispatcher.dispatch("GET", raw_target, None, dict(self.headers.items()), purge_vault_on_exit=True)
                self._send(res.status, res.body, res.headers)
                return

            if len(cl_values) != 1:
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Exactly one Content-Length required"}})
                return
            raw_cl = cl_values[0].strip(" \t")
            if not raw_cl.isascii() or not _CONTENT_LENGTH_RE.fullmatch(raw_cl):
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Invalid Content-Length"}})
                return
            content_len = int(raw_cl)
            if content_len <= 0:
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Empty request body"}})
                return
            req_headers = dict(self.headers.items())
            if content_len > max_body:
                self._send(413, {"error": {"code": "REQUEST_TOO_LARGE", "message": f"Body exceeds {max_body} bytes"}})
                return

            # Authenticate BEFORE reading untrusted request bodies
            preauth_id = None
            preauth_done = False
            if dispatcher.require_auth:
                preauth_id, auth_err = dispatcher.authenticate_headers(req_headers)
                if auth_err is not None:
                    dispatcher._record_audit_event("GATEWAY_AUTH_DENIED", None, {
                        "method": method.upper(), "path": _matched_path, "protocol": matched_proto,
                        "status": auth_err.status, "code": auth_err.body.get("error", {}).get("code", ""),
                    })
                    self._send(auth_err.status, auth_err.body, auth_err.headers)
                    return
                preauth_done = True

            # P1-16: Incremental read1() with per-chunk remaining monotonic deadline
            body_buf = bytearray()
            conn_sock = getattr(self, "connection", None)
            while len(body_buf) < content_len:
                rem_s = _deadline - _t_deadline.monotonic()
                if rem_s <= 0:
                    self._send(408, {"error": {"code": "REQUEST_TIMEOUT", "message": "Request deadline exceeded"}})
                    return
                if conn_sock is not None and hasattr(conn_sock, "settimeout"):
                    try:
                        conn_sock.settimeout(max(0.001, rem_s))
                    except Exception:
                        pass
                want = min(65536, content_len - len(body_buf))
                try:
                    if hasattr(self.rfile, "read1"):
                        chunk = self.rfile.read1(want)
                    else:
                        chunk = self.rfile.read(want)
                except (TimeoutError, OSError):
                    self._send(408, {"error": {"code": "REQUEST_TIMEOUT", "message": "Request deadline exceeded"}})
                    return
                if not chunk:
                    break
                body_buf.extend(chunk)
            if _deadline_exceeded():
                self._send(408, {"error": {"code": "REQUEST_TIMEOUT", "message": "Request deadline exceeded"}})
                return
            raw_body = bytes(body_buf)
            if conn_sock is not None and hasattr(conn_sock, "settimeout"):
                try:
                    conn_sock.settimeout(float(getattr(self.server, "request_deadline_s", DEFAULT_HANDLER_TIMEOUT_S)))
                except Exception:
                    pass
            if len(raw_body) != content_len:
                self._send(400, {"error": {"code": "REQUEST_FRAMING_DENIED", "message": "Truncated request body"}})
                return
            try:
                body_text = raw_body.decode("utf-8")
                parsed = parse_json_strict(body_text)
            except Exception:
                self._send(400, {"error": {"code": "REQUEST_INVALID", "message": "Invalid strict JSON request body"}})
                return
            if type(parsed) is not dict:
                self._send(400, {"error": {"code": "REQUEST_INVALID", "message": "Request body must be a JSON object"}})
                return

            # True incremental chunked SSE streaming path for live HTTP clients (TTFT == upstream first chunk!)
            is_stream_req = (
                parsed.get("stream") is True
                or _matched_path.endswith("/converse-stream")
                or _matched_path.endswith(":streamGenerateContent")
            )
            if is_stream_req and dispatcher.stream_transport is not None and hasattr(dispatcher, "open_stream"):
                stream_res = dispatcher.open_stream(
                    method,
                    raw_target,
                    parsed,
                    req_headers,
                    _preauthenticated_identity=preauth_id,
                    _already_authenticated=preauth_done,
                )
                if isinstance(stream_res, GatewayResponse):
                    self._send(stream_res.status, stream_res.body, stream_res.headers)
                    return
                if conn_sock is not None and hasattr(conn_sock, "settimeout"):
                    try:
                        conn_sock.settimeout(float(dispatcher.stream_timeout_s))
                    except Exception:
                        pass
                s_proto, s_iter, s_hdrs, s_finalize = stream_res
                self._send_stream_chunked(s_proto, s_iter, s_hdrs, on_done=s_finalize)
                return

            res = dispatcher.dispatch(
                method,
                raw_target,
                parsed,
                req_headers,
                purge_vault_on_exit=True,
                _preauthenticated_identity=preauth_id,
                _already_authenticated=preauth_done,
            )
            self._send(res.status, res.body, res.headers)
        except Exception:
            try:
                self._send(500, {"error": {"code": "INTERNAL_ERROR", "message": "Internal gateway error"}})
            except Exception:
                pass

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


class _BoundedThreadingMixin(socketserver.ThreadingMixIn):
    daemon_threads = True
    allow_reuse_address = True

    def process_request(self, request: Any, client_address: Any) -> None:
        sem: threading.BoundedSemaphore = self.concurrency_sem  # type: ignore[attr-defined]
        if not sem.acquire(blocking=False):
            busy_body = b'{"error":{"code":"SERVER_BUSY","message":"Concurrency limit"}}'
            busy_resp = (
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(busy_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + busy_body
            )
            try:
                request.sendall(busy_resp)
            except Exception:
                pass
            self.shutdown_request(request)
            return
        t = threading.Thread(target=self._bounded_thread, args=(request, client_address), daemon=True)
        try:
            t.start()
        except Exception:
            sem.release()
            self.shutdown_request(request)

    def _bounded_thread(self, request: Any, client_address: Any) -> None:
        sem: threading.BoundedSemaphore = self.concurrency_sem  # type: ignore[attr-defined]
        try:
            self.process_request_thread(request, client_address)
        finally:
            sem.release()


if hasattr(socketserver, "UnixStreamServer"):
    class _UnixThreadingHTTPServer(_BoundedThreadingMixin, socketserver.UnixStreamServer):
        request_queue_size = 128

        def finish_request(self, request: Any, client_address: Any) -> None:
            self.RequestHandlerClass(request, ("uds", 0), self)
else:
    _UnixThreadingHTTPServer = None  # type: ignore[misc,assignment]


class _LoopbackIPv4ThreadingHTTPServer(_BoundedThreadingMixin, ThreadingHTTPServer):
    request_queue_size = 128


class _LoopbackIPv6ThreadingHTTPServer(_BoundedThreadingMixin, ThreadingHTTPServer):
    address_family = socket.AF_INET6
    request_queue_size = 128


class PrivateGatewayV2Server:
    """Private backend HTTP server bound strictly to canonical numeric loopback (`127.0.0.1`/`::1`) OR `0o600` UDS."""

    def __init__(
        self,
        dispatcher: GatewayV2Dispatcher,
        *,
        host: Optional[str] = "127.0.0.1",
        port: int = 0,
        uds_path: Optional[str] = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        request_deadline_s: float = DEFAULT_HANDLER_TIMEOUT_S,
        allow_non_loopback: bool = False,
    ):
        if type(max_body_bytes) is not int or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive exact int")
        if type(max_concurrent) is not int or max_concurrent < 1:
            raise ValueError("max_concurrent must be a positive exact int")
        if request_deadline_s <= 0:
            raise ValueError("request_deadline_s must be > 0")
        self.request_deadline_s = float(request_deadline_s)
        self.allow_non_loopback = bool(allow_non_loopback)
        self._bound_uds_id: Optional[Tuple[int, int]] = None
        self._uds_lock_fd: Optional[int] = None
        if uds_path is not None:
            if type(uds_path) is not str or not uds_path or _has_cc(uds_path):
                raise ValueError("uds_path must be a non-empty control-free str")
            if ".." in uds_path.split(os.sep):
                raise ValueError("uds_path must not contain '..' traversal segments")
            if os.path.islink(uds_path):
                raise ValueError("Refusing to bind Unix Domain Socket over a symlink")
            parent = os.path.dirname(os.path.abspath(uds_path))
            pst = os.lstat(parent)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o022):
                raise ValueError(f"Unsafe UDS parent directory: {parent!r}")
            self.uds_path: Optional[str] = os.path.abspath(uds_path)
            self.host: Optional[str] = None
            self.port = 0
        else:
            raw_host = (host or "").strip()
            if raw_host.lower() == "localhost":
                raw_host = "127.0.0.1"
            canon = _canonical_loopback_ip(raw_host)
            if canon is None:
                if not self.allow_non_loopback:
                    raise ValueError(
                        f"Refusing non-loopback bind host {host!r}; use numeric '127.0.0.1', '::1', uds_path, "
                        "or allow_non_loopback=True with require_auth=True"
                    )
                if not dispatcher.require_auth or dispatcher.token_validator is None:
                    raise ValueError(
                        "Non-loopback container bind refused without require_auth=True and a configured token_validator"
                    )
                try:
                    addr = ipaddress.ip_address(raw_host)
                except ValueError as exc:
                    raise ValueError(f"Invalid non-loopback bind IP {host!r}: {exc}") from exc
                canon = str(addr)
            self.uds_path = None
            self.host = canon
            self.port = int(port)
        self.dispatcher = dispatcher
        self.max_body_bytes = max_body_bytes
        self.max_concurrent = max_concurrent
        self._server: Any = None
        self._thread: Optional[threading.Thread] = None
        self._serving_started: bool = False

    def start(self) -> None:
        if self.uds_path is not None:
            prepared, lock_fd = _acquire_uds_lock_and_prepare(self.uds_path)
            self._uds_lock_fd = lock_fd
            srv = None
            try:
                srv = _UnixThreadingHTTPServer(prepared, _GatewayV2HTTPHandler, bind_and_activate=False)
                srv.server_bind()
                # Capture socket identity immediately after bind (BEFORE chmod) so rollback owns it
                st_b = os.lstat(prepared)
                if not stat.S_ISSOCK(st_b.st_mode):
                    raise OSError("Bound path is not a Unix domain socket")
                self._bound_uds_id = (st_b.st_dev, st_b.st_ino)
                os.chmod(prepared, 0o600)
                st = os.lstat(prepared)
                if (st.st_dev, st.st_ino) != self._bound_uds_id or stat.S_IMODE(st.st_mode) != 0o600:
                    raise OSError("Failed to enforce 0o600 permissions on bound UDS")
                srv.server_activate()
                srv.dispatcher = self.dispatcher
                srv.max_body_bytes = self.max_body_bytes
                srv.request_deadline_s = self.request_deadline_s
                srv.concurrency_sem = threading.BoundedSemaphore(self.max_concurrent)
                self._server = srv
                t = threading.Thread(target=self._serve_loop, args=(srv,), daemon=True)
                self._thread = t
                t.start()
            except Exception:
                self.stop()
                raise
            return
        elif self.host == "::1":
            srv = _LoopbackIPv6ThreadingHTTPServer((self.host, self.port), _GatewayV2HTTPHandler)
            self.port = srv.server_address[1]
        else:
            srv = _LoopbackIPv4ThreadingHTTPServer((self.host, self.port), _GatewayV2HTTPHandler)
            self.port = srv.server_address[1]
        srv.dispatcher = self.dispatcher
        srv.max_body_bytes = self.max_body_bytes
        srv.request_deadline_s = self.request_deadline_s
        srv.concurrency_sem = threading.BoundedSemaphore(self.max_concurrent)
        self._server = srv
        t = threading.Thread(target=self._serve_loop, args=(srv,), daemon=True)
        self._thread = t
        try:
            t.start()
        except Exception:
            self.stop()
            raise

    def _serve_loop(self, srv: Any) -> None:
        self._serving_started = True
        try:
            srv.serve_forever()
        finally:
            self._serving_started = False

    def stop(self) -> None:
        if self._server is not None:
            if self._serving_started:
                try:
                    self._server.shutdown()
                except Exception:
                    pass
            try:
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._serving_started = False
        # Only unlink the UDS if THIS server instance bound it and (st_dev, st_ino) still match
        if self.uds_path and self._bound_uds_id is not None and os.path.lexists(self.uds_path):
            try:
                st = os.lstat(self.uds_path)
                if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == self._bound_uds_id:
                    os.unlink(self.uds_path)
            except OSError:
                pass
        self._bound_uds_id = None
        if self._uds_lock_fd is not None:
            try:
                os.close(self._uds_lock_fd)
            except OSError:
                pass
            self._uds_lock_fd = None


def parse_sse_byte_stream(
    byte_chunks: Iterable[bytes],
    *,
    protocol: str = "openai",
    max_events: int = 20_000,
    max_bytes: int = 8 * 1024 * 1024,
) -> Iterator[Dict[str, Any]]:
    """
    Incrementally parse an SSE byte stream (OpenAI or Anthropic) into strict JSON dicts.
    Skips comments and empty keepalives, merges multi-line `data:` fields, stops cleanly
    on OpenAI `data: [DONE]`, and fails closed on size/event limits or malformed JSON.
    """
    if protocol not in ("openai", "anthropic", "azure_openai", "vertex"):
        raise ValueError(f"Unsupported SSE protocol: {protocol!r}")
    decoder = __import__("codecs").getincrementaldecoder("utf-8")("strict")
    buf = ""
    total_bytes = 0
    event_count = 0
    cur_event: Optional[str] = None
    data_lines: List[str] = []
    done = False

    def _flush_event() -> Optional[Dict[str, Any]]:
        nonlocal cur_event, data_lines, event_count, done
        if not data_lines:
            cur_event = None
            return None
        payload_str = "\n".join(data_lines)
        ev_type = cur_event
        cur_event = None
        data_lines = []
        if protocol in ("openai", "azure_openai") and payload_str.strip() == "[DONE]":
            done = True
            return None
        try:
            obj = parse_json_strict(payload_str)
        except Exception as exc:
            raise GatewayValidationError(502, "UPSTREAM_SSE_INVALID", f"Malformed SSE JSON event: {exc}") from exc
        if type(obj) is not dict:
            raise GatewayValidationError(502, "UPSTREAM_SSE_INVALID", "SSE data payload must be a JSON object")
        if protocol == "anthropic" and ev_type and "type" not in obj:
            obj["type"] = ev_type
        event_count += 1
        if event_count > max_events:
            raise GatewayValidationError(502, "STREAM_LIMIT_EXCEEDED", f"SSE stream exceeded {max_events} events")
        return obj

    def _handle_line(raw_line: str) -> Optional[Dict[str, Any]]:
        nonlocal cur_event
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if line == "":
            return _flush_event()
        if line.startswith(":"):
            return None
        if line.startswith("event:"):
            cur_event = line[6:].lstrip(" ")
            return None
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
            return None
        return None

    for chunk in byte_chunks:
        if not chunk:
            continue
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise GatewayValidationError(502, "STREAM_LIMIT_EXCEEDED", f"SSE stream exceeded {max_bytes} bytes")
        try:
            buf += decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            raise GatewayValidationError(502, "UPSTREAM_SSE_INVALID", f"Invalid UTF-8 in SSE stream: {exc}") from exc
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            ev = _handle_line(line)
            if ev is not None:
                yield ev
            if done:
                return

    try:
        buf += decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        raise GatewayValidationError(502, "UPSTREAM_SSE_INVALID", f"Truncated UTF-8 in SSE stream: {exc}") from exc
    if buf:
        ev = _handle_line(buf)
        if ev is not None:
            yield ev
        if done:
            return
    tail_ev = _flush_event()
    if tail_ev is not None:
        yield tail_ev


def make_pinned_sse_stream_transport(
    egress_adapter: PinnedEgressHTTPAdapter,
    route_url_resolver: Callable[[str], str],
    route_auth_headers_resolver: Optional[Callable[..., Dict[str, str]]] = None,
    *,
    max_events: int = 20_000,
    max_bytes: int = 8 * 1024 * 1024,
) -> Callable[[str, str, Dict[str, Any], Dict[str, str]], Iterator[Dict[str, Any]]]:
    """
    Build a TRUE incremental `GatewayV2Dispatcher(stream_transport=...)` backed by
    `PinnedEgressHTTPAdapter.request_stream()` (zero full-response buffering).
    Automatically decodes OpenAI/Anthropic/Azure/Vertex SSE streams AND AWS Bedrock
    binary event-stream frames (`converse-stream`).
    """
    def _transport(
        route_id: str,
        protocol: str,
        masked_body: Dict[str, Any],
        safe_headers: Dict[str, str],
    ) -> Iterator[Dict[str, Any]]:
        url = route_url_resolver(route_id)
        body_bytes = json.dumps(masked_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        hdrs = dict(safe_headers)
        hdrs["Content-Type"] = "application/json"
        is_bedrock = protocol == "bedrock" or url.endswith("/converse-stream")
        hdrs["Accept"] = "application/vnd.amazon.eventstream" if is_bedrock else "text/event-stream"
        if route_auth_headers_resolver is not None:
            try:
                auth_hdrs = route_auth_headers_resolver(route_id, "POST", url, body_bytes, hdrs)
            except TypeError:
                auth_hdrs = route_auth_headers_resolver(route_id)
            if not isinstance(auth_hdrs, Mapping):
                raise GatewayValidationError(503, "AUTH_HEADER_ERROR", "Invalid route auth headers")
            for k, v in auth_hdrs.items():
                hdrs[str(k)] = str(v)

        meta: Dict[str, Any] = {}
        raw_stream = egress_adapter.request_stream(
            "POST",
            url,
            headers=hdrs,
            body=body_bytes,
            max_response_bytes=max_bytes,
            meta_out=meta,
        )
        # Status check runs SYNCHRONOUSLY because request_stream() performed the handshake eagerly
        status = int(meta.get("status", 200))
        if status != 200:
            close_fn = getattr(raw_stream, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
            if status in (401, 403):
                raise GatewayValidationError(
                    502,
                    "UPSTREAM_AUTH_ERROR",
                    f"Upstream streaming route {route_id!r} returned HTTP {status}",
                )
            raise GatewayValidationError(
                status if 400 <= status < 500 else 502,
                "UPSTREAM_STREAM_ERROR",
                f"Upstream streaming route {route_id!r} returned HTTP {status}",
            )

        def _iter_events() -> Iterator[Dict[str, Any]]:
            it = iter(raw_stream)
            try:
                if is_bedrock:
                    try:
                        from cloud_auth import parse_aws_eventstream_chunks
                    except ImportError:
                        from hypergate.cloud_auth import parse_aws_eventstream_chunks
                    yield from parse_aws_eventstream_chunks(
                        it, max_events=max_events, max_bytes=max_bytes
                    )
                else:
                    sse_proto = (
                        "openai"
                        if url.endswith("/endpoints/openapi/chat/completions")
                        else (protocol if protocol in ("anthropic", "vertex", "azure_openai") else "openai")
                    )
                    yield from parse_sse_byte_stream(
                        it,
                        protocol=sse_proto,
                        max_events=max_events,
                        max_bytes=max_bytes,
                    )
            finally:
                close_fn = getattr(it, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass

        return _iter_events()

    return _transport


__all__ = [
    "GatewayValidationError",
    "sanitize_inbound_headers",
    "validate_openai_chat_request",
    "validate_anthropic_messages_request",
    "mask_provider_request",
    "parse_sse_byte_stream",
    "make_pinned_sse_stream_transport",
    "UpstreamAttemptResult",
    "GatewayResponse",
    "GatewayV2Dispatcher",
    "PrivateGatewayV2Server",
]
