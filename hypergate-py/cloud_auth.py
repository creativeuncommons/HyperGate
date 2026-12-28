#!/usr/bin/env python3
"""
HyperGate v2.1 — Native Cloud LLM Auth & Bedrock Event-Stream Framing
=====================================================================
100% Python standard-library core supporting:
- **AWS Bedrock SigV4 (`sign_aws_sigv4_headers`)**: canonical `AWS4-HMAC-SHA256`
  request signing for static IAM keys and STS session tokens (`x-amz-security-token`).
- **AWS Binary Event-Stream Decoder (`parse_aws_eventstream_chunks`)**: pure-stdlib
  (`struct`, `zlib.crc32`) decoder for Bedrock `/model/{id}/converse-stream` frames.
- **Azure OpenAI Auth (`build_azure_openai_headers`, `validate_azure_api_version`)**:
  strict `api-version` validation and `api-key` or Entra `Authorization: Bearer`.
- **Google Vertex AI OAuth2 (`VertexOAuthTokenProvider`)**: thread-safe cached token
  provider with proactive refresh before expiry:
    1. Explicit callback or `GOOGLE_OAUTH_ACCESS_TOKEN` env var (pure stdlib)
    2. GCE / GKE / Cloud Run Metadata Server (`Metadata-Flavor: Google`, pure stdlib)
    3. Service Account JSON (`GOOGLE_APPLICATION_CREDENTIALS`) RS256 JWT assertion
       exchanged at `https://oauth2.googleapis.com/token` (lazy-imports optional
       `cryptography` from `creativeuncommons-zerostack[enterprise]`).

Zero third-party runtime dependencies in core: 100% Python standard library.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Tuple


_AZURE_API_VERSION_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(-[a-z]+)?$")
_BEDROCK_MODEL_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,256}$")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DEFAULT_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
)
_DEFAULT_GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
_DEFAULT_VERTEX_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


class CloudAuthError(RuntimeError):
    """Raised when cloud LLM authentication or event-stream framing fails closed."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _canonical_uri(path: str) -> str:
    if not path:
        return "/"
    segs = path.split("/")
    encoded = [urllib.parse.quote(s, safe="-_.~") for s in segs]
    out = "/".join(encoded)
    return out if out.startswith("/") else "/" + out


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    encoded = sorted(
        (
            urllib.parse.quote(k, safe="-_.~"),
            urllib.parse.quote(v, safe="-_.~"),
        )
        for k, v in pairs
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def sign_aws_sigv4_headers(
    *,
    method: str,
    url: str,
    body: bytes,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str = "bedrock",
    session_token: Optional[str] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
    amz_date: Optional[str] = None,
) -> Dict[str, str]:
    """
    Compute canonical AWS SigV4 (`AWS4-HMAC-SHA256`) authentication headers.
    Pure Python standard library — zero `boto3` dependency.

    Returns a dict containing `Authorization`, `x-amz-date`, `x-amz-content-sha256`,
    and (when provided) `x-amz-security-token` plus any `extra_headers` signed.
    """
    if not access_key_id or not secret_access_key or not region or not service:
        raise CloudAuthError("SIGV4_CONFIG_INVALID", "AWS access_key_id, secret_access_key, region, and service are required")
    parts = urllib.parse.urlsplit(url)
    host = parts.netloc
    if not host:
        raise CloudAuthError("SIGV4_URL_INVALID", f"Missing host in AWS URL: {url!r}")

    if amz_date is None:
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    elif not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", amz_date):
        raise CloudAuthError("SIGV4_DATE_INVALID", f"Invalid x-amz-date format: {amz_date!r}")
    date_stamp = amz_date[:8]

    payload_hash = hashlib.sha256(body or b"").hexdigest()
    sign_hdrs: Dict[str, str] = {}
    if extra_headers:
        for k, v in extra_headers.items():
            kl = k.strip().lower()
            if kl in ("content-type", "accept") or kl.startswith("x-amz-"):
                sign_hdrs[kl] = " ".join(str(v).strip().split())
    sign_hdrs["host"] = host
    sign_hdrs["x-amz-content-sha256"] = payload_hash
    sign_hdrs["x-amz-date"] = amz_date
    if session_token:
        sign_hdrs["x-amz-security-token"] = session_token.strip()

    sorted_keys = sorted(sign_hdrs.keys())
    canonical_headers = "".join(f"{k}:{sign_hdrs[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join([
        method.upper(),
        _canonical_uri(parts.path or "/"),
        _canonical_query(parts.query),
        canonical_headers,
        signed_headers,
        payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        algorithm,
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    out = {
        "Authorization": auth_header,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
    }
    if session_token:
        out["x-amz-security-token"] = session_token.strip()
    return out


def encode_aws_eventstream_frame(headers: Mapping[str, str], payload: bytes) -> bytes:
    """
    Encode a single AWS binary event-stream frame with string headers (type 7)
    and verified prelude/message CRC32 checksums (used by unit tests & mock servers).
    """
    hdr_buf = bytearray()
    for k, v in headers.items():
        kb = k.encode("utf-8")
        vb = v.encode("utf-8")
        hdr_buf.append(len(kb))
        hdr_buf.extend(kb)
        hdr_buf.append(7)  # string value type
        hdr_buf.extend(struct.pack(">H", len(vb)))
        hdr_buf.extend(vb)
    total_len = 12 + len(hdr_buf) + len(payload) + 4
    prelude = struct.pack(">II", total_len, len(hdr_buf))
    prelude_crc = struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF)
    body = prelude + prelude_crc + bytes(hdr_buf) + payload
    msg_crc = struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    return body + msg_crc


def _decode_eventstream_headers(raw_hdrs: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    pos = 0
    n = len(raw_hdrs)
    while pos < n:
        if pos + 1 > n:
            raise CloudAuthError("EVENTSTREAM_INVALID", "Truncated header name length")
        name_len = raw_hdrs[pos]
        pos += 1
        if pos + name_len + 1 > n:
            raise CloudAuthError("EVENTSTREAM_INVALID", "Truncated header name or value type")
        name = raw_hdrs[pos : pos + name_len].decode("utf-8", errors="strict")
        pos += name_len
        vtype = raw_hdrs[pos]
        pos += 1
        if vtype == 0:
            out[name] = True
        elif vtype == 1:
            out[name] = False
        elif vtype == 2:
            out[name] = struct.unpack_from(">b", raw_hdrs, pos)[0]
            pos += 1
        elif vtype == 3:
            out[name] = struct.unpack_from(">h", raw_hdrs, pos)[0]
            pos += 2
        elif vtype == 4:
            out[name] = struct.unpack_from(">i", raw_hdrs, pos)[0]
            pos += 4
        elif vtype in (5, 8):
            out[name] = struct.unpack_from(">q", raw_hdrs, pos)[0]
            pos += 8
        elif vtype == 6:
            blen = struct.unpack_from(">H", raw_hdrs, pos)[0]
            pos += 2
            if pos + blen > n:
                raise CloudAuthError("EVENTSTREAM_INVALID", "Truncated byte-array header")
            out[name] = raw_hdrs[pos : pos + blen]
            pos += blen
        elif vtype == 7:
            slen = struct.unpack_from(">H", raw_hdrs, pos)[0]
            pos += 2
            if pos + slen > n:
                raise CloudAuthError("EVENTSTREAM_INVALID", "Truncated string header")
            out[name] = raw_hdrs[pos : pos + slen].decode("utf-8", errors="strict")
            pos += slen
        elif vtype == 9:
            if pos + 16 > n:
                raise CloudAuthError("EVENTSTREAM_INVALID", "Truncated UUID header")
            out[name] = raw_hdrs[pos : pos + 16].hex()
            pos += 16
        else:
            raise CloudAuthError("EVENTSTREAM_INVALID", f"Unsupported AWS event-stream header type {vtype}")
    return out


def parse_aws_eventstream_chunks(
    byte_chunks: Iterator[bytes],
    *,
    max_events: int = 20_000,
    max_bytes: int = 8 * 1024 * 1024,
    max_frame_bytes: int = 1024 * 1024,
) -> Iterator[Dict[str, Any]]:
    """
    Incrementally decode AWS binary event-stream frames into JSON event dicts
    (validates both prelude and full-message CRC32 checksums).
    """
    buf = bytearray()
    events_seen = 0
    bytes_seen = 0

    for chunk in byte_chunks:
        if not chunk:
            continue
        bytes_seen += len(chunk)
        if bytes_seen > max_bytes:
            raise CloudAuthError("STREAM_LIMIT_EXCEEDED", f"Bedrock event-stream exceeded {max_bytes} bytes")
        buf.extend(chunk)
        while len(buf) >= 12:
            total_len, hdr_len = struct.unpack_from(">II", buf, 0)
            if total_len < 16 or total_len > max_frame_bytes or hdr_len > total_len - 16:
                raise CloudAuthError("EVENTSTREAM_INVALID", f"Invalid frame lengths total={total_len} hdr={hdr_len}")
            if len(buf) < total_len:
                break
            frame = bytes(buf[:total_len])
            del buf[:total_len]
            prelude_crc_got = struct.unpack_from(">I", frame, 8)[0]
            prelude_crc_exp = zlib.crc32(frame[:8]) & 0xFFFFFFFF
            if prelude_crc_got != prelude_crc_exp:
                raise CloudAuthError("EVENTSTREAM_CRC_MISMATCH", "AWS event-stream prelude CRC32 mismatch")
            msg_crc_got = struct.unpack_from(">I", frame, total_len - 4)[0]
            msg_crc_exp = zlib.crc32(frame[: total_len - 4]) & 0xFFFFFFFF
            if msg_crc_got != msg_crc_exp:
                raise CloudAuthError("EVENTSTREAM_CRC_MISMATCH", "AWS event-stream message CRC32 mismatch")

            hdrs = _decode_eventstream_headers(frame[12 : 12 + hdr_len])
            payload = frame[12 + hdr_len : total_len - 4]
            events_seen += 1
            if events_seen > max_events:
                raise CloudAuthError("STREAM_LIMIT_EXCEEDED", f"Bedrock event-stream exceeded {max_events} events")
            ev_type = str(hdrs.get(":event-type") or hdrs.get(":exception-type") or "message")
            msg_type = str(hdrs.get(":message-type") or "event")
            if payload:
                try:
                    parsed = json.loads(payload.decode("utf-8"))
                except Exception as exc:
                    raise CloudAuthError("EVENTSTREAM_INVALID", f"Malformed JSON payload in frame {ev_type!r}: {exc}") from exc
                if isinstance(parsed, dict):
                    parsed.setdefault("_event_type", ev_type)
                    parsed.setdefault("_message_type", msg_type)
                    yield parsed
                else:
                    yield {"_event_type": ev_type, "_message_type": msg_type, "data": parsed}
            else:
                yield {"_event_type": ev_type, "_message_type": msg_type}

    if buf:
        raise CloudAuthError("EVENTSTREAM_INVALID", f"Truncated AWS event-stream trailing bytes ({len(buf)} bytes)")


def validate_azure_api_version(api_version: str) -> str:
    v = str(api_version or "").strip()
    if not _AZURE_API_VERSION_RE.fullmatch(v):
        raise CloudAuthError("AZURE_API_VERSION_INVALID", f"Invalid Azure api-version: {api_version!r}")
    return v


def build_azure_openai_headers(
    *,
    api_key: Optional[str] = None,
    entra_bearer_token: Optional[str] = None,
) -> Dict[str, str]:
    if api_key:
        return {"api-key": api_key.strip()}
    if entra_bearer_token:
        return {"Authorization": f"Bearer {entra_bearer_token.strip()}"}
    raise CloudAuthError("AZURE_AUTH_MISSING", "Azure OpenAI requires api_key or entra_bearer_token")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _default_metadata_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, headers=dict(headers), method="GET")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(65536)


def _default_token_poster(url: str, body: bytes, headers: Mapping[str, str], timeout_s: float) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(65536)


class AWSCredentialsProvider:
    """
    Thread-safe refreshable AWS credential provider supporting static env/STS keys
    or a custom refresh callback (e.g., IRSA / EKS Pod Identity / EC2 IMDSv2).
    """

    def __init__(
        self,
        *,
        refresh_fn: Optional[Callable[[], Tuple[str, str, Optional[str], float]]] = None,
        refresh_margin_s: float = 120.0,
        clock: Optional[Callable[[], float]] = None,
    ):
        self._lock = threading.Lock()
        self._refresh_fn = refresh_fn
        self._refresh_margin_s = float(refresh_margin_s)
        self._clock = clock or time.time
        self._cached: Optional[Tuple[str, str, Optional[str]]] = None
        self._expires_at: float = 0.0

    def get_credentials(self) -> Tuple[str, str, Optional[str]]:
        now = self._clock()
        with self._lock:
            if self._cached is not None and now < (self._expires_at - self._refresh_margin_s):
                return self._cached
            if self._refresh_fn is not None:
                ak, sk, tok, exp = self._refresh_fn()
                if not ak or not sk:
                    raise CloudAuthError("AWS_AUTH_MISSING", "refresh_fn returned empty AWS credentials")
                self._cached = (str(ak), str(sk), str(tok) if tok else None)
                self._expires_at = float(exp)
                return self._cached
            ak = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
            sk = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
            tok = os.environ.get("AWS_SESSION_TOKEN", "").strip() or None
            if not ak or not sk:
                raise CloudAuthError("AWS_AUTH_MISSING", "Missing AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY")
            return ak, sk, tok

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None
            self._expires_at = 0.0


class VertexOAuthTokenProvider:
    """
    Thread-safe cached Google Vertex AI OAuth2 token provider supporting:
      1. Explicit `token_fn` callback or `GOOGLE_OAUTH_ACCESS_TOKEN` env var (pure stdlib)
      2. GCE / GKE / Cloud Run Metadata Server (`Metadata-Flavor: Google`, pure stdlib)
      3. Service Account JSON (`GOOGLE_APPLICATION_CREDENTIALS`) RS256 JWT assertion
         exchanged at `https://oauth2.googleapis.com/token` (lazy-imports `cryptography`)
    """

    def __init__(
        self,
        *,
        static_token: Optional[str] = None,
        token_fn: Optional[Callable[[], Tuple[str, float]]] = None,
        service_account_path: Optional[str] = None,
        service_account_info: Optional[Mapping[str, Any]] = None,
        scope: str = _DEFAULT_VERTEX_SCOPE,
        use_metadata_server: bool = False,
        metadata_url: str = _DEFAULT_METADATA_TOKEN_URL,
        metadata_fetcher: Optional[Callable[[str, Mapping[str, str], float], Tuple[int, bytes]]] = None,
        token_poster: Optional[Callable[[str, bytes, Mapping[str, str], float], Tuple[int, bytes]]] = None,
        egress_adapter: Optional[Any] = None,
        refresh_margin_s: float = 120.0,
        timeout_s: float = 10.0,
        clock: Optional[Callable[[], float]] = None,
    ):
        self._lock = threading.Lock()
        self._static_token = static_token
        self._token_fn = token_fn
        self._sa_path = service_account_path
        self._sa_info = dict(service_account_info) if service_account_info is not None else None
        self._scope = scope
        self._use_metadata = use_metadata_server
        self._metadata_url = metadata_url
        self._metadata_fetcher = metadata_fetcher or _default_metadata_fetcher
        self._egress_adapter = egress_adapter
        if token_poster is not None:
            self._token_poster = token_poster
        elif egress_adapter is not None:
            def _pinned_post(url: str, body: bytes, headers: Mapping[str, str], _timeout_s: float) -> Tuple[int, bytes]:
                resp = egress_adapter.request("POST", url, headers=dict(headers), body=body)
                return int(resp.status), bytes(resp.body)
            self._token_poster = _pinned_post
        else:
            self._token_poster = _default_token_poster
        self._refresh_margin_s = float(refresh_margin_s)
        self._timeout_s = float(timeout_s)
        self._clock = clock or time.time
        self._cached_token: Optional[str] = None
        self._cached_expires_at: float = 0.0

    def get_token(self) -> str:
        now = self._clock()
        with self._lock:
            if self._cached_token and now < (self._cached_expires_at - self._refresh_margin_s):
                return self._cached_token
            tok, exp = self._fetch_token_unlocked(now)
            self._cached_token = tok
            self._cached_expires_at = exp
            return tok

    def invalidate(self) -> None:
        with self._lock:
            self._cached_token = None
            self._cached_expires_at = 0.0

    def _fetch_token_unlocked(self, now: float) -> Tuple[str, float]:
        if self._token_fn is not None:
            tok, exp = self._token_fn()
            if not tok:
                raise CloudAuthError("VERTEX_AUTH_FAILED", "Custom token_fn returned empty token")
            return str(tok), float(exp)

        if self._static_token:
            return self._static_token.strip(), now + 3600.0

        env_tok = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
        if env_tok and self._sa_info is None and not self._sa_path and not self._use_metadata:
            return env_tok, now + 3000.0

        sa_info = self._sa_info
        sa_path = self._sa_path or ("" if self._use_metadata else os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip())
        if sa_info is None and sa_path:
            p = Path(sa_path)
            if not p.is_file():
                raise CloudAuthError("VERTEX_SA_MISSING", f"Service account JSON not found: {sa_path}")
            sa_info = json.loads(p.read_text(encoding="utf-8"))

        if sa_info is not None:
            return self._exchange_service_account_jwt(sa_info, now)

        if self._use_metadata:
            return self._fetch_metadata_token(now)

        if env_tok:
            return env_tok, now + 3000.0

        raise CloudAuthError(
            "VERTEX_AUTH_MISSING",
            "No Vertex AI credentials configured (set token_fn, GOOGLE_OAUTH_ACCESS_TOKEN, "
            "GOOGLE_APPLICATION_CREDENTIALS, or use_metadata_server=True)",
        )

    def _fetch_metadata_token(self, now: float) -> Tuple[str, float]:
        try:
            status, raw = self._metadata_fetcher(
                self._metadata_url, {"Metadata-Flavor": "Google"}, self._timeout_s
            )
        except Exception as exc:
            raise CloudAuthError("VERTEX_METADATA_ERROR", f"Metadata server token fetch failed: {exc}") from exc
        if status != 200:
            raise CloudAuthError("VERTEX_METADATA_ERROR", f"Metadata server returned HTTP {status}")
        data = json.loads(raw.decode("utf-8"))
        tok = str(data.get("access_token") or "")
        exp_in = float(data.get("expires_in") or 3600.0)
        if not tok:
            raise CloudAuthError("VERTEX_METADATA_ERROR", "Metadata server response missing access_token")
        return tok, now + exp_in

    def _exchange_service_account_jwt(self, sa: Mapping[str, Any], now: float) -> Tuple[str, float]:
        import importlib
        try:
            hashes = importlib.import_module("cryptography.hazmat.primitives.hashes")
            serialization = importlib.import_module("cryptography.hazmat.primitives.serialization")
            padding = importlib.import_module("cryptography.hazmat.primitives.asymmetric.padding")
        except ImportError as exc:
            raise CloudAuthError(
                "ENTERPRISE_EXTRA_MISSING",
                "Service Account RS256 JWT signing requires `pip install 'creativeuncommons-zerostack[enterprise]'` (cryptography)",
            ) from exc

        client_email = str(sa.get("client_email") or "")
        private_key_pem = str(sa.get("private_key") or "")
        token_uri = str(sa.get("token_uri") or _DEFAULT_GOOGLE_TOKEN_URI)
        if not client_email or not private_key_pem:
            raise CloudAuthError("VERTEX_SA_INVALID", "Service account JSON missing client_email or private_key")

        iat = int(now)
        header = {"alg": "RS256", "typ": "JWT"}
        if sa.get("private_key_id"):
            header["kid"] = str(sa["private_key_id"])
        claims = {
            "iss": client_email,
            "scope": self._scope,
            "aud": token_uri,
            "iat": iat,
            "exp": iat + 3600,
        }
        signing_input = (
            f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
            f"{_b64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
        )
        priv_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        sig = priv_key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        assertion = f"{signing_input}.{_b64url(sig)}"

        form_body = urllib.parse.urlencode({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }).encode("utf-8")
        try:
            status, raw = self._token_poster(
                token_uri,
                form_body,
                {"Content-Type": "application/x-www-form-urlencoded"},
                self._timeout_s,
            )
        except urllib.error.HTTPError as exc:
            raise CloudAuthError("VERTEX_TOKEN_EXCHANGE_FAILED", f"OAuth2 token exchange HTTP {exc.code}") from exc
        except Exception as exc:
            raise CloudAuthError("VERTEX_TOKEN_EXCHANGE_FAILED", f"OAuth2 token exchange failed: {exc}") from exc
        if status != 200:
            raise CloudAuthError("VERTEX_TOKEN_EXCHANGE_FAILED", f"OAuth2 token exchange returned HTTP {status}")
        data = json.loads(raw.decode("utf-8"))
        tok = str(data.get("access_token") or "")
        exp_in = float(data.get("expires_in") or 3600.0)
        if not tok:
            raise CloudAuthError("VERTEX_TOKEN_EXCHANGE_FAILED", "OAuth2 response missing access_token")
        return tok, now + exp_in


def build_provider_auth_headers(
    *,
    provider: str,
    method: str,
    url: str,
    body: bytes,
    api_key: Optional[str] = None,
    entra_bearer_token: Optional[str] = None,
    region: str = "us-east-1",
    aws_secret_key: Optional[str] = None,
    aws_session_token: Optional[str] = None,
    aws_credentials_provider: Optional[AWSCredentialsProvider] = None,
    vertex_token_provider: Optional[VertexOAuthTokenProvider] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Dispatch provider-native authentication headers cleanly by `provider` name."""
    p = provider.strip().lower()
    if p in ("anthropic", "claude"):
        if not api_key:
            return {}
        return {"x-api-key": api_key.strip(), "anthropic-version": "2023-06-01"}
    if p in ("azure", "azure_openai", "azure-openai"):
        return build_azure_openai_headers(api_key=api_key, entra_bearer_token=entra_bearer_token)
    if p in ("bedrock", "aws_bedrock", "aws-bedrock"):
        if aws_credentials_provider is not None:
            ak, sk, st = aws_credentials_provider.get_credentials()
        else:
            ak, sk, st = api_key or "", aws_secret_key or "", aws_session_token
        if not ak or not sk:
            raise CloudAuthError("SIGV4_CONFIG_INVALID", "Bedrock requires AWS access key and secret key")
        return sign_aws_sigv4_headers(
            method=method,
            url=url,
            body=body,
            access_key_id=ak,
            secret_access_key=sk,
            region=region,
            service="bedrock",
            session_token=st,
            extra_headers=extra_headers,
        )
    if p in ("vertex", "vertex_ai", "google_vertex"):
        if vertex_token_provider is None:
            raise CloudAuthError("VERTEX_AUTH_MISSING", "Vertex AI route requires VertexOAuthTokenProvider")
        return {"Authorization": f"Bearer {vertex_token_provider.get_token()}"}
    # Default OpenAI-compatible Bearer auth
    if not api_key:
        return {}
    return {"Authorization": f"Bearer {api_key.strip()}"}


__all__ = [
    "CloudAuthError",
    "AWSCredentialsProvider",
    "sign_aws_sigv4_headers",
    "encode_aws_eventstream_frame",
    "parse_aws_eventstream_chunks",
    "validate_azure_api_version",
    "build_azure_openai_headers",
    "VertexOAuthTokenProvider",
    "build_provider_auth_headers",
]
