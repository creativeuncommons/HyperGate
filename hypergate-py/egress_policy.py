#!/usr/bin/env python3
"""
HyperGate v2.0 — IP-Pinned EgressPolicy & Isolated Transport Adapter
====================================================================
Client-side defense-in-depth egress adapter (`ADR-018` Decision 7):
- Primary guarantee remains network-layer VPC default-deny egress.
- Resolves DNS **once** per connection attempt; validates **all** returned IPv4/IPv6
  addresses against configured CIDRs (unmapping IPv4-mapped IPv6 `::ffff:x.x.x.x`).
- Connects TCP directly to the validated pinned IP while preserving original hostname
  for TLS SNI, X.509 certificate verification, and HTTP `Host`.
- Completely disables HTTP redirects (0 redirected connection attempts) and ignores
  ambient `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables.
- Rejects `CONNECT`, URL userinfo, and CRLF/control chars in hosts, paths, and headers.
- Invalidates all pooled/cached connections immediately whenever `policy_revision` changes.

Zero third-party runtime dependencies: 100% Python standard library.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

_ASCII_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_HTTP_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST"})
_FORBIDDEN_REQUEST_HEADERS = frozenset({
    "host",
    "proxy-authorization",
    "proxy-connection",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
})
_MAX_IDLE_CONN_AGE_S = 30.0
_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class EgressError(RuntimeError):
    """Raised when client-side egress policy blocks a connection attempt."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class EgressRedirectError(EgressError):
    """Raised immediately when an upstream responds with an HTTP 3xx redirect (zero follow-up connects)."""


class EgressPostFirstByteError(EgressError):
    """Raised when an upstream I/O error occurs AFTER response headers were received (no failover allowed)."""


def _has_cc(s: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in s)


def _normalize_ip(raw_ip: str) -> _IPAddress:
    if type(raw_ip) is not str or not raw_ip or _has_cc(raw_ip):
        raise ValueError(f"Invalid IP literal: {raw_ip!r}")
    # Strip IPv6 zone ID if present — zone-scoped addresses are not portable across CIDR rules
    if "%" in raw_ip:
        raise ValueError(f"IPv6 zone identifiers are forbidden: {raw_ip!r}")
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _validate_host_pattern(pat: str) -> str:
    if type(pat) is not str or not pat or _has_cc(pat) or not pat.isascii():
        raise ValueError(f"Invalid host pattern: {pat!r}")
    low = pat.lower()
    if low.startswith("*."):
        suffix = low[2:]
        if not suffix or "*" in suffix or not _ASCII_HOST_RE.fullmatch(suffix):
            raise ValueError(f"Invalid wildcard host pattern: {pat!r}")
        return low
    if "*" in low:
        raise ValueError(f"Wildcard allowed only as leading '*.': {pat!r}")
    # Allow literal IP addresses or valid ASCII hostnames
    try:
        ipaddress.ip_address(low)
        return low
    except ValueError:
        pass
    if not _ASCII_HOST_RE.fullmatch(low):
        raise ValueError(f"Invalid ASCII hostname pattern: {pat!r}")
    return low


def _host_matches_pattern(host_low: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host_low.endswith("." + suffix) and len(host_low) > len(suffix) + 1
    return host_low == pattern


@dataclass(frozen=True)
class EgressRule:
    """Allowlist rule permitting egress to matched hosts/ports iff ALL resolved IPs fall inside `allowed_cidrs`."""

    allowed_cidrs: Tuple[str, ...] = ()
    allowed_hosts: Optional[Tuple[str, ...]] = None
    allowed_ports: Tuple[int, ...] = (443,)
    allow_http_plaintext: bool = False

    def __post_init__(self) -> None:
        if type(self.allow_http_plaintext) is not bool:
            raise ValueError("allow_http_plaintext must be a real bool")
        if type(self.allowed_cidrs) not in (list, tuple, set, frozenset):
            raise ValueError("allowed_cidrs must be a sequence/set of CIDR strings")
        parsed_cidrs: List[_IPNetwork] = []
        norm_cidrs: List[str] = []
        for c in self.allowed_cidrs:
            if type(c) is not str or not c or _has_cc(c):
                raise ValueError(f"Invalid CIDR entry: {c!r}")
            net = ipaddress.ip_network(c, strict=False)
            parsed_cidrs.append(net)
            norm_cidrs.append(str(net))
        object.__setattr__(self, "allowed_cidrs", tuple(norm_cidrs))
        object.__setattr__(self, "_parsed_networks", tuple(parsed_cidrs))

        if self.allowed_hosts is not None:
            if type(self.allowed_hosts) not in (list, tuple, set, frozenset):
                raise ValueError("allowed_hosts must be None or a sequence/set of host patterns")
            norm_hosts = tuple(_validate_host_pattern(h) for h in self.allowed_hosts)
            object.__setattr__(self, "allowed_hosts", norm_hosts)

        if type(self.allowed_ports) not in (list, tuple, set, frozenset):
            raise ValueError("allowed_ports must be a sequence/set of ints")
        ports: List[int] = []
        for p in self.allowed_ports:
            if type(p) is not int or p < 1 or p > 65535:
                raise ValueError(f"Invalid egress port: {p!r}")
            ports.append(p)
        object.__setattr__(self, "allowed_ports", tuple(ports))

    def matches_target(self, host_low: str, port: int, scheme: str) -> bool:
        if scheme == "http" and not self.allow_http_plaintext:
            return False
        if port not in self.allowed_ports:
            return False
        if self.allowed_hosts is not None:
            if not any(_host_matches_pattern(host_low, pat) for pat in self.allowed_hosts):
                return False
        return True

    def permits_ip(self, addr: _IPAddress) -> bool:
        nets: Tuple[_IPNetwork, ...] = getattr(self, "_parsed_networks", ())
        for net in nets:
            if net.version == addr.version and addr in net:
                return True
            # Match IPv4 ONLY against IPv6 CIDRs strictly within ::ffff:0:0/96
            # (prevents ::/0 from silently admitting every IPv4 address including 169.254.169.254)
            if (
                isinstance(net, ipaddress.IPv6Network)
                and addr.version == 4
                and net.subnet_of(_IPV4_MAPPED_V6_NET)
            ):
                mapped = ipaddress.IPv6Address(f"::ffff:{addr}")
                if mapped in net:
                    return True
        return False


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    error_code: Optional[str]
    pinned_ip: Optional[str]
    reason: str
    policy_revision: int


class EgressPolicy:
    """Default-deny egress policy validating hostname, port, scheme, and ALL resolved IPs."""

    def __init__(
        self,
        rules: Sequence[EgressRule] = (),
        *,
        policy_revision: int = 1,
        ip_family: str = "any",
    ):
        if type(policy_revision) is not int or policy_revision < 1:
            raise ValueError("policy_revision must be an exact int >= 1")
        if ip_family not in ("any", "ipv4", "ipv6"):
            raise ValueError("ip_family must be 'any', 'ipv4', or 'ipv6'")
        if type(rules) not in (list, tuple):
            raise ValueError("rules must be a list or tuple of EgressRule")
        for r in rules:
            if not isinstance(r, EgressRule):
                raise TypeError("Expected EgressRule instances")
        self.rules: Tuple[EgressRule, ...] = tuple(rules)
        self.policy_revision: int = policy_revision
        self.ip_family: str = ip_family

    def validate_resolved_ips(
        self,
        host: str,
        port: int,
        scheme: str,
        resolved_ips: Sequence[str],
    ) -> EgressDecision:
        if type(scheme) is not str or scheme not in ("https", "http"):
            return EgressDecision(False, "EGRESS_SCHEME_DENIED", None, f"Disallowed scheme: {scheme!r}", self.policy_revision)
        if type(port) is not int or port < 1 or port > 65535:
            return EgressDecision(False, "EGRESS_PORT_DENIED", None, f"Invalid port: {port!r}", self.policy_revision)
        if type(host) is not str or not host or _has_cc(host) or any(c.isspace() for c in host) or "@" in host:
            return EgressDecision(False, "EGRESS_HOST_DENIED", None, "Invalid or unsafe host", self.policy_revision)
        host_low = host.strip("[]").lower()
        if not host_low or not host_low.isascii():
            return EgressDecision(False, "EGRESS_HOST_DENIED", None, "Host must be non-empty ASCII", self.policy_revision)
        # Validate host syntax (IP literal or ASCII hostname)
        host_ip: Optional[_IPAddress] = None
        try:
            host_ip = _normalize_ip(host_low)
        except ValueError:
            if not _ASCII_HOST_RE.fullmatch(host_low):
                return EgressDecision(False, "EGRESS_HOST_DENIED", None, "Malformed hostname", self.policy_revision)

        if not self.rules:
            return EgressDecision(False, "EGRESS_DEFAULT_DENY", None, "Empty EgressPolicy denies all outbound targets", self.policy_revision)

        matching_rules = [r for r in self.rules if r.matches_target(host_low, port, scheme)]
        if not matching_rules:
            return EgressDecision(False, "EGRESS_HOST_DENIED", None, "Target host/port/scheme not permitted by EgressPolicy", self.policy_revision)

        if not resolved_ips:
            return EgressDecision(False, "EGRESS_DNS_EMPTY", None, "DNS resolution returned no IP addresses", self.policy_revision)

        parsed_addrs: List[_IPAddress] = []
        for raw_ip in resolved_ips:
            try:
                addr = _normalize_ip(raw_ip)
            except ValueError:
                return EgressDecision(False, "EGRESS_IP_DENIED", None, f"Invalid resolved IP: {raw_ip!r}", self.policy_revision)
            if host_ip is not None and addr != host_ip:
                return EgressDecision(
                    False,
                    "EGRESS_IP_DENIED",
                    None,
                    f"Literal host {host_ip} does not match resolved IP {addr}",
                    self.policy_revision,
                )
            parsed_addrs.append(addr)

        # Filter strictly by configured ip_family (avoids IPv6 AAAA breaking IPv4-only CIDRs on dual-stack hosts)
        if self.ip_family == "ipv4":
            filtered_addrs = [a for a in parsed_addrs if a.version == 4]
        elif self.ip_family == "ipv6":
            filtered_addrs = [a for a in parsed_addrs if a.version == 6]
        else:
            filtered_addrs = parsed_addrs
        if not filtered_addrs:
            return EgressDecision(
                False,
                "EGRESS_IP_DENIED",
                None,
                f"No resolved IPs matched ip_family={self.ip_family!r}",
                self.policy_revision,
            )

        # Require EVERY resolved IP (of the allowed family) to be permitted (blocks mixed-IP DNS rebinding)
        for addr in filtered_addrs:
            if not any(r.permits_ip(addr) for r in matching_rules):
                return EgressDecision(
                    False,
                    "EGRESS_IP_DENIED",
                    None,
                    f"Resolved IP {addr} is outside allowed CIDRs",
                    self.policy_revision,
                )

        pinned = str(host_ip) if host_ip is not None else str(filtered_addrs[0])
        return EgressDecision(True, None, pinned, "All resolved IPs permitted", self.policy_revision)


def _default_dns_resolver(host: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    seen = set()
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


class _CancellableAttempt:
    """Tracks all socket/connection/response handles for one in-flight attempt so policy updates cancel it."""

    def __init__(self, gen: int) -> None:
        self.gen = gen
        self.conn: Any = None
        self.raw_sock: Any = None
        self.resp: Any = None
        self.cancelled: bool = False
        self.first_byte_received: bool = False

    def cancel(self) -> None:
        self.cancelled = True
        for obj in (self.raw_sock, getattr(self.conn, "sock", None)):
            if obj is not None:
                try:
                    obj.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    obj.close()
                except Exception:
                    pass
        for closer in (self.resp, self.conn):
            if closer is not None:
                try:
                    closer.close()
                except Exception:
                    pass


def _make_tracking_response_class(attempt: _CancellableAttempt) -> type:
    class _FirstByteTrackingResponse(http.client.HTTPResponse):
        def begin(self) -> None:
            try:
                if hasattr(self.fp, "peek") and self.fp.peek(1):
                    attempt.first_byte_received = True
            except Exception:
                attempt.first_byte_received = True
            super().begin()

    return _FirstByteTrackingResponse


class _PinnedIPHTTPConnection(http.client.HTTPConnection):
    """Connects strictly to `pinned_ip` without re-resolving DNS or reading env proxies."""

    def __init__(self, original_host: str, pinned_ip: str, port: int, timeout: float = 30.0):
        super().__init__(host=original_host, port=port, timeout=timeout)
        self.auto_open = 0
        self._pinned_ip = pinned_ip
        self._original_host = original_host
        self._on_raw_socket: Optional[Callable[[Any], None]] = None

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._on_raw_socket is not None:
            self._on_raw_socket(raw_sock)
        self.sock = raw_sock
        if self._tunnel_host:
            raise EgressError("EGRESS_PROXY_DENIED", "HTTP CONNECT tunneling is forbidden")


class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
    """Connects strictly to `pinned_ip` and verifies TLS SNI/certificate against `original_host`."""

    def __init__(
        self,
        original_host: str,
        pinned_ip: str,
        port: int,
        timeout: float = 30.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ):
        ctx = ssl_context or ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host=original_host, port=port, timeout=timeout, context=ctx)
        self.auto_open = 0
        self._pinned_ip = pinned_ip
        self._original_host = original_host
        self._on_raw_socket: Optional[Callable[[Any], None]] = None

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._on_raw_socket is not None:
            self._on_raw_socket(raw_sock)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._original_host)
        except Exception:
            raw_sock.close()
            raise


@dataclass(frozen=True)
class EgressHTTPResponse:
    status: int
    headers: Dict[str, str]
    body: bytes
    pinned_ip: str
    policy_revision: int


def _parse_and_validate_url(url: str) -> Tuple[str, str, int, str]:
    if type(url) is not str or not url or _has_cc(url):
        raise EgressError("EGRESS_HOST_DENIED", "URL must be a control-free non-empty str")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise EgressError("EGRESS_SCHEME_DENIED", f"Disallowed URL scheme: {scheme!r}")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise EgressError("EGRESS_HOST_DENIED", "URL userinfo is forbidden")
    host = parts.hostname
    if not host or _has_cc(host):
        raise EgressError("EGRESS_HOST_DENIED", "URL missing valid hostname")
    try:
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise EgressError("EGRESS_PORT_DENIED", f"Invalid URL port: {exc}") from exc
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if _has_cc(path):
        raise EgressError("EGRESS_HOST_DENIED", "Control characters forbidden in request path")
    return scheme, host, port, path


class PinnedEgressHTTPAdapter:
    """
    Isolated HTTP/HTTPS transport adapter ignoring ambient proxy env vars, disabling redirects,
    validating single-resolve DNS against `EgressPolicy`, and invalidating pooled connections
    immediately whenever `policy.policy_revision` changes.
    """

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        resolver: Optional[Callable[[str, int], Sequence[str]]] = None,
        connection_factory: Optional[Callable[[str, str, int, str, float], Any]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        ca_bundle: Optional[str] = None,
        timeout: float = 30.0,
        stream_idle_timeout_s: float = 60.0,
        stream_total_timeout_s: float = 300.0,
        max_idle_per_key: int = 16,
    ):
        if not isinstance(policy, EgressPolicy):
            raise TypeError("policy must be an EgressPolicy instance")
        if ssl_context is not None and ca_bundle is not None:
            raise ValueError("Specify at most one of ssl_context or ca_bundle")
        if ca_bundle is not None:
            ctx = ssl.create_default_context(cafile=ca_bundle)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            ssl_context = ctx
        self._lock = threading.RLock()
        self._policy = policy
        self._resolver = resolver or _default_dns_resolver
        self._connection_factory = connection_factory
        self._ssl_context = ssl_context
        self._timeout = float(timeout)
        self._stream_idle_timeout_s = float(stream_idle_timeout_s)
        self._stream_total_timeout_s = float(stream_total_timeout_s)
        self._max_idle_per_key = max(1, int(max_idle_per_key))
        self._pool: Dict[Tuple[str, str, int, str], List[Tuple[Any, float]]] = {}
        self._active_attempts: Dict[int, _CancellableAttempt] = {}
        self._generation: int = 1
        self._pool_revision = int(policy.policy_revision)

    @property
    def policy(self) -> EgressPolicy:
        with self._lock:
            return self._policy

    def update_policy(self, new_policy: EgressPolicy) -> None:
        if not isinstance(new_policy, EgressPolicy):
            raise TypeError("new_policy must be an EgressPolicy instance")
        new_rev = int(new_policy.policy_revision)
        with self._lock:
            self._generation += 1
            new_gen = self._generation
            self._close_pool_unlocked()
            # Cancel ALL in-flight attempts bound to any previous generation (even if revision number stayed equal)
            stale_ids = [aid for aid, att in self._active_attempts.items() if att.gen != new_gen]
            to_cancel = [self._active_attempts.pop(aid) for aid in stale_ids]
            self._policy = new_policy
            self._pool_revision = new_rev
        for att in to_cancel:
            att.cancel()

    def _sweep_expired_pool_unlocked(self, now_mono: float) -> None:
        empty_keys: List[Tuple[str, str, int, str]] = []
        for k, entries in self._pool.items():
            alive: List[Tuple[Any, float]] = []
            for c, ts in entries:
                if (now_mono - ts) > _MAX_IDLE_CONN_AGE_S:
                    try:
                        c.close()
                    except Exception:
                        pass
                else:
                    alive.append((c, ts))
            if alive:
                self._pool[k] = alive
            else:
                empty_keys.append(k)
        for k in empty_keys:
            self._pool.pop(k, None)

    def _close_pool_unlocked(self) -> None:
        for entries in self._pool.values():
            for conn, _ts in entries:
                try:
                    conn.close()
                except Exception:
                    pass
        self._pool.clear()

    def close(self) -> None:
        with self._lock:
            self._close_pool_unlocked()

    @property
    def pooled_connection_count(self) -> int:
        with self._lock:
            return sum(len(v) for v in self._pool.values())

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> EgressHTTPResponse:
        if type(method) is not str or not method.isascii() or _has_cc(method):
            raise EgressError("EGRESS_METHOD_DENIED", "Invalid HTTP method")
        method_up = method.upper()
        if method_up not in _ALLOWED_HTTP_METHODS:
            raise EgressError("EGRESS_METHOD_DENIED", f"Disallowed HTTP method: {method_up!r}")
        scheme, host, port, path = _parse_and_validate_url(url)

        safe_headers: Dict[str, str] = {}
        for k, v in (headers or {}).items():
            if type(k) is not str or type(v) is not str or _has_cc(k) or _has_cc(v):
                raise EgressError("EGRESS_HEADER_DENIED", "Control chars or non-str HTTP header rejected")
            if not _HTTP_HEADER_TOKEN_RE.fullmatch(k):
                raise EgressError("EGRESS_HEADER_DENIED", f"Invalid HTTP header name: {k!r}")
            kl = k.lower()
            if kl in _FORBIDDEN_REQUEST_HEADERS:
                raise EgressError("EGRESS_HEADER_DENIED", f"Forbidden framing/hop-by-hop header: {k!r}")
            safe_headers[k] = v

        # Snapshot active policy, revision, AND adapter-owned monotonic generation
        with self._lock:
            pol = self._policy
            snap_rev = int(pol.policy_revision)
            snap_gen = self._generation
            if snap_rev != self._pool_revision:
                self._close_pool_unlocked()
                self._pool_revision = snap_rev

        # Single DNS resolution per connection attempt (zero re-resolution inside connect!)
        try:
            resolved = list(self._resolver(host, port))
        except Exception as exc:
            raise EgressError("EGRESS_DNS_ERROR", f"DNS resolution failed: {exc}") from exc

        decision = pol.validate_resolved_ips(host, port, scheme, resolved)
        if not decision.allowed or not decision.pinned_ip:
            raise EgressError(decision.error_code or "EGRESS_IP_DENIED", decision.reason)

        pinned_ip = decision.pinned_ip
        host_hdr = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
            host_hdr = f"{host_hdr}:{port}"

        attempt = _CancellableAttempt(snap_gen)
        attempt_id = id(attempt)

        def _assert_policy_current() -> None:
            with self._lock:
                if attempt.cancelled or self._generation != snap_gen or int(self._policy.policy_revision) != snap_rev:
                    if attempt.first_byte_received:
                        raise EgressPostFirstByteError(
                            "EGRESS_POLICY_CHANGED",
                            f"EgressPolicy changed after response started (gen {snap_gen} -> {self._generation})",
                        )
                    raise EgressError(
                        "EGRESS_POLICY_CHANGED",
                        f"EgressPolicy changed mid-attempt (gen {snap_gen} -> {self._generation})",
                    )

        import time as _time

        _assert_policy_current()

        pool_key = (scheme, host.lower(), port, pinned_ip)
        with self._lock:
            self._sweep_expired_pool_unlocked(_time.monotonic())
            if self._generation != snap_gen or int(self._policy.policy_revision) != snap_rev:
                raise EgressError("EGRESS_POLICY_CHANGED", "EgressPolicy changed before connect")
            bucket = self._pool.get(pool_key)
            pooled = bucket.pop() if bucket else None
            if bucket is not None and not bucket:
                self._pool.pop(pool_key, None)
        conn = None
        if pooled is not None:
            p_conn, p_ts = pooled
            if (_time.monotonic() - p_ts) <= _MAX_IDLE_CONN_AGE_S:
                conn = p_conn
            else:
                try:
                    p_conn.close()
                except Exception:
                    pass
        if conn is None:
            if self._connection_factory is not None:
                conn = self._connection_factory(scheme, host, port, pinned_ip, self._timeout)
            elif scheme == "https":
                conn = _PinnedIPHTTPSConnection(
                    original_host=host,
                    pinned_ip=pinned_ip,
                    port=port,
                    timeout=self._timeout,
                    ssl_context=self._ssl_context,
                )
            else:
                conn = _PinnedIPHTTPConnection(
                    original_host=host,
                    pinned_ip=pinned_ip,
                    port=port,
                    timeout=self._timeout,
                )
            if isinstance(conn, http.client.HTTPConnection):
                conn.auto_open = 0
                conn.response_class = _make_tracking_response_class(attempt)
            if hasattr(conn, "_on_raw_socket"):
                def _reg_sock(rs: Any) -> None:
                    with self._lock:
                        attempt.raw_sock = rs
                        if attempt.cancelled or self._generation != snap_gen:
                            try:
                                rs.close()
                            except Exception:
                                pass
                conn._on_raw_socket = _reg_sock

        attempt.conn = conn
        with self._lock:
            if self._generation != snap_gen or int(self._policy.policy_revision) != snap_rev:
                attempt.cancel()
                raise EgressError("EGRESS_POLICY_CHANGED", "EgressPolicy changed before register")
            self._active_attempts[attempt_id] = attempt

        request_sent = False
        try:
            _assert_policy_current()
            if hasattr(conn, "sock") and getattr(conn, "sock", None) is None and hasattr(conn, "connect"):
                conn.connect()
                _assert_policy_current()
            conn.putrequest(method_up, path, skip_host=True, skip_accept_encoding=False)
            conn.putheader("Host", host_hdr)
            for k, v in safe_headers.items():
                conn.putheader(k, v)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            _assert_policy_current()
            request_sent = True
            conn.endheaders(body)
            resp = conn.getresponse()
            attempt.resp = resp
            attempt.first_byte_received = True
            _assert_policy_current()
            if getattr(getattr(resp, "headers", None), "defects", None):
                raise EgressPostFirstByteError(
                    "EGRESS_INCOMPLETE_RESPONSE", "Malformed upstream HTTP headers (parser defects detected)"
                )
            status = int(resp.status)
            raw_hdrs = list(resp.getheaders())
            cl_list: List[str] = []
            has_te = False
            for rk, rv in raw_hdrs:
                rkl = str(rk).lower()
                if rkl == "content-length":
                    cl_list.append(str(rv))
                elif rkl == "transfer-encoding":
                    has_te = True
            if len(cl_list) > 1 or (has_te and cl_list):
                raise EgressPostFirstByteError(
                    "EGRESS_INCOMPLETE_RESPONSE",
                    "Ambiguous duplicate Content-Length or Transfer-Encoding conflict in upstream response",
                )
            declared_len: Optional[int] = None
            if len(cl_list) == 1:
                raw_cl = cl_list[0].strip(" \t")
                if not raw_cl.isascii() or not re.fullmatch(r"[0-9]+", raw_cl):
                    raise EgressPostFirstByteError(
                        "EGRESS_INCOMPLETE_RESPONSE",
                        f"Malformed upstream Content-Length: {cl_list[0]!r}",
                    )
                declared_len = int(raw_cl)
            resp_headers = {str(k).lower(): str(v) for k, v in raw_hdrs}
            if 300 <= status < 400:
                raise EgressRedirectError("EGRESS_REDIRECT_DENIED", f"Upstream redirect HTTP {status} blocked")
            data = resp.read(max_response_bytes + 1)
            _assert_policy_current()
            if len(data) > max_response_bytes:
                raise EgressPostFirstByteError("EGRESS_RESPONSE_TOO_LARGE", f"Response exceeds {max_response_bytes} bytes")
            if declared_len is not None and len(data) != declared_len:
                raise EgressPostFirstByteError(
                    "EGRESS_INCOMPLETE_RESPONSE",
                    f"Upstream body truncated ({len(data)} != declared Content-Length {declared_len})",
                )
        except EgressError:
            attempt.cancel()
            raise
        except Exception as exc:
            attempt.cancel()
            if attempt.first_byte_received:
                raise EgressPostFirstByteError(
                    "EGRESS_POST_FIRST_BYTE", f"Upstream I/O failure after response bytes received: {exc}"
                ) from exc
            if request_sent:
                raise EgressPostFirstByteError(
                    "EGRESS_POST_SEND_IO", f"Upstream I/O failure after request sent: {exc}"
                ) from exc
            raise
        finally:
            with self._lock:
                self._active_attempts.pop(attempt_id, None)

        with self._lock:
            if self._generation == snap_gen and resp_headers.get("connection", "").lower() != "close":
                bucket = self._pool.setdefault(pool_key, [])
                bucket.append((conn, _time.monotonic()))
                while len(bucket) > self._max_idle_per_key:
                    old_conn, _old_ts = bucket.pop(0)
                    try:
                        old_conn.close()
                    except Exception:
                        pass
            else:
                try:
                    conn.close()
                except Exception:
                    pass

        return EgressHTTPResponse(
            status=status,
            headers=resp_headers,
            body=data,
            pinned_ip=pinned_ip,
            policy_revision=snap_rev,
        )

    def request_stream(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        chunk_size: int = 4096,
        max_response_bytes: int = 8 * 1024 * 1024,
        meta_out: Optional[Dict[str, Any]] = None,
    ):
        """
        Incrementally yield raw response bytes from a pinned connection WITHOUT buffering
        the entire body to EOF (`TTFT` equals upstream first-chunk latency).
        Preserves DNS pinning, redirect blocking, header validation, policy-revision
        cancellation, and separate idle/total stream deadlines.
        """
        import time as _time

        if type(method) is not str or not method.isascii() or _has_cc(method):
            raise EgressError("EGRESS_METHOD_DENIED", "Invalid HTTP method")
        method_up = method.upper()
        if method_up not in _ALLOWED_HTTP_METHODS:
            raise EgressError("EGRESS_METHOD_DENIED", f"Disallowed HTTP method: {method_up!r}")
        scheme, host, port, path = _parse_and_validate_url(url)

        safe_headers: Dict[str, str] = {}
        for k, v in (headers or {}).items():
            if type(k) is not str or type(v) is not str or _has_cc(k) or _has_cc(v):
                raise EgressError("EGRESS_HEADER_DENIED", "Control chars or non-str HTTP header rejected")
            if not _HTTP_HEADER_TOKEN_RE.fullmatch(k):
                raise EgressError("EGRESS_HEADER_DENIED", f"Invalid HTTP header name: {k!r}")
            if k.lower() in _FORBIDDEN_REQUEST_HEADERS:
                raise EgressError("EGRESS_HEADER_DENIED", f"Forbidden framing/hop-by-hop header: {k!r}")
            safe_headers[k] = v

        with self._lock:
            pol = self._policy
            snap_rev = int(pol.policy_revision)
            snap_gen = self._generation
            if snap_rev != self._pool_revision:
                self._close_pool_unlocked()
                self._pool_revision = snap_rev

        try:
            resolved = list(self._resolver(host, port))
        except Exception as exc:
            raise EgressError("EGRESS_DNS_ERROR", f"DNS resolution failed: {exc}") from exc

        decision = pol.validate_resolved_ips(host, port, scheme, resolved)
        if not decision.allowed or not decision.pinned_ip:
            raise EgressError(decision.error_code or "EGRESS_IP_DENIED", decision.reason)

        pinned_ip = decision.pinned_ip
        host_hdr = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
            host_hdr = f"{host_hdr}:{port}"

        attempt = _CancellableAttempt(snap_gen)
        attempt_id = id(attempt)
        deadline_total = _time.monotonic() + self._stream_total_timeout_s

        def _assert_policy_current() -> None:
            with self._lock:
                if attempt.cancelled or self._generation != snap_gen or int(self._policy.policy_revision) != snap_rev:
                    if attempt.first_byte_received:
                        raise EgressPostFirstByteError(
                            "EGRESS_POLICY_CHANGED",
                            f"EgressPolicy changed mid-stream (gen {snap_gen} -> {self._generation})",
                        )
                    raise EgressError(
                        "EGRESS_POLICY_CHANGED",
                        f"EGRESS_POLICY_CHANGED mid-attempt (gen {snap_gen} -> {self._generation})",
                    )

        if self._connection_factory is not None:
            conn = self._connection_factory(scheme, host, port, pinned_ip, self._stream_idle_timeout_s)
        elif scheme == "https":
            conn = _PinnedIPHTTPSConnection(
                original_host=host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=self._stream_idle_timeout_s,
                ssl_context=self._ssl_context,
            )
        else:
            conn = _PinnedIPHTTPConnection(
                original_host=host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=self._stream_idle_timeout_s,
            )
        if isinstance(conn, http.client.HTTPConnection):
            conn.auto_open = 0
            conn.response_class = _make_tracking_response_class(attempt)
        if hasattr(conn, "_on_raw_socket"):
            def _reg_sock(rs: Any) -> None:
                with self._lock:
                    attempt.raw_sock = rs
                    if attempt.cancelled or self._generation != snap_gen:
                        try:
                            rs.close()
                        except Exception:
                            pass
            conn._on_raw_socket = _reg_sock

        attempt.conn = conn
        with self._lock:
            if self._generation != snap_gen or int(self._policy.policy_revision) != snap_rev:
                attempt.cancel()
                raise EgressError("EGRESS_POLICY_CHANGED", "EgressPolicy changed before register")
            self._active_attempts[attempt_id] = attempt

        # Execute connect, send, getresponse, and redirect check EAGERLY so callers receive
        # EgressError / EgressRedirectError / HTTP status BEFORE emitting HTTP 200 OK downstream.
        request_sent = False
        try:
            _assert_policy_current()
            if hasattr(conn, "sock") and getattr(conn, "sock", None) is None and hasattr(conn, "connect"):
                conn.connect()
                _assert_policy_current()
            conn.putrequest(method_up, path, skip_host=True, skip_accept_encoding=False)
            conn.putheader("Host", host_hdr)
            for k, v in safe_headers.items():
                conn.putheader(k, v)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            _assert_policy_current()
            request_sent = True
            conn.endheaders(body)
            resp = conn.getresponse()
            attempt.resp = resp
            attempt.first_byte_received = True
            _assert_policy_current()
            status = int(resp.status)
            resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
            if meta_out is not None:
                meta_out["status"] = status
                meta_out["headers"] = resp_headers
                meta_out["pinned_ip"] = pinned_ip
                meta_out["policy_revision"] = snap_rev
            if 300 <= status < 400:
                raise EgressRedirectError("EGRESS_REDIRECT_DENIED", f"Upstream redirect HTTP {status} blocked")
        except EgressError:
            attempt.cancel()
            with self._lock:
                self._active_attempts.pop(attempt_id, None)
            try:
                conn.close()
            except Exception:
                pass
            raise
        except Exception as exc:
            attempt.cancel()
            with self._lock:
                self._active_attempts.pop(attempt_id, None)
            try:
                conn.close()
            except Exception:
                pass
            if attempt.first_byte_received:
                raise EgressPostFirstByteError(
                    "EGRESS_POST_FIRST_BYTE", f"Stream handshake I/O error after response bytes received: {exc}"
                ) from exc
            if request_sent:
                raise EgressPostFirstByteError(
                    "EGRESS_POST_SEND_IO", f"Stream handshake I/O error after request sent: {exc}"
                ) from exc
            raise
        except BaseException:
            attempt.cancel()
            with self._lock:
                self._active_attempts.pop(attempt_id, None)
            try:
                conn.close()
            except Exception:
                pass
            raise

        def _gen():
            bytes_total = 0
            try:
                read_fn = getattr(resp, "read1", None) or resp.read
                while True:
                    if _time.monotonic() >= deadline_total:
                        raise EgressPostFirstByteError("EGRESS_STREAM_TIMEOUT", "Stream total wall-clock deadline exceeded")
                    _assert_policy_current()
                    chunk = read_fn(chunk_size)
                    if not chunk:
                        break
                    bytes_total += len(chunk)
                    if bytes_total > max_response_bytes:
                        raise EgressPostFirstByteError("EGRESS_RESPONSE_TOO_LARGE", f"Stream exceeds {max_response_bytes} bytes")
                    yield chunk
            except EgressError:
                attempt.cancel()
                raise
            except Exception as exc:
                attempt.cancel()
                if attempt.first_byte_received:
                    raise EgressPostFirstByteError("EGRESS_POST_FIRST_BYTE", f"Stream I/O error: {exc}") from exc
                raise
            finally:
                with self._lock:
                    self._active_attempts.pop(attempt_id, None)
                try:
                    conn.close()
                except Exception:
                    pass

        return _gen()


__all__ = [
    "EgressError",
    "EgressRedirectError",
    "EgressPostFirstByteError",
    "EgressRule",
    "EgressDecision",
    "EgressPolicy",
    "EgressHTTPResponse",
    "PinnedEgressHTTPAdapter",
]
