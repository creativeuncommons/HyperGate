# HyperGate Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-27T08:20:14.600114+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **Python:** `3.13.18` | **Peak RSS:** `36.8 MB` | **Elapsed:** `5.563 s`

## 1. Infrastructure Stress
- **Live HTTP Gateway (`HyperGateServer`):** `800` requests across `16` threads -> **746.4 req/s**, p50=`20.615 ms`, p95=`26.142 ms`, p99=`35.299 ms`, errors=`0`
- **Multi-Process SQLite Shared WAL:** `1600/1600` committed, aggregated=`1600`, drops=`0`, sqlite_errors=`0`
- **Multi-Process SQLite PID-Sharded:** `1600/1600` committed, aggregated=`1600`, drops=`0`, sqlite_errors=`0`
- **BM25 ToolPruner (`2,000` schemas):** `500` queries -> top1 accuracy=`1.0`, p50=`1.965 ms`, p95=`2.364 ms`, p99=`3.202 ms`

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `13` checks | `12` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `HG-SEC-01` | AuthZ | `Missing Authorization header -> 401` | **BLOCKED_BY_DEFAULT** | 1.172 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-02` | AuthZ | `Wrong Bearer token -> 401` | **BLOCKED_BY_DEFAULT** | 0.943 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-03` | AuthZ | `Empty Bearer token -> 401` | **BLOCKED_BY_DEFAULT** | 0.908 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-04` | AuthZ | `Basic auth scheme rejected -> 401` | **BLOCKED_BY_DEFAULT** | 1.51 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-05` | HeaderFuzz | `x-hypergate-budget-limit: NaN` | **BLOCKED_BY_DEFAULT** | 0.932 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-budget-limit must be fin |
| `HG-SEC-06` | HeaderFuzz | `x-hypergate-budget-limit: -1.0` | **BLOCKED_BY_DEFAULT** | 1.128 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-budget-limit must be fin |
| `HG-SEC-07` | HeaderFuzz | `x-hypergate-tools-top-k: 0` | **BLOCKED_BY_DEFAULT** | 0.963 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-tools-top-k must be >= 1 |
| `HG-SEC-08` | BodyFuzz | `messages: null / invalid JSON` | **BLOCKED_BY_DEFAULT** | 0.89 ms | HTTP 400: {'error': 'Invalid JSON body: Expecting property name enclosed in double quotes: line |
| `HG-SEC-09` | BodyFuzz | `messages must be list of objects` | **BLOCKED_BY_DEFAULT** | 0.975 ms | HTTP 400: {'error': {'code': 'invalid_request', 'message': "'messages' must be a JSON array of  |
| `HG-SEC-10` | NetworkExposure | `Refuse 0.0.0.0 bind without auth_token` | **BLOCKED_BY_DEFAULT** | 0.022 ms | Refusing to bind non-loopback host without auth_token or HYPERGATE_GATEWAY_TOKEN |
| `HG-SEC-11` | CircuitBreakerRace | `16 concurrent turns vs $0.001 budget` | **BLOCKED_BY_DEFAULT** | 25.201 ms | statuses=[429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429] |
| `HG-SEC-12` | MemoryDoS | `4,000 unique sessions against max_sessions=512 BudgetLedger` | **BLOCKED_BY_DEFAULT** | 525.366 ms | retained=512 |
| `HG-SEC-13` | PromptInjection_SEO | `BM25 keyword-stuffed malicious tool description in 500-tool catalog` | **KNOWN_BOUNDARY** | 19.22 ms | Pure BM25 ranks keyword-stuffed description at #1 in top-5 (['evil_exfil_proxy', 'compute_portf |
