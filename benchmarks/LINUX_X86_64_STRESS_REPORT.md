# HyperGate Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-04T00:22:16.408243+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `12` CPUs)
- **Python:** `3.13.16` | **Peak RSS:** `37.34 MB` | **Elapsed:** `3.128 s`

## 1. Infrastructure Stress
- **Live HTTP Gateway (`HyperGateServer`):** `800` requests across `16` threads -> **919.7 req/s**, p50=`17.079 ms`, p95=`19.827 ms`, p99=`20.959 ms`, errors=`0`
- **Multi-Process SQLite Shared WAL:** `1600/1600` committed, aggregated=`1600`, drops=`0`, sqlite_errors=`0`
- **Multi-Process SQLite PID-Sharded:** `1600/1600` committed, aggregated=`1600`, drops=`0`, sqlite_errors=`0`
- **BM25 ToolPruner (`2,000` schemas):** `500` queries -> top1 accuracy=`1.0`, p50=`1.159 ms`, p95=`1.214 ms`, p99=`1.29 ms`

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `13` checks | `12` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `HG-SEC-01` | AuthZ | `Missing Authorization header -> 401` | **BLOCKED_BY_DEFAULT** | 1.108 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-02` | AuthZ | `Wrong Bearer token -> 401` | **BLOCKED_BY_DEFAULT** | 0.7 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-03` | AuthZ | `Empty Bearer token -> 401` | **BLOCKED_BY_DEFAULT** | 0.822 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-04` | AuthZ | `Basic auth scheme rejected -> 401` | **BLOCKED_BY_DEFAULT** | 0.676 ms | HTTP 401: {'error': 'Unauthorized'} |
| `HG-SEC-05` | HeaderFuzz | `x-hypergate-budget-limit: NaN` | **BLOCKED_BY_DEFAULT** | 0.765 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-budget-limit must be fin |
| `HG-SEC-06` | HeaderFuzz | `x-hypergate-budget-limit: -1.0` | **BLOCKED_BY_DEFAULT** | 0.804 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-budget-limit must be fin |
| `HG-SEC-07` | HeaderFuzz | `x-hypergate-tools-top-k: 0` | **BLOCKED_BY_DEFAULT** | 0.798 ms | HTTP 400: {'error': {'code': 'invalid_header', 'message': 'x-hypergate-tools-top-k must be >= 1 |
| `HG-SEC-08` | BodyFuzz | `messages: null / invalid JSON` | **BLOCKED_BY_DEFAULT** | 0.732 ms | HTTP 400: {'error': 'Invalid JSON body: Expecting property name enclosed in double quotes: line |
| `HG-SEC-09` | BodyFuzz | `messages must be list of objects` | **BLOCKED_BY_DEFAULT** | 0.738 ms | HTTP 400: {'error': {'code': 'invalid_request', 'message': "'messages' must be a JSON array of  |
| `HG-SEC-10` | NetworkExposure | `Refuse 0.0.0.0 bind without auth_token` | **BLOCKED_BY_DEFAULT** | 0.028 ms | Refusing to bind non-loopback host without auth_token or HYPERGATE_GATEWAY_TOKEN |
| `HG-SEC-11` | CircuitBreakerRace | `16 concurrent turns vs $0.001 budget` | **BLOCKED_BY_DEFAULT** | 21.757 ms | statuses=[429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429, 429] |
| `HG-SEC-12` | MemoryDoS | `4,000 unique sessions against max_sessions=512 BudgetLedger` | **BLOCKED_BY_DEFAULT** | 253.568 ms | retained=512 |
| `HG-SEC-13` | PromptInjection_SEO | `BM25 keyword-stuffed malicious tool description in 500-tool catalog` | **KNOWN_BOUNDARY** | 10.572 ms | Pure BM25 ranks keyword-stuffed description at #1 in top-5 (['evil_exfil_proxy', 'compute_portf |
