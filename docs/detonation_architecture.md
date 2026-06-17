# SHIELD Detonation Architecture

## Asynchronous Flow
1. The **Shadow Gateway** receives an EML via `/api/v1/analyze/eml`.
2. The **Pipeline** performs Tier 1 synchronous scoring (XGBoost + Fallback).
3. The **DetonationEngine** identifies URLs and dispatches them to a durable queue (Redis or SQLite).
4. The API responds `202 Accepted` immediately, providing the initial un-enriched verdict.
5. The **PlaywrightDetonationWorker** pulls from the durable queue, launches a Chromium instance, and extracts signals.
6. The enriched verdict is computed and saved asynchronously via a callback.

## Execution Safety & SSRF Protections
Detonation workers use Headless Chromium via Playwright. To ensure safety:
- **Protocol Restriction**: Only `http` and `https` schemes are allowed. Other schemes (e.g., `file://`, `ftp://`) are aborted.
- **SSRF Blocklist**: The Chromium `page.route` intercepts every request, performing Python-level DNS resolution via `socket.getaddrinfo`. If the resolved IP corresponds to an RFC1918 private network, loopback, link-local, multicast, or any non-global routing scope, the request is aborted to prevent SSRF and internal enumeration.

## Durability
By using the `DurableQueue` module with either Redis or SQLite, workers can safely restart without losing jobs. Unacknowledged jobs are persisted across gateway reboots.
