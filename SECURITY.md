# SHIELD v1.0 Security Assessment

## 1. Threat Model
SHIELD operates as an inline or shadow proxy handling entirely untrusted, potentially malicious input (EML files). 
- **Threat Actor**: External attackers sending malformed MIME structures, embedded malware, or malicious URLs designed to exploit the analysis engine itself.
- **Attack Surfaces**: The parsing engine, the machine learning deserialization layers, the headless browser rendering engine, and the exposed Gateway API endpoints.

## 2. Security Controls Implemented

### A. SSRF Protections (Server-Side Request Forgery)
Live detonation of untrusted URLs naturally opens the system to SSRF if the attacker provides URLs pointing to internal infrastructure.
- **Control**: All Playwright requests pass through a Python-based asynchronous route interceptor. The hostname is resolved to an IP address (`socket.getaddrinfo`).
- **Validation**: If the IP is evaluated as private (RFC1918), loopback, link-local, multicast, or non-global via `ipaddress` standards, the browser drops the request instantly (`route.abort("blockedbyclient")`).
- **Protocol Constraint**: File schemas (`file://`), FTP, and other non-standard protocols are hard-blocked. Only HTTP and HTTPS are permitted.

### B. Queue Durability
Memory exhaustion or system crashes during heavy influxes of malicious mail could result in dropped verdicts.
- **Control**: Replaced `asyncio.Queue` with a dual-backend `DurableQueue`. In production, the system utilizes a Redis backend via `BRPOP` and `LPUSH` semantics, ensuring tasks are safely held off-memory. SQLite provides identical transactional semantics for local deployments.

### C. Authentication Controls
Unauthenticated endpoints could result in denial of service (DoS) via spamming the ingestion webhook, or data leakage via the SOC portal.
- **Control (Ingestion)**: The MTA securely integrates using a static, configurable `X-API-Key` to inject payloads into the pipeline.
- **Control (SOC)**: Analysts utilize Role-Based Access Control (RBAC). The `/auth/login` endpoint returns a signed JWT requiring the `Analyst` scope to access verdict histories and artifacts.
- **Audit Logging**: Lightweight, structured logging traces all ingestion actions and tracks analyst-driven modifications.

## 3. Known Risks
- **Sandbox Escapes**: Headless Chromium is currently executed directly in the application container context. A zero-day exploit in Chromium (e.g., v8 RCE) could compromise the worker instance.
- **Denial of Service via Tarpits**: Malicious actors utilizing extremely slow HTTP responders could tie up the limited Detonation Worker pool. (Mitigated partially via Playwright timeouts).

## 4. Recommended Production Architecture
To mitigate the Known Risks, the recommended production layout requires:
- Detonation Workers isolated in separate VM environments or Kernel-level sandboxes (e.g., Firecracker microVMs or gVisor).
- Network egress controls applied at the VPC level (e.g., AWS Security Groups strictly blocking internal CIDRs for the worker nodes) to provide defense-in-depth against SSRF.
- API Gateways (e.g., Kong, AWS API Gateway) placed in front of SHIELD to manage rate limiting.
