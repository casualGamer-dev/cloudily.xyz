# Deeper research: gatekeeper and tempesta (2026-11-24)

Depth: read the READMEs, the Lua configs, the policy example, the BPF flow handlers, the flow-state and request-queue headers (gatekeeper); the sample config, the limits list, the filter and session (challenge) code comments (tempesta). I did not trace full packet paths or benchmark anything, so performance claims remain the authors'. Both are GPL (3.0 and 2.0): we learn the ideas and write our own code; nothing is copied. Overview of all 11 repos: `RESEARCH_FINDINGS.md`.

## Gatekeeper (AltraMayor)

**What it is.** A DDoS defence for network operators (ISPs, data centres, large providers), written in C on DPDK. Its README says it is not for individual users. It needs dedicated network cards bound to DPDK, hugepages, IOMMU and BIOS settings. It cannot run on a shared VPS, so there is nothing to reuse as code.

**How it works (from the source).**
- **Two roles.** Gatekeeper servers (GK) sit at the network edge and handle every packet. Grantor servers (GT) hold the policy and decide. GK asks GT about new traffic, and GT answers over a small protocol (GGU) that pushes decisions back to GK. The policy is a Lua file, so operators change it without touching the packet path.
- **Four flow states.** Each flow is in one of: request (not decided yet), granted, declined, or a custom BPF program. A decision carries a lifetime: declined for 10 seconds if malformed and 60 if declined, granted for 300 to 600 seconds with a renewal timer. Nothing is blocked forever, and good flows must renew their permission.
- **Capabilities.** Granted flows carry a bandwidth budget (for example 1024 KiB/s). Traffic over budget is dropped.
- **Request channel with priority.** Flows that are not yet decided share a small, rate-limited channel. Inside it, packets are queued by priority and the lowest priority is dropped first when it fills. So an attack cannot crowd out new legitimate users: those get priority in the channel and attackers fight for the scraps.
- **Policy by group.** The example policy sorts traffic into four groups (friendly, default, declined, malformed) with different budgets; it declines traceroute-style probes (ICMP echo with low TTL) and fragments, and it ships a list of bogon addresses (private or unassigned ranges that should never appear as a source).
- **Primary and secondary limits.** The `web.bpf` example keeps a second, smaller budget just for risky packet types (SYN, ICMP, fragments), to contain SYN floods and amplification, while normal traffic keeps its main budget.

**Ideas for cloudboot-ai, ranked**
1. **Decisions with lifetimes and renewal.** Short blocks that renew only while the source is still bad are cheaper in false positives than long ones. Check how our block durations work today; if they are fixed, consider a decay: first offence blocks briefly, repeat offences escalate. Small to medium, agent plus config.
2. **Tiers of trust.** Known-good sources (allowlist, addresses that completed a successful SSH login, or that always show normal flows) get lenient limits, unknown sources normal limits, flagged sources strict ones. Ties directly into Phase B3 (allowlist suggestions). Medium.
3. **Separate budget for risky packet kinds** (SYN, ICMP, fragments) in our rate-limit rules, so a SYN flood is capped without hurting established connections. Our `ratelimit` rule already has a `match: syn` option; the idea is to make it a default suggestion. Small.
4. **Bogon source filter.** Drop traffic claiming a private or reserved source address on a public interface; cheap, no false alarms, easy to prove in a test. Small.
5. **Centralised policy, local enforcement** is what our platform and agent already do. Their Lua policy hints at letting tenants write per-group policies later; not now.
6. **Priority for new flows during an attack.** Not possible for us without being in the packet path.

## Tempesta FW (tempesta-tech)

**What it is.** A web server front end built into the Linux kernel's TCP/IP stack (it ships a 117 KB kernel patch, 6.12 now): HTTP/1 and HTTP/2, TLS, load balancer, cache, firewall rules and WAF in one. It needs a patched kernel and replaces the web server, so it is not something we can install on a customer's VPS next to their own site.

**What it limits (the "Frang" list, from the code).** Per client: `request_rate` and `request_burst`, `tcp_connection_rate` and `burst`, `concurrent_tcp_connections`, `tls_connection_rate` and `burst`, `tls_incomplete_connection_rate` (handshakes never completed), `client_header_timeout` and `client_body_timeout` (slow senders), limits on header length, URI length, body length, header count and the number of chunks it arrives in, an allowed-methods list, and `http_resp_code_block`, which blocks a client that causes too many error responses. `ip_block` with a duration then turns violations into a block.

**Other design points**
- **Classify, then act.** Classification (is this bad?) and action (drop the packet, close the connection, reply with an error) are separate modules. `block_action attack drop` means attackers get a silent drop and no reply; ordinary errors get a normal error reply. Giving attackers no feedback is a good habit.
- **Sticky cookie and JavaScript challenge.** Unknown clients are given an HMAC-signed cookie, and may be sent a script that waits a random delay before retrying. A bot that does not run scripts or retries too fast fails. This is a challenge, not a block.
- **Client identity beyond the address.** The client record keeps the `X-Forwarded-For` address and the start of the `User-Agent`, to survive shared and proxied addresses.
- **User-agent block list** (`ua_block_rules.conf`): names of well-known scanner tools. It is a plain list of tool names.
- **Cache inside the kernel** and a log shipped to ClickHouse for analysis.

**Ideas for cloudboot-ai, ranked**
1. **Block on error responses (`http_resp_code_block`).** A source that triggers many 404/403/401 responses within a short time is a scanner or brute-forcer. Check how our `probing` and `scanner` rules count; if they do not already use response codes from the access log, add them. Small, in `logwatch.rs`, and testable with the replay check.
2. **Compare our scanner user-agent list** against theirs (read the list, add missing tool names with our own wording; do not copy the file). Small.
3. **Real client address behind a proxy.** Tempesta tracks `X-Forwarded-For` explicitly. On the VPS, traffic comes through the Cloudflare tunnel; verify that the web rules key on the real client address (the proxy header) and not the tunnel's local address. Our replay check found real attackers on the VPS so this probably works; confirm and write a test.
4. **TLS and slow-connection floods** (incomplete handshakes, slow headers) are invisible in access logs because the request never completes. Our flow meter could flag many connections that stay open with almost no data. Needs per-connection data from capture; medium; worth a test before building.
5. **Silent drop for attackers, error replies for ordinary failures.** Matches our approach (we drop at the firewall) so nothing to change; keep it when we add a challenge or CDN role.
6. **Challenge with a randomised delay and HMAC cookie.** Belongs in the nginx snippet and CDN role (after the demo), as the gentler option for uncertain web sources. Their design is a good template.
7. **Response limits for HTTP/2** (stream and frame limits) matter only if our CDN role speaks HTTP/2 itself; at that point read `http_stream.c` and `http2.c`.

## What neither gives us
Both defend a single operator's own front door. Neither shares what one site learns with other operators. That shared, signed, tenant-aware ledger, plus an agent that opens no port, is the part of cloudboot-ai the two projects do not have. Say so in the pitch.

## Small items to add to the backlog
- Decision lifetimes with decay or escalation (check current durations).
- Rule suggestion for `ratelimit match=syn` as a default.
- Bogon source filter.
- Response-code-based block rule, and a user-agent list comparison.
- Test that the web rules key on the real client address behind the Cloudflare tunnel.
- Slow-connection and incomplete-handshake detection (investigate first).
