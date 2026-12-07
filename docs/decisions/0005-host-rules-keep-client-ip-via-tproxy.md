# 0005: Host rules keep the client IP through TPROXY

- Issue: https://github.com/ChrisPortman/Drawbridge/issues/32 (#32); map #33
- Status: Accepted
- Date: 2026-12-06
- Supersedes: the interception part of 0004 (redirection and the nat chains). The rest of 0004's
  proxy design stands.

## Context

Host rules redirect clients to a local proxy (0004), which connects upstream from the gateway's
own address. Firewalls between the gateway and backends then see the gateway, not the client, and
can't apply per-client policy. The goal is that the **client's source IP reaches the backend at
the network layer**. Removing the listener is not a goal.

## Options

- **Keep REDIRECT.** Loses the client IP.
- **NFQUEUE** (#32's idea). Never terminates TCP, so it keeps the IP. But verdicts are
  per-packet: HTTP heads and ClientHellos split across segments need reassembly, every packet of a
  keep-alive flow goes through userspace, and the 404 for a denied path has to be crafted.
- **TPROXY with an `IP_TRANSPARENT` proxy.** Keeps the proxy and all of its behaviour, and connects
  upstream as the client.

Chosen: **TPROXY**, which replaces REDIRECT outright. There is no flag to choose between them, so
there is one rule generation path, one set of goldens and one e2e path.

## Evidence

- nft 0.9.3 JSON and the `nftables` 0.6.3 crate express `tproxy ip[6] to :P` and
  `socket transparent 1`; tested against a real 0.9.3 (#34, branch `research/nft-tproxy-json`).
- A namespace spike worked for IPv4 and IPv6 with one dual-stack listener: the backend saw the
  client's IP, with forwarding off and any `rp_filter` setting (#36, branch
  `prototype/tproxy-spike`).
- Policy routing options (#35, branch `research/policy-routing`).

## Decisions

**Routing state** (#37).
- `rtnetlink` (MIT) installs an `ip rule fwmark` and a `local` route table, for IPv4 and IPv6,
  only with `--proxy-port`. ADR 0003's reason for running a separate binary (licensing) doesn't
  apply here.
- The mark (a single bit, matched with a mask), the table and the rule priority have defaults,
  each overridable with a `DRAWBRIDGE_*` flag.
- `apply` clears leftover rules carrying Drawbridge's owner tag, then adds its rules exclusively
  ("already exists" counts as success), then runs the nft batch. Routing does nothing until
  something sets the mark, so every partial state is harmless.
- Shutdown and `teardown` delete the table first, which keeps them fail-open, then the tagged
  routing. "Not found" counts as success; other errors are logged.
- Session updates never touch routing. Rebuild-on-failure goes through `apply`, so it repairs
  routing too.
- A routing failure is a new `FirewallError` variant, raised before the nft batch.
  `FirewallError::Proxy` names `nft_tproxy` and `nft_socket`.
- `check` prints the planned routing.
- The instance lock is unchanged.

**Rules** (#39).
- A filter `prerouting` base chain at priority -150 (mangle) holds `proxy_tproxy`, replacing the
  nat `prerouting` and `proxy_redirect` chains. Its rules are ordered client rules first, then
  sessions:
  `ip[6] saddr S ip[6] daddr D tcp dport X [ct mark set <id>] tproxy ip[6] to :P meta mark set M accept`.
  Session updates flush and refill it. Host rules still take precedence over address rules.
- `socket transparent 1 meta mark set M accept` skips pure SYNs
  (`tcp flags & (syn|ack) != syn`), so a direct SYN to the listener isn't marked.
- The proxy accept in `client_filter` becomes `meta mark & M == M counter accept`. `ct status dnat`
  and `fib daddr type local` go, and with them the need for `nft_nat`, `nft_redir` and
  `nft_fib_inet`.
- The proxy reads the original destination with `getsockname()` instead of `SO_ORIGINAL_DST`.
  It still resets connections addressed to itself.
- Upstream sockets bind to the client IP with an ephemeral port (`IP_BIND_ADDRESS_NO_PORT`), so
  their conntrack entries can't clash with the client connection's. A backend that is one of the
  gateway's own addresses is reached without spoofing.
- Unchanged: the session cut-off through `session_flows`, both drop logs, permissive mode, the
  4,096/256 limits, the `forward` chain for address rules, and how requests are denied (RST, or
  404 for a denied path).

## Consequences

- Kernel 4.19 or later (`nft_tproxy`, `nft_socket`, `nf_tproxy_ipv4/6`) and policy routing
  support (`CONFIG_IP_MULTIPLE_TABLES`). The nft floor stays at 0.9.3.
- **Deployment requirement:** backends must route the client subnet back through the gateway.
- Host-rule traffic no longer passes `forward` on the gateway: the client side arrives through
  `input` and the backend side leaves through `output`.
- A new pre-1.0 dependency (`rtnetlink`).
- AGENTS.md invariants to reword: the nat chains, the proxy accept, atomic apply (routing comes
  before the batch), fail-open shutdown (table first, then routing), and the nft and module notes.
