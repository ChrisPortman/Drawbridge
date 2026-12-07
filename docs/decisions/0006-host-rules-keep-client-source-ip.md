# 0006: Host rules keep the client source IP (implementation)

- Issue: https://github.com/ChrisPortman/Drawbridge/issues/40 (#40)
- Status: Accepted
- Date: 2026-12-07

## Context

ADR 0005 chose TPROXY over REDIRECT so that backends, and the firewalls in front of them, see the
client's address instead of the gateway's. It was decided in the wayfinder map #33 (research #34
and #35, the namespace spike #36, and the grillings #37 and #39). This record covers the
decisions made while planning the implementation that ADR 0005 left open, and what the code and
research changed.

## Scope

**In scope:** everything in ADR 0005:
- the filter `prerouting` chain with the socket rule and `proxy_tproxy`;
- the mark-based proxy accept;
- policy routing through `rtnetlink`;
- the transparent listener and spoofed upstream connections;
- three flags;
- the goldens, kernel tests, e2e, README and AGENTS.md.

**Out of scope:** NFQUEUE, QUIC, and any change to how requests are denied.

**Assumptions made without asking:**
- The mark must be a single nonzero bit, and its mask is the mark itself.
- The table can't be 0 or one of the kernel's reserved tables (253–255).
- The rule priority must be between 1 and 32765, so it runs before the `main` rule.
- `server teardown` takes no routing flags, because it removes routing by owner tag.
- "Gateway's own address" means an interface address (`getifaddrs`) or loopback.

## Definition of done

- Unit tests for the routing plan, the new rules and JSON, the flag validators, and the proxy's
  self-check and local-address check.
- `example.nft`, `example.json`, `example.kernel.nft` and `sessions.kernel.nft` regenerated and
  reviewed.
- `tests/kernel.rs` covers:
  - routing installed with `--proxy-port`;
  - teardown removing it;
  - tagged leftovers replaced while untagged rules survive;
  - a repeated apply;
  - no routing without `--proxy-port`.
- e2e shows the server sees the client IP for IPv4 and IPv6, over HTTP and HTTPS.
- e2e refuses a direct connection to the proxy port over IPv4 and IPv6, with an open check after
  shutdown.
- e2e shows the routing present while running and gone after shutdown.
- Every existing host-rule check still passes.
- README and AGENTS.md updated.

## Decisions

**Defaults (user's choice).**
- Mark `0x2000`, table 3128 and rule priority 3128, each overridable with
  `--tproxy-mark` / `--tproxy-table` / `--tproxy-rule-priority` and their `DRAWBRIDGE_*`
  variables.
- Bit `0x2000` sits outside the bits used by WireGuard's default `0xca6c`, kube-proxy
  (`0x4000`/`0x8000`), Cilium (`0x0F00`) and Calico (`0xffff0000`).
- Table and priority 3128 are recognisable as Drawbridge's and rarely taken. The tutorial value,
  100, is often already in use.

**Mark statement: OR, not overwrite (user's choice).** The rules set
`meta mark set meta mark | M` rather than the plain `meta mark set M` of ADR 0005, so other
tools' bits survive. nft 0.9.3 parses the form, and `tests/data/example.json` loads in a real
0.9.3.

**Owner tag: fixed RTPROT 219, not a flag (user's choice).** 219 is unassigned in the kernel's
`rtnetlink.h` and lies outside FRR's 186–188. Only Drawbridge reads it.

**Socket rule placement (found in planning).**
- It is the first rule of the `prerouting` base chain, with no interface match.
- In `proxy_tproxy`, which is reached only from the external interface and flushed on every
  session change, it would miss backend replies on the internal interface.
- It skips a bare SYN, so a direct SYN to the listener isn't marked.

**The proxy's self-check (found in planning).**
- `is_proxy_itself` used to compare the destination with the accepted socket's local address.
  Under TPROXY those are always equal, so every connection would have been reset.
- It now checks "the proxy's port and one of the gateway's addresses", against the listener's
  bound port.

**Local addresses.**
- `is_local` uses `getifaddrs` plus loopback, rather than the previous "can I bind it" UDP probe.
  The probe gives the wrong answer with `ip_nonlocal_bind=1` or a transparent socket.
- The same check decides when not to spoof the source: for a backend on the gateway itself.

**`check` output.** `check` prints the ruleset, then the policy routing as `#` comments in `ip`
syntax. The golden `tests/data/example.nft` is that whole output, tested in `cli/gateway.rs`.

**Mark clearing (security review).**
- The proxy accept is in `client_filter`, which `forward` also jumps to. Without a guard, a
  diverted packet that the policy routing didn't deliver locally would be forwarded and
  accepted by the mark, past the proxy's checks. That happens when the routing is missing:
  another tool flushed it, a failed `apply`, or the clear-then-add window.
- `forward` therefore clears the bit before `client_filter`. Such traffic then meets the
  ordinary rules and the default action, so a routing failure fails closed for host rules.
  The single default action is kept.
- `prerouting` also clears the bit on the external interface before its own rules, so only
  Drawbridge sets it on client traffic.
- e2e deletes the routing rules while the gateway runs, and checks that host-rule traffic times
  out.

## Implementation summary

- New `src/firewall/routing.rs`: the pure plan and its rendering, and `Routing::install` /
  `clear` through `rtnetlink` 0.24.
- `src/firewall.rs`:
  - `FirewallError::Routing`;
  - `Proxy` names `nft_tproxy`, `nft_socket` and `nf_tproxy_ipv4/6`;
  - `apply` installs routing before the batch;
  - `teardown` clears it after the table;
  - `planned_routing` for `check`.
- `ruleset.rs` and `json.rs`:
  - `TproxySpec` / `TproxyRule`, `SocketRule`, and the mark-based `ProxyAcceptRule`;
  - the filter `prerouting` chain at -150;
  - `Ruleset.tproxy_mark`.
- `src/proxy.rs`:
  - the transparent listener;
  - the original destination from `local_addr`;
  - `connect_as` (`IP_TRANSPARENT`, `IP_BIND_ADDRESS_NO_PORT`);
  - `is_local`.
- `src/cli.rs` / `src/cli/gateway.rs`: `TproxyArgs`, validators, and `plan_text`.
- The four goldens were regenerated.
- `tests/kernel.rs` has three new routing tests, and its rule counts were updated.
- e2e:
  - a `peer` helper, the `/cgi-bin/ip` CGI and the socat TLS server on 8443;
  - `http_body` / `tls_body`;
  - routing, socket-rule and direct-connection checks;
  - policy rules for `/cgi-bin` and 8443.

## Deviations

- **`apply` without a proxy port still clears tagged routing**, so that dropping `--proxy-port`
  removes a previous run's routing, as the table is replaced.
- **The local route needs host scope.** `rtnetlink`'s builder defaults to universe scope, which
  the kernel rejects for a `local` route with EINVAL.
- **The e2e TLS server reports IPv6 peers in full** (`fd00:0030:…:0010`), because that is how
  socat writes them. The check compares that form.

## Consequences

- Host rules need Linux 4.19 with `nft_tproxy`/`nft_socket`, and policy routing.
- Backends must route the client subnets back through the gateway.
- `rtnetlink` is pre-1.0 and pinned to `=0.24.0`. All netlink code is in `routing.rs`.
- Addresses that exist only as `local` routes (AnyIP) aren't seen as the gateway's own.
