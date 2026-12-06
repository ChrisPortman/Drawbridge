# Research: managing TPROXY policy routing from Drawbridge

Issue: #35 (parent #33, blocks #37). Research notes, not a spec or decision record. Date: 2026-12-06.
Crate facts come from the crates.io API (`https://crates.io/api/v1/crates/<name>` and `/versions`);
kernel facts from the Linux source on GitHub (`torvalds/linux`, master).

## What TPROXY needs

The kernel's TPROXY document says nftables TPROXY exists from Linux 4.18 (`NFT_SOCKET`,
`NFT_TPROXY`), the listener needs `IP_TRANSPARENT`, and you "will need policy routing too":
`ip rule add fwmark 1 lookup 100` and `ip route add local 0.0.0.0/0 dev lo table 100`
(https://docs.kernel.org/networking/tproxy.html). For Drawbridge that means, per family (v4 and v6):
one fib rule (fwmark M lookup T) and one `local default dev lo` route in table T. These are
rtnetlink objects, not nftables objects, so they **cannot join the nft batch**: no single
transaction covers both.

## Options

| Option | Licence | Maturity | Notes |
|---|---|---|---|
| `rtnetlink` 0.24.0 (+ `netlink-packet-route` 0.34.0, `netlink-proto` 0.14.1) | MIT | pre-1.0, 31M downloads, releases 2026-11; MSRV 1.85 | tokio-based, matches Drawbridge's runtime. Frequent breaking minor releases (0.x). |
| `neli` 0.7.5 | BSD-3-Clause | pre-1.0, 48M downloads, release 2026-10 | Lower level: you build `rtmsg`/`fib_rule_hdr` messages yourself. Licence compatible but adds a third licence to the tree. |
| `netlink-packet-route` + own socket (`netlink-sys`) | MIT | as above | Encode/decode only; we'd write send/ack handling (as `firewall/netlink.rs` did before ADR 0003). |
| `ip` binary (iproute2) | GPL-2.0, run as a separate program (same reasoning as `nft`, ADR 0003) | ubiquitous | Mirrors the `nft` approach: absolute path flag, timeout, stderr classification. `ip -batch` runs lines in order and is **not** atomic. `ip -j` gives JSON for checks. |

Sources: crates.io API for versions, licences, downloads; rtnetlink repo
https://github.com/rust-netlink/rtnetlink.

### rtnetlink API fit

- `RuleNewRequest` starts with `DEFAULT_NEW_FLAGS = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL`;
  `.replace()` clears `EXCL`/`APPEND` and sets `NLM_F_REPLACE`
  (https://github.com/rust-netlink/rtnetlink/blob/main/src/flags.rs, `src/rule/add.rs`). Route
  requests use the same flags module.
- `RuleAttribute` has `FwMark`, `FwMask`, `Table`, `Priority` and `Protocol(RouteProtocol)`
  (https://github.com/rust-netlink/netlink-packet-route/blob/main/src/rule/attribute.rs), so
  everything needed, including an owner tag, is expressible (set via `message_mut()`).

## Idempotence and safety against Drawbridge's model

Kernel behaviour (`net/core/fib_rules.c`,
https://github.com/torvalds/linux/blob/master/net/core/fib_rules.c):

- **Rule add without `NLM_F_EXCL` inserts duplicates.** With `EXCL`, `rule_exists()` returns
  `-EEXIST` only if *every* field matches (action, table, priority, iif/oif, mark/mask, suppress,
  uid range, ip proto, ports, **protocol**). So "add, treat EEXIST as success" is idempotent, but
  only if every field (priority included) is fixed. `ip rule add` without `-EXCL` semantics would
  stack duplicates on each restart; ip-rule(8) also says each rule "should have an explicitly set
  unique priority value" (https://man7.org/linux/man-pages/man8/ip-rule.8.html).
- **Rule delete is a loose match**: `rule_find()` checks a field only if the request sets it
  (protocol only if nonzero, priority only if given), and removes the *first* match. A delete that
  names priority + fwmark + table + protocol therefore removes only Drawbridge's rule; a bare
  `ip rule del fwmark M` could remove someone else's.
- **Owner tag:** setting `FRA_PROTOCOL` to a private value (`ip rule add ... protocol <n>`,
  ip-rule(8)) marks the rule as ours. `ip rule flush protocol <n>` (ip-rule(8)) or a dump filtered
  on protocol then removes exactly our rules, whatever their count. Routes carry `rtm_protocol` the
  same way (`ip route ... proto <n>`).
- **Routes:** `NLM_F_CREATE | NLM_F_REPLACE` (`ip route replace`) is idempotent for the
  single `local default dev lo table T` route. Delete must name table T; `ENOENT`/`ESRCH` = already
  gone.

A design that matches the invariants:

1. **Apply (startup)**: first delete all leftovers tagged with our protocol (dump + delete, or
   `ip rule flush protocol N` / `ip route flush table T proto N`), then add rule (EXCL, fixed pref)
   and `replace` the route, for v4 and v6, **before** the nft batch that starts marking packets.
   Restart then replaces leftovers like the nft table does.
2. **Teardown**: delete the nft table first (no more marks), then delete our tagged rules/routes,
   treating "not found" as success and logging other errors without failing. Leftover routing
   state is harmless once nothing sets the mark (fail-open still holds), so teardown "always
   succeeds" in effect.
3. **Never touch others' rules**: always match on protocol tag + pref + table; choose fwmark/mask,
   table and pref as flags with defaults, and refuse to start if a rule with our pref but another
   protocol exists. Note the fwmark (`meta mark`) is distinct from the ct mark Drawbridge owns, but
   other software (WireGuard `wg-quick` uses fwmark 0xca6c and table 51820, Kubernetes CNIs) also
   uses packet marks; use a mask.
4. **Atomicity**: not achievable across netlink + nft. Order the steps so every intermediate state
   is safe: routing first (inert without marks), nft second; reverse on teardown. A failed nft
   apply after routing was installed leaves inert routing state, acceptable under "run must not
   tear down after a failed apply".

Both `rtnetlink` and `ip` can implement this. `rtnetlink` gives typed errors (`EEXIST`,
`ENOENT`) and no runtime dependency; `ip` keeps the `nft`-style model (separate GPL program,
text/JSON, stderr classification) but adds a second binary and a second path flag.

## Alternatives that avoid policy routing

- **Keep `REDIRECT`** (what host rules use now, ADR 0004, with `SO_ORIGINAL_DST`). It needs no
  routing; the cost is the DNAT itself (the kernel doc's stated drawback is that REDIRECT rewrites
  destination addresses). If #33's goal can be met with REDIRECT, no policy routing is needed.
- **eBPF `bpf_sk_assign` at TC ingress / `sk_lookup`**: bpf-helpers(7) says the TC variant
  delivers to the socket only "paired with suitable routing configuration", and `sk_lookup` acts
  only on packets already routed locally (https://man7.org/linux/man-pages/man7/bpf-helpers.7.html).
  Neither removes the routing requirement for forwarded traffic, and both add an eBPF toolchain.
- No nftables-only way exists: the TPROXY document lists policy routing as required for nft too.

## Summary

Use either `rtnetlink` (MIT, tokio, active but 0.x) or the `ip` binary (GPL-2.0, separate
process, like `nft`). Idempotence and "never touch others" come from a private `protocol` tag plus
fixed pref/table, `NLM_F_EXCL` adds treating `EEXIST` as success, `replace` for the route, and
deletes that name every identifying field. True atomicity with the nft batch is impossible; order
routing before nft on apply and after nft on teardown so every partial state is inert. The only
alternative avoiding policy routing is staying with REDIRECT.
