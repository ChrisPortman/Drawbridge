# nft tproxy and socket matching in 0.9.3 JSON

Research for issue #34. Question: can Drawbridge express `tproxy to :<port>` (both `ip` and `ip6`
in an `inet` table, with `meta mark set`) and `socket transparent 1` in the `nft -j` JSON that
nftables 0.9.3 parses? Does the `nftables` crate in `Cargo.lock` have types for them? Which kernel
versions and modules are required, and does the 0.9.3 floor have to rise?

## Answer

- **Yes, 0.9.3 parses all of it, so the floor does not need to rise.** The parser has a `tproxy`
  statement and a `socket` expression with the `transparent` and `mark` keys. `meta mark set` is
  the generic `mangle` statement. A batch using all of them passed `nft -c` and loaded into the
  kernel with nft 0.9.3 (see Experiment).
- **The crate has types for both.** `nftables` 0.6.3 (the version in `Cargo.lock`) has
  `stmt::Statement::TProxy(stmt::TProxy { family, port, addr })` and
  `expr::Expression::Socket(expr::Socket { key: SocketAttr::Transparent | Mark | Wildcard | Cgroupv2 })`.
  `meta mark set` is `Statement::Mangle` with a `Meta { key: Mark }` key. Of the socket keys,
  0.9.3 accepts only `transparent` and `mark`. `wildcard` and `cgroupv2` came later and must not
  be emitted.
- **Kernel: Linux >= 4.19.** That release added `nft_tproxy`. `nft_socket` with the
  `transparent` key arrived in 4.18. The modules are `nft_tproxy` (which pulls in
  `nf_tproxy_ipv4`, `nf_tproxy_ipv6`, `nf_defrag_ipv4` and `nf_defrag_ipv6`) and `nft_socket`
  (which pulls in `nf_socket_ipv4` and `nf_socket_ipv6`). The Kconfig options are
  `CONFIG_NFT_TPROXY`, `CONFIG_NFT_SOCKET`, `CONFIG_NF_TPROXY_IPV4/6` and `CONFIG_NF_SOCKET_IPV4/6`.
  Ubuntu 20.04's 5.4 kernel and anything newer is above this. A missing module would make the
  kernel reject the apply. It could be diagnosed the same way `FirewallError::Proxy` is today,
  with a dry run that leaves the proxy's rules out.

## JSON shapes that 0.9.3 accepts

| nft syntax | JSON |
|---|---|
| `tproxy ip to :3128` | `{"tproxy": {"family": "ip", "port": 3128}}` |
| `tproxy ip6 to :3128` | `{"tproxy": {"family": "ip6", "port": 3128}}` |
| `tproxy to :3128` (inet, no family) | `{"tproxy": {"port": 3128}}` |
| `socket transparent 1` | `{"match": {"op": "==", "left": {"socket": {"key": "transparent"}}, "right": 1}}` |
| `meta mark set 1` | `{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}` |

Source (nftables 0.9.3 release tarball, `src/parser_json.c`):

- `json_parse_socket_expr` (line 415) takes `{"key": <string>}` and accepts only `"transparent"`
  (`NFT_SOCKET_TRANSPARENT`) and `"mark"`. Anything else is `Invalid socket key value.` It is
  registered as `{ "socket", json_parse_socket_expr, CTX_F_PRIMARY }` (line 1366).
- `json_parse_tproxy_stmt` (line 1964) reads an optional `family` through `json_parse_family`
  (line 213). That accepts only `"ip"` or `"ip6"` and returns `NFPROTO_UNSPEC` when the key is
  absent. It then reads optional `addr` and `port` expressions. It is registered as
  `{ "tproxy", json_parse_tproxy_stmt }` (line 2499).
- `stmt_evaluate_tproxy` (`src/evaluate.c` line 2859) requires a transport protocol match before
  the statement ("Transparent proxy support requires transport protocol match"), and an address
  or a port. It rejects port and address ranges. `stmt_evaluate_l3proto` (line 2782) rejects a
  family that conflicts with an earlier `ip`/`ip6` match. In an inet table the family may be
  omitted ("You must specify ip or ip6 family in tproxy statement" is printed only on conflict).
  Drawbridge's rules always match `ip[6] daddr`, so it should give the family explicitly. That
  matches the output of `tproxy_stmt_json` in `src/json.c` (line 1483), which prints `family` for
  inet tables.

Crate source: `nftables-0.6.3/src/stmt.rs` line 489 (`TProxy`, with `family: Option<Cow<str>>`,
`port: u16`, `addr: Option<Cow<str>>`, where `None` fields are skipped). `nftables-0.6.3/src/expr.rs`
line 750 (`Socket`) and line 767 (`SocketAttr`, lowercase serde names). The serialised forms
match the table above. Note that `TProxy::port` is a plain `u16`, while 0.9.3 parses it as an
expression. A bare integer is a valid expression, so this works.

## Experiment

Run on 2026-12-06 in `ubuntu:20.04` (`nftables v0.9.3 (Topsy)`) with `--cap-add NET_ADMIN`, in
the container's own network namespace, on host kernel 7.0.0. The batch was an inet table with a
`filter` chain at `hook prerouting priority -150` (mangle) and these rules:

```json
{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
{"match":{"op":"==","left":{"socket":{"key":"transparent"}},"right":1}},
{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}, {"accept":null}

ip daddr 10.0.0.1 tcp dport 80   + mangle meta mark 1 + {"tproxy":{"family":"ip","port":3128}}
ip6 daddr fd00::1 tcp dport 443  + mangle meta mark 1 + {"tproxy":{"family":"ip6","port":3128}}
meta l4proto tcp                 + {"tproxy":{"port":3128}}
```

`nft -c -j -f` passed, and `nft -j -f` loaded it. `nft list ruleset` then printed:

```
type filter hook prerouting priority mangle; policy accept;
meta l4proto 6 socket transparent 1 meta mark set 0x00000001 accept
ip daddr 10.0.0.1 tcp dport 80 meta mark set 0x00000001 tproxy ip to :3128
ip6 daddr fd00::1 tcp dport 443 meta mark set 0x00000001 tproxy ip6 to :3128
meta l4proto 6 tproxy to :3128
```

`nft -j list ruleset` round-tripped the same JSON shapes. Afterwards the host had `nft_tproxy`,
`nf_tproxy_ipv4`, `nf_tproxy_ipv6`, `nft_socket`, `nf_socket_ipv4` and `nf_socket_ipv6` loaded.
`modinfo -F depends` gives `nft_tproxy: nf_defrag_ipv4,nf_defrag_ipv6,nf_tables,nf_tproxy_ipv6,nf_tproxy_ipv4`
and `nft_socket: nf_tables,nf_socket_ipv4,nf_socket_ipv6`.

Caveat: the experiment used a 7.0 kernel, not an old one. The kernel minimums below come from
upstream history and were not tested on a 4.19 kernel.

## Kernel history

- Linux 4.18: "nf_tables: add support for native socket matching",
  <https://git.kernel.org/linus/554ced0a6e2946562c20d9fffdbaf2aa7da36b1b>
  (listed in <https://kernelnewbies.org/Linux_4.18>). This is `nft_socket` with the `transparent`
  key.
- Linux 4.19: "nftables: Add native tproxy support",
  <https://git.kernel.org/linus/4ed8eb6570a49931c705512060acd50058d61616>
  (listed in <https://kernelnewbies.org/Linux_4.19>). This is `nft_tproxy`, and it split out
  `nf_tproxy_ipv4/6`.

The `socket mark` key is newer than 4.18. Drawbridge doesn't need it.

## Not covered here (outside the JSON question)

TPROXY also needs things that live outside the nft batch: policy routing
(`ip rule add fwmark 1 lookup 100`, `ip route add local 0.0.0.0/0 dev lo table 100`, and the
same for IPv6), and `IP_TRANSPARENT`/`IPV6_TRANSPARENT` on the listener, which needs
`CAP_NET_ADMIN`. A mark set with `meta mark` is separate from the conntrack mark that Drawbridge
owns (`ct mark`), so it doesn't conflict with the session design. Whatever routing setup is
chosen must pick a fwmark that doesn't collide with others on the host.
