# AGENTS.md

Guidance for coding agents working on Drawbridge, an identity-aware L3/L4 access gateway.

## What this is

A Rust service that turns a YAML allow-list policy into nftables rules on a Linux gateway. Clients are
identified by source CIDR and arrive on a dedicated external interface (e.g. WireGuard `wg0`). Anything
not explicitly allowed is dropped.

**GitHub issues are the specification from now on.** A feature issue states what to build and a bug
issue states what is broken. Don't add new specification documents to `docs/`. Design decision records
in `docs/decisions/` (`NNNN-<issue-slug>.md`) capture why a design was chosen, and are written when a
feature is planned. Use the `plan-feature` skill for feature issues and the `fix-bug` skill for bug
issues (see `.claude/skills/`).

The documents below specify the milestones built before issues took over. They describe the current
behaviour and are background; where an open issue conflicts with one, the issue wins:

- `docs/00-specification.overview.md`: the full vision, with OIDC/OAuth identity, sessions and Axum.
- `docs/01-specification.prototype.md`: the prototype. It provisions static per-client rules on
  startup and removes them on shutdown.
- `docs/02-specification.oidc.md`: users log in to an HTTPS portal through OIDC, and their
  per-user allow list is applied to their source IP until their ID token expires. Group-based
  access is out of scope. Don't add it unless asked.
- `docs/03-specification.permissive_mode.md`: the last milestone specified this way. `--permissive`
  accepts instead of dropping, and a deduplicated kernel log records what is (or would be) dropped.

## Layout

| Path | Purpose |
|---|---|
| `src/main.rs` | Thin binary: tracing setup, `Cli::parse()`, dispatch to `cli::{run, check, teardown}` (`server`) and `cli::{init, login, logout, service}` (`client`). **No logic here.** |
| `src/lib.rs` | Library crate root. Declares the top-level modules: `cli`, `firewall`, `policy` (`pub`) and `portal`, `proxy`, `session` (`pub(crate)`). |
| `src/cli.rs` | Clap definitions: `server run|check|teardown`, `client init|login|logout` and the hidden `client service`; every flag has a `DRAWBRIDGE_*` env var. Re-exports the subcommands from `gateway` and `client`, and `Secret` (a flag's type) from `portal`. |
| `src/cli/gateway.rs` | `server` implementations: instance lock, interface check, portal flags → `PortalConfig`, signal-driven `run` lifecycle. |
| `src/cli/client.rs` | `client` implementations: `init` writes `client.yaml` and the user unit; `login`/`logout` only start/stop it through `systemctl --user`; `service` (what the unit runs) logs in through the loopback handoff, refreshes, and ends the session on SIGTERM. |
| `src/cli/client/*.rs` | `unit` (pure: unit file, XDG paths, `systemctl show` parsing, timing), `notify` (`sd_notify`), `api` (the service's portal client), `loopback` (the 127.0.0.1 listener). |
| `src/policy.rs` | Serde YAML schema (`clients`, `users`), `Policy::load`/`parse`/`validate`. Shared by every other module. |
| `src/firewall.rs` | `Firewall` handle on the `nft` binary: async `apply` / `update_sessions` / `teardown` / `check_version` / `probe`; `FirewallError` (wraps `NftError`, plus `DropLog`, `Proxy`, `Routing`, `UnsupportedVersion`, `UnparseableVersion`). Installs and clears the policy routing around the nft batches. |
| `src/firewall/ruleset.rs` | Pure `Policy` → `Ruleset` IR, including portal rules, `SessionRules`, `Mode` and the drop log's `LogSet`s; `Display` renders nft-style text (used by `check`). |
| `src/firewall/json.rs` | Pure `Ruleset` / `SessionRules` → `nft -j` documents (`nftables` crate serde types): the apply, session update and teardown batches. |
| `src/firewall/routing.rs` | TPROXY's policy routing through `rtnetlink` (ADR 0005): the pure `plan` (one `fwmark` rule and one `local` route per family) and its `ip`-syntax rendering for `check`, and `Routing::install` / `clear` by the owner tag (`protocol 219`). |
| `src/firewall/nft.rs` | Runs `nft` (`-j -f -`, `-c` dry runs, `--version`) with a 30s timeout; version parsing (floor 0.9.3) and stderr → `NftError` classification. |
| `src/session.rs` | `SessionTable` state machine (login, extend, refresh leases, logout, expire, rebuild on failure) behind an `Enforcer` trait; `spawn` runs it as the single task that changes sessions. |
| `src/proxy.rs` | Host-rule transparent proxy (ADR 0004, ADR 0005): dual-stack `IP_TRANSPARENT` `bind`, `ProxyConfig::run`, original destination (the accepted socket's local address), upstream connections from the client's address (`connect_as`; not for the gateway's own addresses, `is_local`), `authorise` (client rules ∪ the source's live session from the `SessionView`), the HTTPS SNI check and splice, and RSTs (`SO_LINGER 0`). |
| `src/proxy/sni.rs` | Pure TLS ClientHello parser: SNI, no SNI, ECH, not TLS, malformed or need more. |
| `src/proxy/http.rs` | Cleartext HTTP through hyper: every request checked by host and path (404 for a denied path, RST otherwise), h2c, `CONNECT`, ambiguous hosts, head size and timeout, Upgrade splicing, and closing a connection when the session that allowed it ends. |
| `src/proxy/droplog.rs` | The proxy's deduplicated `drawbridge drop:` / `would-drop:` lines (10s window, bounded key map, client-supplied fields escaped). |
| `src/portal.rs` | `Prepared` (TLS, OIDC discovery, listener binds) and `Servers` (serve, graceful shutdown); Axum router: `/`, `/login`, `/callback`, `/api/session` (GET, DELETE), `/api/session/refresh`, `/api/cli/token`; cookies, the bounded pending-login and CLI-grant stores, security headers. Re-exports `OidcConfig` and `Secret` from `oidc`, and the wire types from `api`. |
| `src/portal/api.rs` | JSON API types and constants shared by the portal and the client service. |
| `src/portal/oidc.rs` | OIDC relying party (`openidconnect`): discovery, auth URL with PKCE/nonce, code exchange, refresh, ID-token verification, username claim. `Authenticator` trait for tests. |
| `src/portal/*.html` | Confirmation page (inline JS refreshes, falling back to silent re-auth) and message template, embedded with `include_str!`. |
| `examples/policy.yaml` | Example policy, used by unit tests. It has client and user host rules. |
| `tests/data/example.nft` | Golden `check` output for the example policy, with `--proxy-port 3128` (so it has the `prerouting` and `proxy_tproxy` chains, and the policy routing as `#` comments). |
| `tests/data/example.json` | Golden `json::apply` document for the example policy, with the `prerouting` and `proxy_tproxy` chains. |
| `tests/data/example.kernel.nft` | Golden `nft list` output (counters stripped) after applying the example policy. |
| `tests/data/sessions.kernel.nft` | Golden `nft list` output after adding and replacing sessions incrementally, including session TPROXY rules in `proxy_tproxy`. |
| `tests/data/portal-test.{crt,key}` | Self-signed (not CA) certificate for 127.0.0.1; the client's certificate-check tests serve it. Test-only. |
| `tests/kernel.rs` | `#[ignore]`d tests against a real kernel (needs CAP_NET_ADMIN and `nft`): example golden (with the `prerouting` and `proxy_tproxy` chains and the proxy accept), `example.json` loaded with `nft`, permissive mode, 5,000-rule policy without a proxy port (no proxy chains), session add/replace/remove golden (session rules in `proxy_tproxy`), 200-session churn, and the policy routing (installed, removed at teardown, leftovers replaced without touching untagged rules, none without a proxy port; needs `ip`). |
| `e2e/` | Docker Compose end-to-end stack (`run.sh`, `compose.yaml`, `Dockerfile`, `policy.yaml`, `dex.yaml`, `systemctl-stub`). |

## Commands

```sh
cargo build
cargo test                                   # unit tests, no privileges needed
cargo clippy --all-targets                   # keep warning-free
cargo fmt
cargo run -- server check --policy examples/policy.yaml --external-iface wg0 \
    --portal-listen 192.168.50.1:8443 --proxy-port 3128   # print planned ruleset (matches tests/data/example.nft)
./e2e/run.sh                                 # full end-to-end test (Docker + Compose v2, no root)
```

Kernel integration test (needs CAP_NET_ADMIN). Use either:

```sh
cargo test --no-run && sudo unshare -n cargo test --test kernel -- --ignored
# or, without root, after ./e2e/run.sh has built the image:
docker run --rm --cap-add NET_ADMIN -v "$PWD/target/debug/deps/kernel-<hash>:/t:ro" \
    --entrypoint /t drawbridge-e2e --ignored
```

Never run `drawbridge server run` or `teardown` on the development host itself. They change the host
firewall. Use a network namespace or the e2e containers.

## Design invariants

Keep these unless the user changes them:

- **nftables layout:** there is one `inet drawbridge` table.
  - The `input` and `forward` base chains are filter chains at priority 0 with `policy accept`.
  - Each base chain does `iifname <ext> jump client_filter`, then `iifname <ext> jump drop_log`,
    then the **one default action**: `iifname <ext> counter drop` (`counter accept` in permissive
    mode). Nothing else drops. Anything not accepted must fall back to the base chain. With
    `--proxy-port`, `forward` first clears the TPROXY mark (`iifname <ext> meta mark set meta
    mark & ~M`), so the proxy accept only ever applies to locally delivered traffic: a diverted
    packet forwarded because the policy routing is missing meets the ordinary rules and the
    default action instead of reaching the backend past the proxy.
  - `client_filter` runs `ct mark != 0 goto session_flows`, then
    `ct state established,related accept`, then (with `--proxy-port`) the proxy accept
    `meta mark & M == M counter accept` (`M` is `--tproxy-mark`, one bit, default `0x2000`),
    then one portal accept rule per `--portal-listen` address, then the per-client rules, then
    `jump sessions`, and ends without a verdict. Only the two `prerouting` rules below set `M`,
    so a direct connection to the proxy port, or someone else's DNAT to it, meets the default
    action.
  - **TPROXY chains** (ADR 0005), only with `--proxy-port` (none without it): a `prerouting`
    base chain (`type filter hook prerouting priority mangle` (-150), `policy accept`) holding,
    first, `iifname <ext> meta mark set meta mark & ~M` (only Drawbridge's rules may set `M` on
    client traffic, so another user of the bit can't reach the proxy accept), then the socket
    rule
    `tcp flags & (syn | ack) != syn socket transparent 1 meta mark set meta mark | M counter accept`
    (no interface match: it also brings backend replies, on the internal interface, to the
    proxy's sockets; a bare SYN never matches, so a direct connection to the listener isn't
    marked), then `iifname <ext> jump proxy_tproxy`. `proxy_tproxy` holds one
    `ip[6] saddr S ip[6] daddr D tcp dport X [ct mark set <id>] tproxy ip[6] to :<proxy port>
    meta mark set meta mark | M counter accept` per host rule: the client rules first, then each
    live session's with its session IP as `saddr` and `ct mark set <id>`, so ending the session
    cuts the client side through `session_flows` like any session flow. The mark is ORed in, so
    other users of the packet mark keep their bits. Diversion happens before the filter hooks,
    and the policy routing delivers it locally (`input`, never `forward`), so an address rule for
    the same dest and port can't accept the backend: host rules take precedence.
  - **Drawbridge owns packet-mark bit `M`** on traffic from the external interface, as it owns
    the ct mark.
  - **Policy routing** (only with `--proxy-port`): per family, `fwmark M/M lookup T priority P`
    and `local default dev lo table T` (`--tproxy-table`, `--tproxy-rule-priority`, both default
    3128), tagged `protocol 219` (`routing::OWNER_PROTOCOL`). It can't join the nft batch, so its
    order keeps every partial state harmless: `apply` clears tagged leftovers and adds it (an
    existing entry counts as added) *before* the nft batch (it matches nothing until the table
    marks packets); without a proxy port it only clears. Teardown deletes the table *first*
    (fail-open), then the tagged routing, logging but not failing on errors (leftover routing is
    inert). Session updates never touch it; the rebuild-on-failure `apply` repairs it. Never
    delete routing that lacks the tag.
  - `sessions` holds one `ip[6] saddr <ip> jump session_<id>` per live session; each `session_<id>`
    chain holds that user's rules (with the session IP as `saddr`), and each of them does
    `ct mark set <id>` before accepting.
  - `session_flows` holds `ip[6] saddr <ip> ct mark <id> accept` per live session and nothing
    else. It is reached by `goto`, so a marked packet with no live session falls off its end
    straight back to the base chain (the base chain's `jump` is the only return point), skipping
    `ct state established`, and meets the default action. This is how ending a session also cuts
    the connections it opened. Keep the `jump` in the base chains: from a base chain, a `goto`
    would fall through to the chain policy (accept) instead. **Drawbridge owns the conntrack
    mark** of connections arriving on the external interface. Don't add anything else that sets
    ct marks on them.
  - `drop_log` logs each packet about to meet the default action, with prefix
    `drawbridge drop: ` (or `drawbridge would-drop: ` in permissive mode), once per key per 10s:
    TCP and UDP `goto drop_log_ports`, keyed by `saddr . daddr . l4proto . dport`; the rest are
    keyed by `saddr . daddr . l4proto`. Each log rule is
    `<key> != @set limit rate 50/second burst 100 packets add @set { <key> } counter log`, on
    dynamic timeout sets `drop_seen4[_proto]` / `drop_seen6[_proto]` of 65,536 entries, and is
    followed by a miss rule `<key> != @set counter` that counts new keys the limit or a full set
    kept out of the log. The inverted lookup is needed because a dynset `add` of an existing key
    still matches. Logging can lose lines, never verdicts, because the default action is a
    separate rule. When the kernel rejects an apply, `Firewall::apply` retries it as an `nft -c`
    dry run without the drop log; if that passes, the error is `FirewallError::DropLog`, naming
    the logging modules. Failing that, it dry-runs the batch without the proxy's rules (the
    `prerouting` and `proxy_tproxy` chains and the proxy accept); if that passes, the error is
    `FirewallError::Proxy`, naming `nft_tproxy`, `nft_socket` and `nf_tproxy_ipv4/6`. Each retry
    leaves out one part, so a kernel missing both gets the plain rejection. Session updates skip
    these checks. A routing failure is `FirewallError::Routing`, raised before the nft batch.
  - Session ids are nonzero `u32`s that start at a random value each run, so connections marked by
    a previous run can't match a new session.
  - A session change is one batch: add new session chains, flush `sessions`, `session_flows`
    and `proxy_tproxy` and re-add their rules for every live session (plus the client TPROXY
    rules in `proxy_tproxy`), then delete the removed chains. It never
    touches the drop log. If it fails,
    `SessionTable` falls back to a full `apply` from its state and retries every 5s until that
    succeeds. It never tears down. Until a retry succeeds, an expired session may stay enforced;
    this is logged at error.
- **Only traffic arriving on the external interface is filtered.** That interface is assumed to be
  dedicated to clients and statically addressed. Don't add DHCP, ARP or ND exceptions.
- **Access to the gateway host comes only through policy.** A client reaches the host by listing
  the gateway's IP as a `dest`. Nothing is hard-coded. There are **two exceptions**:
  - the portal: each `--portal-listen` address (which must be specific, not unspecified) gets an
    accept rule so that unauthenticated users can log in;
  - the proxy port, with `--proxy-port`: the proxy accept lets in only traffic carrying the
    TPROXY mark, which a host rule's TPROXY rule or the socket rule set, never a direct
    connection.

  The OIDC provider is *not* exempt: allow it with a normal `clients` rule.
- **Apply is atomic.** One batch does add table, delete table, then rebuilds everything. A restart
  therefore replaces leftover state. (The policy routing comes before the batch, outside it; see
  above.) A batch the kernel rejects changes nothing. After `nft` times
  out and is killed (`NftError::Timeout`), the batch may already be live. Either way `run`
  must not tear down after a failed apply: at worst that leaves the new rules enforcing.
- **One instance at a time.** `run` and `teardown` hold an exclusive lock on `--lock-file`
  (`DRAWBRIDGE_LOCK_FILE`, default `/run/drawbridge.lock`); `check` takes none.
- **The external interface must exist at startup.** `run` refuses to start otherwise, because rules
  for a misnamed interface match nothing. Names are limited to 1–15 characters from
  `[A-Za-z0-9_.-]`.
- **Shutdown is fail-open.** It deletes the table, then the tagged policy routing. Teardown is one add-table, delete-table batch, so it succeeds whether or not the table exists (and can't tell which); `server teardown` also removes the routing.
- **Permissive mode** (`--permissive`, `DRAWBRIDGE_PERMISSIVE`) changes only the default action
  and the log prefix. Sessions, the portal and the drop log work as in enforcing mode, so it shows
  exactly what enforcing would drop. `run` warns at startup when it is on. Connections it lets
  through aren't marked, so they survive a restart into enforcing mode as `established`; the
  README tells operators to flush conntrack after switching.
- **Host rules** (`proto: http|https` with `hosts`) need `--proxy-port`
  (`DRAWBRIDGE_PROXY_PORT`, nonzero); loading a policy with them fails without it, naming the flag.
  The proxy listens on `[::]:<port>` (`IPV6_V6ONLY=0`, `IP_TRANSPARENT`). Under TPROXY the
  accepted socket's local address is the original destination; it resets a connection whose
  destination is the proxy itself (any of the host's addresses on the proxy port), so only
  diverted connections are served. It connects upstream from the client's address
  (`IP_TRANSPARENT`, `IP_BIND_ADDRESS_NO_PORT`, an ephemeral port so its conntrack entry can't
  clash with the client side's), except to one of the gateway's own addresses, which it reaches
  from the gateway. Backends must route the client subnets back through the gateway. It serves at most
  4,096 connections at once, 256 per source address; over either limit it resets and logs
  `REASON=limit`, in permissive mode too. It connects upstream only to that original destination, and only when a
  rule allows it (or, in permissive mode, after logging `would-drop`). It closes connections a
  session allowed when that session leaves the `SessionView` (logout, expiry, replacement), and
  `run` aborts it (dropping every connection) before teardown. Denials are RSTs, except a denied
  path on an allowed host, which gets 404 and keeps the connection; an oversized head is reset
  rather than answered 431. The proxy's drop lines are its own (`tracing`), not the kernel's.
- **Policy is allow-only and inline per client or user** (`clients[].cidr`,
  `users[].username`, `allow[].dest/proto/ports`).
  - Validate before touching the kernel.
  - Validation errors name `clients[i].allow[j]`, `users[i].allow[j]` or `users[i]`.
  - Schema structs use `deny_unknown_fields`.
  - Client dests must match the client's address family. User dests may mix families; only those
    matching the login IP apply.
  - `users` without `--portal-listen` is a startup error.
- **Sessions:**
  - The client IP is the TCP peer address (no proxies, no X-Forwarded-For).
  - One session per source IP. Another login by the same user extends it and keeps its token; a
    different user replaces it.
  - A session lasts until the ID token's `exp`, capped at `--session-max-ttl` (default 15m) from
    each login or refresh. At 80% of the remaining lifetime the page (or the client service)
    calls `POST /api/session/refresh`: the gateway redeems the session's refresh token, verifies
    the new ID token (same username required) and extends exactly as a re-login does. On 409 (no
    usable refresh token) the page falls back to a top-level `/login?silent=1` (`prompt=none`);
    the service exits instead. Without either, the session manager removes it at `exp`.
  - Refresh tokens (`offline_access`) live only in the session table, in memory, and never leave
    the gateway. One refresh per session runs at a time (`begin_refresh` lease), and the provider
    is called outside the session task, in a spawned task so a dropped request can't strand it.
  - `DELETE /api/session` ends a session at once through the normal update batch, which also
    cuts its connections. Requests that change a session (`POST /api/session/refresh`,
    `DELETE /api/session`, `POST /api/cli/token`) require `X-Drawbridge: 1`.
  - A CLI login (`/login?cli_port&cli_challenge&cli_state`) sets no cookie: `/callback` verifies
    the login and redirects to `http://127.0.0.1:<port>/` (nothing else) with a one-time code and
    the service's state, which its listener checks. The code is valid 60s, once, from the same IP
    and with the S256 verifier; the session is provisioned only when it is redeemed. The session
    token never appears in a URL.
  - The client service holds the token only in memory. Its unit is `Type=notify` (READY once
    logged in) with `Restart=no`; a lost session fails the unit rather than reopening a browser.
    A session it can't refresh (409) is held until it expires, so a stop still ends it.
  - Sessions live in memory only: a restart drops them (users log in again).
  - Provider URLs (issuer, token endpoint, JWKS) must be https unless
    `--oidc-allow-insecure-http` is set (the e2e sets it for Dex).
  - The portal is a confidential client (secret + PKCE). The browser only holds the `__Host-`
    session cookie (HttpOnly, Secure, SameSite=Lax, no Max-Age), checked against the source IP.
  - `run` sets up the portal (TLS files, OIDC discovery, listener binds, TLS servers) before
    `apply`, so `Prepared::serve` can't fail. Nothing after `apply` may return early: every exit
    goes through teardown. At shutdown it stops the portal, aborts the session manager *then*
    tears down, so a rebuild can't recreate the table.
- `firewall/ruleset.rs` stays pure and kernel-free. Test rule generation there, not in
  `firewall.rs`.
- Keep the public API minimal: `pub` only for what `main.rs` and `tests/kernel.rs` use (and what
  their signatures name). Everything else is `pub(crate)`. Callers outside a top-level module use
  its re-exports or its `pub` child modules (only `firewall::ruleset`), not its private children.
- If you change rule generation or rendering, update `tests/data/example.nft`,
  `tests/data/example.json`, `tests/data/example.kernel.nft` and the e2e checks to match.

## nft notes

Drawbridge drives nftables only through the `nft` binary (nftables >= 0.9.3), feeding it JSON built
with the `nftables` crate's types. ADR `docs/decisions/0003-replace-rustables-with-nftables.md`
records why.

- `--nft-path` (default `/usr/sbin/nft`) must be absolute; nft is never looked up in `PATH`.
  Every `server` command, `check` included, runs `nft --version`, so `cargo run -- server check`
  needs nft installed. `--nft-skip-version-check` skips only the version floor and parse; a
  missing or hung nft is still a startup error.
- `CAP_NET_ADMIN` must survive the exec: root, or systemd `AmbientCapabilities=CAP_NET_ADMIN`.
  File capabilities on `drawbridge` alone don't reach `nft`; that's unsupported.
- Keep the JSON within what 0.9.3 parses. Log sets carry `flags: timeout` only: nft adds
  `dynamic` itself from the rule's `add @set`, and 0.9.3 rejects it in JSON.
- The TPROXY forms also follow 0.9.3's `parser_json.c` (and `tests/data/example.json` loads in a
  real 0.9.3): `tproxy` is `{"tproxy": {"family": "ip"|"ip6", "port": P}}`, with the family
  always given and a `tcp dport` match before it; `socket transparent` is a `match` on
  `{"socket": {"key": "transparent"}}` (0.9.3 knows only `transparent` and `mark`, so never emit
  the crate's `wildcard` or `cgroupv2`); `&` and `|` are two-element arrays; `tcp flags` are
  compared as numbers (`syn|ack` = 0x12, `syn` = 0x02); the `prerouting` chain's `prio` is the
  integer -150 (`mangle`), because 0.9.3's JSON takes no priority names. A kernel without
  `nft_tproxy`/`nft_socket` rejects the apply; the dry run without the proxy's rules then turns
  that into `FirewallError::Proxy`. TPROXY needs Linux 4.19.
- nft 0.9.3 lists those sets without a `flags dynamic,timeout` line, so the `*.kernel.nft`
  goldens assume a newer nft (the e2e image's).
- Licensing: Drawbridge is `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`), and so is the
  `nftables` crate. rustables, the one GPL dependency, is gone; nft runs as a separate program.

## Conventions

- Rust 2024 edition. Library errors use `thiserror`; `cli/gateway.rs`, `cli/client*` and
  `main.rs` use `anyhow` with `.context(...)`.
- Log with `tracing`; the level is set by `RUST_LOG` and defaults to `info`.
- Put unit tests in `#[cfg(test)] mod tests` next to the code they test. Fixtures go in `examples/`
  or `tests/data/`.
- Keep e2e assertions in `e2e/run.sh` and use the `tcp` / `udp` / `ping_` / `refused` / `login` /
  `silent_login` / `page_refresh` / `log_has` helpers, and `cli` / `stub` / `unit_state` /
  `drive_login` for the client CLI.
  - Every "closed" check needs a real listener behind it, and a matching "open" check after
    shutdown, so a denial is shown to come from the rules.
  - The e2e addresses and MACs are fixed in `compose.yaml`, `entrypoint.sh` and `policy.yaml`, so
    keep the three in sync.
  - Dex v2.46 (`e2e/dex.yaml`, 30s ID tokens) is the OIDC provider. It issues no
    `preferred_username`, so the e2e uses `--oidc-username-claim email`.
  - Dex runs with its experimental auth sessions on (`DEX_SESSIONS_ENABLED` in `compose.yaml`
    plus the `sessions:` block; it needs both). It keeps an SSO session in the `dex_session`
    cookie, so `silent_login` completes with no form. Before logging in as another user, or to
    test the `login_required` fallback, drop that cookie with `forget_provider`; otherwise Dex
    logs the browser in again as the previous user.
  - Dex logs a login from its session only at debug, so `dex.yaml` sets debug logging. `log_has`
    checks gateway and Dex log lines in `docker compose logs --since/--until` windows and prints
    them as evidence.
  - The kernel log isn't emitted from containers (non-init network namespaces) unless
    `net.netfilter.nf_log_all_netns=1`, so the e2e checks the drop log through rule counters and
    set contents, not log lines.
  - `drawbridge client` runs as `user` (uid 1000) in client-user, with
    `DRAWBRIDGE_SYSTEMCTL=systemctl-stub`. The stub runs the unit's `ExecStart` with a notify
    socket and models `activating` → `active` on READY=1, `inactive`/`failed` on exit. It is not
    systemd: keep it small, and detach anything it backgrounds from its caller's output.
  - The portal certificate is self-signed, so the e2e's `client init` uses
    `--insecure-skip-tls-verify`. (`openssl req -x509` makes it a CA certificate, which rustls
    refuses as a server's own even through `--ca-cert`.) The verified path, `--ca-cert` included,
    is tested in `cli/client/api.rs` against `tests/data/portal-test.crt`.
  - A gateway restarted with `dc exec -d` logs to the exec, not the container; send its output to
    `/proc/1/fd/1` when `log_has` must see it.
  - Host rules: the server runs `busybox httpd` on 80 (`/public/`, `/private/`, and the CGI
    `/cgi-bin/ip` printing the client address it sees), an endless HTTP stream on 8083,
    `openssl s_server` on 443 and a socat TLS server on 8443 printing the peer address (IPv6 in
    full, as socat writes it). Use the `http_` (status, `reset` or `timeout`), `http_body`,
    `tls` (`open`, `reset` or `timeout`), `tls_body` and `stream_start` helpers; proxy drop
    lines are checked with `log_has`. busybox httpd closes after every response, so keep-alive is
    checked against the proxy's own 404s. The server routes the client subnets via the gateway,
    which TPROXY's spoofed upstream connections need.
  - The external Docker network stands in for WireGuard. It has pinned IPv6 neighbour entries,
    because Drawbridge (correctly) drops neighbour discovery on the external interface.

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `ChrisPortman/Drawbridge`, managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The default label names: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` at the root, with ADRs in `docs/decisions/`. See `docs/agents/domain.md`.
