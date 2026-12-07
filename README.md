# Drawbridge

Drawbridge is an identity-aware access gateway for Linux, filtering at layers 3 and 4. It turns a
YAML allow-list policy into nftables rules for traffic arriving on a dedicated client interface,
such as a WireGuard `wg0`. That traffic gets through only in two ways:

- **Static access.** Machines are identified by source CIDR and are always allowed what the policy
  lists for them.
- **User access.** People log in through a small HTTPS portal on the gateway, using your OpenID
  Connect provider (e.g. Authentik). Their personal allow list is then applied to the IP address
  they logged in from, for as long as their login stays fresh.

Everything else arriving on that interface is dropped.

```mermaid
flowchart LR
    subgraph clients["Clients (wg0, 10.8.0.0/24)"]
        laptop["Laptop<br/>(user: alice)"]
        backup["Backup server<br/>(static CIDR)"]
    end
    subgraph gw["Gateway host"]
        nft["nftables<br/>table inet drawbridge"]
        portal["Login portal<br/>https://10.8.0.1"]
        db["drawbridge server run"]
        db -- "rules" --> nft
        db --- portal
    end
    subgraph internal["Internal network (10.0.0.0/16)"]
        idp["OIDC provider<br/>(Authentik)"]
        apps["Services"]
    end
    laptop -- "wg0" --> nft
    backup -- "wg0" --> nft
    nft -- "allowed only" --> apps
    nft -- "allowed only" --> idp
    portal -. "code exchange,<br/>token verification" .-> idp
```

Behaviours to know up front:

- **Only the external interface is filtered.** Traffic arriving on any other interface (your admin
  network, the internal side) is untouched. The interface is assumed to carry only clients and to
  be statically addressed. Drawbridge makes no DHCP, ARP or IPv6 neighbour-discovery exceptions.
- **The policy is allow-only.** Nothing is reachable unless the policy says so, including the
  gateway host itself. The only built-in exception is the login portal.
- **Every change is atomic.** Rules are installed in a single nftables transaction. A rejected
  change leaves the previous rules in force.
- **Drops are logged.** Traffic that is dropped is logged to the kernel log, once per client,
  destination, protocol and port every 10 seconds.
- **Permissive mode for rollout.** With `--permissive`, traffic the policy doesn't allow is
  accepted and logged as "would-drop", so you can tune the policy on a live gateway before
  enforcing it.
- **Stopping is fail-open.** On a clean shutdown, Drawbridge deletes its table, and traffic on the
  external interface is no longer filtered. If you need fail-closed behaviour, add your own
  default-deny rules outside Drawbridge's table.
- **One instance at a time.** A lock file prevents two instances from fighting over the table.

## Contents

- [For users](#for-users)
  - [From the command line](#from-the-command-line-linux-with-systemd)
- [For network administrators](#for-network-administrators)
  - [Deployment requirements](#deployment-requirements)
  - [Commands](#commands)
  - [Writing a policy](#writing-a-policy)
    - [Host rules](#host-rules)
  - [Checking a policy](#checking-a-policy)
  - [Setting up the OIDC provider and TLS](#setting-up-the-oidc-provider-and-tls)
  - [Running as a service](#running-as-a-service)
  - [Rolling out with permissive mode](#rolling-out-with-permissive-mode)
  - [Configuration reference](#configuration-reference)
  - [Operating Drawbridge](#operating-drawbridge)
  - [Security notes](#security-notes)
- [How it works](#how-it-works)
  - [How a login works](#how-a-login-works)
  - [How the rules are laid out](#how-the-rules-are-laid-out)
- [Building and installing](#building-and-installing)

## For users

Your administrator will give you the portal address, e.g. `https://gateway.vpn.example.com`.

1. **Connect to the VPN** (or whatever network your administrator set up), then open the portal
   address in your browser.
2. **Log in.** You're taken straight to your organisation's login page. Once you've logged in, you
   come back to a page saying **"Access provisioned"**. It shows your account name, what you can
   now reach (e.g. `10.0.30.0/24 tcp/22`), and a countdown.
3. **Keep that tab open** while you work. It quietly renews your login before it runs out. With
   some providers you may see the page reload briefly when it does.

When you're finished, close the tab. Your access ends when the current login runs out (by default
within 15 minutes), and connections you still have open, such as SSH sessions, are cut at that
point too.

If something goes wrong:

| You see | What it means |
|---|---|
| **"No access"** after logging in | Your account has no access configured on this gateway. Ask your administrator. |
| **"Login expired"** or **"Login failed"** | The login took too long or couldn't be verified. Follow the link to try again. |
| The portal or login page doesn't load | Check that you're connected to the VPN. If you are, ask your administrator. |
| Access stops while the tab is open | Reload the portal page to log in again. |

Access belongs to your machine's address, not to your browser. Other programs on the same machine
use it too, and if someone else logs in from the same machine, their access replaces yours.

### From the command line (Linux with systemd)

Instead of keeping a tab open, you can let a user service keep your access alive. It runs until you
log out, stop it, or shut the machine down. Set it up once with the portal address (add
`--ca-cert <file>` if your administrator gave you a CA certificate for the portal):

```sh
drawbridge client init --portal-url https://gateway.vpn.example.com
```

Then:

```sh
drawbridge client login    # opens your browser to log in; returns once access is live
drawbridge client logout   # ends your access straight away
```

`login` prints the login URL and opens it in your browser. Log in as usual; the browser then shows
"Login received" and the command reports `Logged in as …`. If no browser opens (there's no
desktop, or you ran `init --no-browser`), open the printed URL yourself, in a browser **on the same
machine**: the login hands your access to the service through `127.0.0.1`.

`login` and `logout` only start and stop the `drawbridge-client` user service, so
`systemctl --user start drawbridge-client` and `systemctl --user stop drawbridge-client` do the
same, and `systemctl --user status drawbridge-client` shows where things stand. The service keeps
your access in memory only and never writes it to disk. If the gateway ends your session (for
example when it restarts), or can't renew it, the service stops with a failure rather than
opening your browser unprompted; run `drawbridge client login` again.

The command-line login is meant for a machine you don't share. As with the browser, access
belongs to the machine's address, so other users on it share your access anyway. They can also
see the login URL in the process list (unless `/proc` is mounted with `hidepid=2`), and could try
to get you to open a login link of their own, to take over your session. Details are in
`journalctl --user -u drawbridge-client`.

## For network administrators

This section covers deploying, configuring and operating a Drawbridge gateway. It assumes the
`drawbridge` binary is installed (see [Building and installing](#building-and-installing)).

### Deployment requirements

**Gateway host**

- Linux with nf_tables (any modern distribution kernel).
- A dedicated, statically addressed client interface, e.g. WireGuard `wg0`.
- IP forwarding enabled if clients reach networks behind the gateway
  (`net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`).
- `nft`, from nftables 0.9.3 or newer, at `/usr/sbin/nft` or the absolute path given with
  `--nft-path` (`DRAWBRIDGE_NFT_PATH`); it is never looked up in `PATH`. Every `server` command
  checks `nft --version` first, including `check`. If a newer nft prints its version in a form
  Drawbridge can't parse, `--nft-skip-version-check` (`DRAWBRIDGE_NFT_SKIP_VERSION_CHECK`) logs it
  instead; nft must still run.
- `CAP_NET_ADMIN`, in a form that survives the exec of `nft`: run as root, or under systemd with
  `AmbientCapabilities=CAP_NET_ADMIN` (as in the unit below). File capabilities on the
  `drawbridge` binary alone are not supported, because they don't pass to `nft`. Add
  `CAP_NET_BIND_SERVICE` if the portal listens on a port below 1024.
- The kernel modules for the [dropped-traffic log](#dropped-traffic-log): `nft_log`,
  `nf_log_syslog` (`nf_log_ipv4` and `nf_log_ipv6` before Linux 5.12) and `nft_limit`. Distribution
  kernels load them on demand. On hosts that disable module loading, load them at boot, or `run`
  fails with "the kernel rejected the drop log".
- For [host rules](#host-rules) only:
  - Linux 4.19 or newer, with the TPROXY modules `nft_tproxy` (with `nf_tproxy_ipv4` and
    `nf_tproxy_ipv6`) and `nft_socket`. Without them `run` fails, naming those modules.
  - Policy routing (`CONFIG_IP_MULTIPLE_TABLES`, on in distribution kernels). Drawbridge adds one
    routing rule and one local route per address family; see [Host rules](#host-rules).
  - **Backends must route replies to clients back through the gateway.** The proxy connects to
    backends from the client's own address, so a backend that reaches the client subnet some other
    way sends its replies there, and the connection fails.

**For user logins (the portal)**

- An OIDC provider reachable over **https**, from both the gateway and the clients' browsers.
- A TLS certificate and key for the portal, trusted by your users' browsers.

### Commands

The gateway's commands are under `drawbridge server`:

| Command | Purpose |
|---|---|
| `drawbridge server check` | Validate a policy and print the ruleset `run` would install. It needs no privileges and doesn't touch the kernel, but runs the `nft` version check. |
| `drawbridge server run` | Install the rules, serve the portal, and wait for SIGINT/SIGTERM; then remove the rules. |
| `drawbridge server teardown` | Remove Drawbridge's nftables table, e.g. after a crash. It succeeds whether or not the table exists. |

`drawbridge client init`, `login` and `logout` are for users' machines; see
[From the command line](#from-the-command-line-linux-with-systemd).

> **Upgrading from a version with top-level `run`, `check` and `teardown`:** change your unit's
> `ExecStart` to `drawbridge server run` *before* restarting. Otherwise the old instance shuts down
> (removing all filtering, as every shutdown does) and the new one refuses to start.

### Writing a policy

The policy is a single YAML file with two optional lists:
- `clients`: static access by source CIDR;
- `users`: per-user access after a portal login.

```yaml
# /etc/drawbridge/policy.yaml
clients:
  # Every WireGuard client may reach the identity provider and DNS, so that
  # users can log in. Without this, the login page can't load.
  - cidr: 10.8.0.0/24
    allow:
      - dest: [10.0.0.10/32]          # Authentik
        proto: tcp
        ports: [443]
      - dest: [10.0.0.53/32]          # internal DNS resolver
        proto: udp
        ports: [53]

  # A backup server, always allowed to the storage network.
  - cidr: 10.8.0.50/32
    allow:
      - dest: [10.0.20.0/24]
        proto: tcp
        ports: [22, 873, 9000-9100]
      - dest: [10.0.20.0/24]
        proto: icmp

  # IPv6 clients are listed separately; dests must match the client's family.
  - cidr: fd00:8::/64
    allow:
      - dest: ["fd00:20::/64"]
        proto: icmp

users:
  - username: alice
    allow:
      # A user's dests may mix IPv4 and IPv6; only those matching the
      # address alice logs in from are applied.
      - dest: [10.0.30.0/24, "fd00:30::/64"]
        proto: tcp
        ports: [22, 443]
      # The gateway host itself is reachable only if listed, like any other dest.
      - dest: [10.8.0.1/32]
        proto: tcp
        ports: [9100]

  - username: bob
    allow:
      - dest: [10.0.40.5/32]
        proto: any
```

Field rules:

| Field | Meaning |
|---|---|
| `clients[].cidr` | Source network, IPv4 or IPv6. Host bits are ignored (`10.8.0.7/24` means `10.8.0.0/24`). |
| `users[].username` | Matched **exactly and case-sensitively** against the configured username claim (see [below](#choosing-the-username-claim)). Must be unique. |
| `allow[].dest` | One or more destination CIDRs; must not be empty. For `clients`, every dest must be the same address family as `cidr`. |
| `allow[].proto` | `tcp`, `udp`, `icmp` (ICMP or ICMPv6 as appropriate) or `any`; or `http` / `https` for [host rules](#host-rules). |
| `allow[].ports` | Optional; `tcp`/`udp`/`http`/`https` only. Single ports (`443`) or inclusive ranges (`8000-8100`). Omitted means any port, or 80 for `http` and 443 for `https`. |
| `allow[].hosts` | Required for `http`/`https`, invalid otherwise: the hostnames allowed at `dest` (see [Host rules](#host-rules)). |

Rules are additive and allow-only; there is no deny. Replies to allowed connections are always
permitted. Unknown fields are rejected, so typos fail loudly. Errors name the offending entry:

```text
$ drawbridge server check --policy policy.yaml --external-iface wg0
2026-10-07T04:26:44.253051Z ERROR drawbridge: users[1].allow[0]: ports are only valid with tcp or udp, not icmp
```

> **Note:** a policy with `users` requires the portal to be enabled (`--portal-listen`), and
> `run` refuses to start otherwise.

#### Host rules

`proto: http` and `proto: https` rules allow web traffic by hostname, and for `http` by path, not
just by address. `dest` still names the backends' addresses, and `hosts` the names clients may ask
those backends for:

```yaml
clients:
  - cidr: 10.8.0.0/24
    allow:
      - dest: [10.0.50.10/32]
        proto: https                     # port 443 unless ports says otherwise
        hosts: [git.example.com, "*.docs.example.com"]
      - dest: [10.0.50.20/32]
        proto: http                      # port 80 unless ports says otherwise
        ports: [80, 8080]
        hosts: [wiki.example.com/team]   # only paths under /team
users:
  - username: alice
    allow:
      - dest: [10.0.50.30/32]
        proto: https
        hosts: [grafana.example.com]
```

- A host is exact or has a leading `*.` wildcard (one or more labels, not the bare domain).
  Matching ignores case and a trailing dot. `https` hosts can't have paths.
- An `http` path is a prefix on `/` boundaries: `/team` allows `/team` and `/team/x`, not
  `/teams`. It is compared byte for byte, so anything a backend might read differently never
  matches a path rule: a `.` or `..` segment (also percent-encoded, or before `;` parameters as in
  `/..;/`), a backslash, a fragment (`#`), and a percent-encoded `/`, `\`, `%`, `?` or `#`. Such a
  request gets `404` even where the backend would resolve it inside the prefix (`/team/./x`).
  A rule's path may only use letters, digits and `-._~!$&'()*+,=:@`, with no empty, `.` or `..`
  segment.
- Host rules need `--proxy-port`. nftables diverts connections from the client (or the logged-in
  user's address) to each rule's `dest` and ports to Drawbridge's built-in transparent proxy,
  with TPROXY. The proxy reads the TLS SNI or each HTTP request's `Host` header and path, and
  connects to the original destination only if a rule allows it. For a user, that lasts as long
  as the session: ending it closes the connections it allowed.
- **Backends see the client's address.** The proxy connects upstream from the client's IP (on a
  port of its own choosing), so firewalls and logs past the gateway see the real client. This
  needs the return route described under [Deployment requirements](#deployment-requirements). A backend that is one of
  the gateway's own addresses is the exception: it sees the gateway.
- TPROXY needs policy routing. With `--proxy-port`, Drawbridge marks diverted packets with
  `--tproxy-mark` (`0x2000`) and adds, for IPv4 and IPv6, `ip rule add fwmark 0x2000/0x2000 lookup
  3128 priority 3128` and `ip route add local default dev lo table 3128`, tagged `protocol 219`.
  The routing goes in before the nftables table and comes out after it; `server teardown` removes
  it too, and a restart replaces what a previous run left. Change `--tproxy-mark`,
  `--tproxy-table` or `--tproxy-rule-priority` if they clash with another tool's marks or tables
  (WireGuard, kube-proxy and most CNI plugins use other bits). Drawbridge only ORs its bit into
  the packet mark, so other bits survive, but it owns that bit on traffic from the client
  interface: it clears it there before setting it.
- Host-rule traffic goes through the gateway's `input` (client side) and `output` (backend side)
  hooks, not `forward`.
- **Host rules take precedence over address rules.** Once a host rule covers a source,
  destination and port, that traffic goes through the proxy, even if a `tcp` rule also allows it.
- **Denials:** a host that isn't allowed, an unparseable or ambiguous request, a TLS ClientHello
  without SNI or with ECH, `CONNECT`, cleartext HTTP/2 (h2c), an oversized (over 16 KiB) request
  head, and a client that doesn't send its ClientHello or request head within 10 seconds all get
  a TCP reset, like a firewall. An allowed host with a path that isn't gets `404 Not Found`, and
  the connection stays open. Every request on a keep-alive connection is checked. A keep-alive
  connection with no new request for 10 seconds is closed normally (not reset, not logged).
- **Connection limits:** the proxy serves at most 4,096 connections at once, and 256 from one
  source address. A connection over either limit is reset (in permissive mode too) and logged
  with `PROTO=tcp REASON=limit`. Each proxied connection uses two file descriptors, so give the
  service a `LimitNOFILE` well above 8,192 (the unit below sets 16384).
- Denials are logged by Drawbridge itself (not the kernel), once per distinct line every 10
  seconds, as
  `drawbridge drop: SRC=… DST=… PROTO=http|https|tcp DPT=… HOST=… [PATH=…] [REASON=…]`. `REASON`
  is one of `no-sni`, `ech`, `not-tls`, `malformed`, `timeout`, `oversized`, `h2c`, `connect`,
  `no-host`, `ambiguous-host` and `limit`; a path denial carries `PATH`. Spaces, backslashes and bytes outside printable
  ASCII in `HOST` and `PATH` are written as `\xNN`. In permissive mode the proxy lets these
  through and logs `drawbridge would-drop: `.

Limitations:
- **Domain fronting isn't detected.** HTTPS is spliced, not decrypted: a client can send an
  allowed SNI and then ask the backend for another virtual host inside TLS. Host rules are only as
  strict as the backend's own SNI and `Host` checks. Likewise only the first ClientHello is
  checked: after a HelloRetryRequest, the client's second ClientHello is spliced unread.
- **ECH is denied,** because it hides the real SNI.
- **Addresses that are only `local` routes** (AnyIP), with no interface address, don't count as
  the gateway's own: the proxy would connect to them from the client's address, and fail.
- **No h2c.** HTTP/2 over TLS works (it's spliced); cleartext HTTP/2 is reset.
- **HTTP isn't forwarded byte for byte.** The proxy parses and re-sends each request: header
  names are lowercased and framing is normalised. Some clients and servers depend on exact bytes.
- An oversized request head gets a reset, not `431`.

### Checking a policy

`check` validates the policy and prints, in `nft` syntax, exactly the ruleset `run` would install
at startup. Run it after every policy change; it's safe to run anywhere. This is the bundled
[`examples/policy.yaml`](examples/policy.yaml):

```text
$ drawbridge server check --policy examples/policy.yaml --external-iface wg0 \
    --portal-listen 192.168.50.1:8443 --proxy-port 3128
table inet drawbridge {
	set drop_seen4 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; size 65536; flags dynamic,timeout; timeout 10s; }
	set drop_seen4_proto { type ipv4_addr . ipv4_addr . inet_proto; size 65536; flags dynamic,timeout; timeout 10s; }
	set drop_seen6 { type ipv6_addr . ipv6_addr . inet_proto . inet_service; size 65536; flags dynamic,timeout; timeout 10s; }
	set drop_seen6_proto { type ipv6_addr . ipv6_addr . inet_proto; size 65536; flags dynamic,timeout; timeout 10s; }
	chain input {
		type filter hook input priority 0; policy accept;
		iifname "wg0" jump client_filter
		iifname "wg0" jump drop_log
		iifname "wg0" counter drop
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		iifname "wg0" meta mark set meta mark & 0xffffdfff
		iifname "wg0" jump client_filter
		iifname "wg0" jump drop_log
		iifname "wg0" counter drop
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "wg0" meta mark set meta mark & 0xffffdfff
		tcp flags & (syn | ack) != syn socket transparent 1 meta mark set meta mark | 0x00002000 counter accept
		iifname "wg0" jump proxy_tproxy
	}
	chain proxy_tproxy {
		ip saddr 192.168.50.0/24 ip daddr 10.0.2.0/24 tcp dport 443 tproxy ip to :3128 meta mark set meta mark | 0x00002000 counter accept
	}
	chain client_filter {
		ct mark != 0x00000000 goto session_flows
		ct state established,related accept
		meta mark & 0x00002000 == 0x00002000 counter accept
		ip daddr 192.168.50.1 tcp dport 8443 counter accept
		ip saddr 192.168.50.0/24 ip daddr 10.0.1.0/24 tcp dport 443 counter accept
		ip saddr 192.168.50.0/24 ip daddr 10.0.1.0/24 tcp dport 8000-8100 counter accept
		ip saddr 192.168.50.0/24 ip daddr 10.0.0.53/32 udp dport 53 counter accept
		ip6 saddr fd00:50::/64 ip6 daddr fd00:1::/64 meta l4proto ipv6-icmp counter accept
		jump sessions
	}
	chain session_flows {
	}
	chain sessions {
	}
	chain drop_log {
		meta l4proto tcp goto drop_log_ports
		meta l4proto udp goto drop_log_ports
		ip saddr . ip daddr . meta l4proto != @drop_seen4_proto limit rate 50/second burst 100 packets add @drop_seen4_proto { ip saddr . ip daddr . meta l4proto } counter log prefix "drawbridge drop: "
		ip saddr . ip daddr . meta l4proto != @drop_seen4_proto counter
		ip6 saddr . ip6 daddr . meta l4proto != @drop_seen6_proto limit rate 50/second burst 100 packets add @drop_seen6_proto { ip6 saddr . ip6 daddr . meta l4proto } counter log prefix "drawbridge drop: "
		ip6 saddr . ip6 daddr . meta l4proto != @drop_seen6_proto counter
	}
	chain drop_log_ports {
		ip saddr . ip daddr . meta l4proto . th dport != @drop_seen4 limit rate 50/second burst 100 packets add @drop_seen4 { ip saddr . ip daddr . meta l4proto . th dport } counter log prefix "drawbridge drop: "
		ip saddr . ip daddr . meta l4proto . th dport != @drop_seen4 counter
		ip6 saddr . ip6 daddr . meta l4proto . th dport != @drop_seen6 limit rate 50/second burst 100 packets add @drop_seen6 { ip6 saddr . ip6 daddr . meta l4proto . th dport } counter log prefix "drawbridge drop: "
		ip6 saddr . ip6 daddr . meta l4proto . th dport != @drop_seen6 counter
	}
}
# policy routing, installed before the table
# ip rule add fwmark 0x2000/0x2000 lookup 3128 priority 3128 protocol 219
# ip route add local default dev lo table 3128 protocol 219
# ip -6 rule add fwmark 0x2000/0x2000 lookup 3128 priority 3128 protocol 219
# ip -6 route add local default dev lo table 3128 protocol 219
```

User rules don't appear here. They're added per session, at login (see
[Inspecting the rules](#inspecting-the-rules)). The `set` definitions and the `drop_log` chains
implement the [dropped-traffic log](#dropped-traffic-log). The `prerouting` and `proxy_tproxy`
chains, the `meta mark` accept and the policy routing send [host rules](#host-rules) to the proxy;
without `--proxy-port` none of them is there. With `--permissive`, the base chains end
in `counter accept` and the log prefix is `drawbridge would-drop: `.

### Setting up the OIDC provider and TLS

#### Register a client

In your provider, create a **confidential** OAuth2/OpenID Connect client (one that has a secret)
for a web application:

| Setting | Value |
|---|---|
| Grant types | Authorization code (Drawbridge always uses PKCE with S256) and refresh token |
| Redirect URI | `<portal-url>/callback`, e.g. `https://gateway.vpn.example.com/callback` |
| Scopes | `openid` plus whatever `--oidc-scopes` asks for (`profile,offline_access` by default; add `email` if you match on email) |
| Token endpoint authentication | Client secret (basic) |

`offline_access` asks the provider for a refresh token, which Drawbridge keeps on the gateway and
uses to extend sessions: the browser page and the `drawbridge client` service ask the gateway to
refresh, and never see the token. Without refresh tokens, browsers fall back to re-authenticating
with the provider (silently, if it keeps an SSO session), and the client service can't keep a
session beyond its first ID token. If your provider refuses the `offline_access` scope, remove it
from `--oidc-scopes`, or logins fail.

**Authentik:** create an *OAuth2/OpenID Provider* with client type *Confidential*, add the
redirect URI above, add the `offline_access` scope mapping to its scopes, and attach it to an
*Application*. The issuer is `https://<authentik-host>/application/o/<application-slug>/`.
Authentik also keeps an SSO session, so the fallback re-authentication happens without the user
seeing anything.

Drawbridge refuses to start if the issuer, the token endpoint or the signing-key URL isn't
`https` (unless `--oidc-allow-insecure-http` is set). It also refuses if the provider can't be
reached at startup.

#### Choosing the username claim

The username claim decides **whose allow list a person gets**, so it must be a value users can't
change themselves.

| Claim | Notes |
|---|---|
| `preferred_username` (default) | Readable. Use it only if administrators, not users, control it at your provider (true of Authentik by default). |
| `email` | Accepted only when the provider marks it `email_verified: true`. Add `email` to `--oidc-scopes`. |
| `sub` | Guaranteed unique and stable, but often opaque (e.g. a UUID). |
| any other name | Read as a custom string claim, e.g. one your provider sets from a directory attribute. |

#### TLS certificate

Users' browsers must trust the portal certificate. Use a certificate from your internal CA or a
public CA, for a name that resolves to the gateway's client-side address. For a quick test, a
self-signed certificate works, but browsers will warn about it:

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
    -subj /CN=gateway.vpn.example.com \
    -addext subjectAltName=DNS:gateway.vpn.example.com,IP:10.8.0.1 \
    -keyout /etc/drawbridge/portal.key -out /etc/drawbridge/portal.crt
```

#### Make the provider reachable before login

Users' browsers have to reach the provider (and DNS) *before* they have any access. Allow both to
every client with a static `clients` rule, as in the [policy example](#writing-a-policy).
Drawbridge exempts only the portal itself automatically.

### Running as a service

An example environment file, readable only by root (`chmod 0600`):

```sh
# /etc/drawbridge/drawbridge.env
DRAWBRIDGE_POLICY=/etc/drawbridge/policy.yaml
DRAWBRIDGE_EXTERNAL_IFACE=wg0
DRAWBRIDGE_LOCK_FILE=/run/drawbridge/drawbridge.lock

DRAWBRIDGE_PORTAL_LISTEN=10.8.0.1:443
DRAWBRIDGE_PORTAL_URL=https://gateway.vpn.example.com
DRAWBRIDGE_TLS_CERT=/etc/drawbridge/portal.crt
DRAWBRIDGE_TLS_KEY=/etc/drawbridge/portal.key

DRAWBRIDGE_OIDC_ISSUER=https://auth.example.com/application/o/drawbridge/
DRAWBRIDGE_OIDC_CLIENT_ID=drawbridge
DRAWBRIDGE_OIDC_CLIENT_SECRET=change-me
DRAWBRIDGE_SESSION_MAX_TTL=15m
```

An example systemd unit. It runs as an unprivileged user with only the capabilities Drawbridge
needs:

```ini
# /etc/systemd/system/drawbridge.service
[Unit]
Description=Drawbridge access gateway
Wants=network-online.target
After=network-online.target wg-quick@wg0.service

[Service]
ExecStart=/usr/local/bin/drawbridge server run
EnvironmentFile=/etc/drawbridge/drawbridge.env
User=drawbridge
Group=drawbridge
RuntimeDirectory=drawbridge
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_NETLINK AF_INET AF_INET6 AF_UNIX
# Room for the host-rule proxy's connections (two descriptors each) and the portal.
LimitNOFILE=16384
# SIGTERM (the default) triggers a clean shutdown that removes the rules.
KillSignal=SIGTERM
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin drawbridge
sudo chown root:drawbridge /etc/drawbridge/portal.key && sudo chmod 0640 /etc/drawbridge/portal.key
sudo systemctl daemon-reload
sudo systemctl enable --now drawbridge
journalctl -u drawbridge -f
```

#### Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Checks: drawbridge server run
    Checks --> Refused: invalid policy, lock held, missing interface, TLS or OIDC error
    Refused --> [*]: exit 1, firewall untouched
    Checks --> Enforcing: rules applied atomically, portal listening
    Enforcing --> Enforcing: logins, refreshes, logouts, expiries
    Enforcing --> Stopped: SIGTERM / SIGINT
    Stopped --> [*]: portal closed, table deleted (fail-open)
```

- **Startup:** the policy, lock, interface, TLS files, OIDC provider and listen sockets are all
  checked *before* the firewall is touched. Any problem exits with an error and changes nothing.
- **Applying** replaces any table left behind by an earlier run, in the same transaction.
- **Reloading the policy:** restart the service. The new rules apply atomically, but **user
  sessions are not kept across restarts.** Users lose access until they log in again. Reloading
  the portal page is enough when the provider still has their SSO session, and an open page also
  logs in again at its next scheduled renewal. The `drawbridge client` service stops at its next
  refresh, and its users run `drawbridge client login` again.
- **Shutdown** (SIGTERM/SIGINT) closes the portal, then deletes the table.
- **After a crash or `kill -9`**, the table stays in place, still enforcing the last rules. The
  next `run` replaces it, or remove it by hand:

  ```sh
  sudo drawbridge server teardown --lock-file /run/drawbridge/drawbridge.lock
  ```

### Rolling out with permissive mode

To put Drawbridge on a gateway that already carries client traffic, without cutting anyone off
while you write the policy:

1. Write a first policy and check it with `drawbridge server check`.
2. Start Drawbridge with `--permissive` (or `DRAWBRIDGE_PERMISSIVE=true`). Everything the policy
   allows works as normal, including portal logins and user sessions. Everything else is
   **accepted** and logged with the prefix `drawbridge would-drop: `. Drawbridge warns at startup
   that it isn't enforcing.
3. Watch the log (`journalctl -k -g 'drawbridge would-drop'`). Each line is traffic that enforcing
   mode would drop. Add policy entries for what clients need, and restart to apply them.
4. When nothing you need shows up any more, restart without `--permissive`.
5. Flush the connection-tracking table, e.g. `sudo conntrack -F` (from the `conntrack` package).
   Connections that permissive mode let through are otherwise still "established" and keep
   working after the switch, however the policy treats them. Flushing also makes every other
   tracked connection on the host be re-evaluated (and, for NAT, re-established), so do it at a
   quiet moment.

Permissive mode changes only the default action and the log prefix, so the log shows exactly what
enforcing mode would drop. Connections from an expired user session are also accepted and logged,
rather than cut.

### Configuration reference

Every option can be given as a flag or as an environment variable. Environment variables are the
recommended form for a service. Run `drawbridge server run --help` for the authoritative list.

**Core**

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--policy` | `DRAWBRIDGE_POLICY` | (required) | Path to the YAML policy. |
| `--external-iface` | `DRAWBRIDGE_EXTERNAL_IFACE` | (required) | Client interface, e.g. `wg0`: 1–15 characters from `A-Za-z0-9_.-`. It must exist when `run` starts. |
| `--lock-file` | `DRAWBRIDGE_LOCK_FILE` | `/run/drawbridge.lock` | Instance lock used by `run` and `teardown`. |
| `--proxy-port` | `DRAWBRIDGE_PROXY_PORT` | (off) | TCP port of the transparent proxy for [host rules](#host-rules), e.g. `3128`; required when the policy has any. The proxy listens on every address (`[::]`), but nftables only lets diverted connections reach it, and it resets any connection made to the gateway's own addresses. Pick a port nothing else on the gateway uses. |
| `--tproxy-mark` | `DRAWBRIDGE_TPROXY_MARK` | `0x2000` | The single packet-mark bit that routes host-rule traffic to the proxy, as `0x…` or decimal. Exactly one bit. |
| `--tproxy-table` | `DRAWBRIDGE_TPROXY_TABLE` | `3128` | Routing table for the proxy's local route. Not 0 or 253–255. |
| `--tproxy-rule-priority` | `DRAWBRIDGE_TPROXY_RULE_PRIORITY` | `3128` | Priority of the routing rule for marked packets, 1–32765 (before the `main` table). |
| `--permissive` | `DRAWBRIDGE_PERMISSIVE` | off | Accept traffic the policy doesn't allow, logging it as `drawbridge would-drop: ` instead of dropping it. For rollout; see [Rolling out with permissive mode](#rolling-out-with-permissive-mode). The variable takes `true` or `false`; anything else is a startup error. |
| | `RUST_LOG` | `info` | Log level/filter, e.g. `debug` or `drawbridge=debug`. |

**Portal** (setting `--portal-listen` enables the portal and makes the other portal and OIDC
options required)

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--portal-listen` | `DRAWBRIDGE_PORTAL_LISTEN` | (off) | Comma-separated listen addresses, e.g. `10.8.0.1:443` or `10.8.0.1:443,[fd00:8::1]:443`. Each must be a specific gateway address, not `0.0.0.0`. Every client may connect to it. |
| `--portal-url` | `DRAWBRIDGE_PORTAL_URL` | | The `https://` URL users open, e.g. `https://gateway.vpn.example.com`. The OIDC redirect URI is this URL plus `/callback`. |
| `--tls-cert` | `DRAWBRIDGE_TLS_CERT` | | PEM certificate chain for the portal. |
| `--tls-key` | `DRAWBRIDGE_TLS_KEY` | | PEM private key for the portal. |

**OIDC**

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--oidc-issuer` | `DRAWBRIDGE_OIDC_ISSUER` | | Issuer URL. Its discovery document is fetched at startup. |
| `--oidc-client-id` | `DRAWBRIDGE_OIDC_CLIENT_ID` | | Client ID registered with the provider. |
| `--oidc-client-secret` | `DRAWBRIDGE_OIDC_CLIENT_SECRET` | | Client secret. **Use the environment variable**, so the secret doesn't appear in the process list. |
| `--oidc-username-claim` | `DRAWBRIDGE_OIDC_USERNAME_CLAIM` | `preferred_username` | ID-token claim matched against `users[].username`. |
| `--oidc-scopes` | `DRAWBRIDGE_OIDC_SCOPES` | `profile,offline_access` | Scopes to request besides `openid`, comma-separated, e.g. `profile,email,offline_access`. `offline_access` gets the refresh tokens that extend sessions. |
| `--oidc-allow-insecure-http` | `DRAWBRIDGE_OIDC_ALLOW_INSECURE_HTTP` | off | Permit `http://` provider URLs. **For test setups only**: the secret and tokens then travel in cleartext. |

**Sessions**

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--session-max-ttl` | `DRAWBRIDGE_SESSION_MAX_TTL` | `15m` | The longest one login, refresh or re-authentication keeps access, whatever the token's lifetime. Accepts `900`, `30s`, `15m` or `2h`; `0` means follow the token alone. |

A session lasts until the ID token expires, or until `--session-max-ttl` after the most recent
login or refresh, whichever comes first. The portal page (or the client service) refreshes it at
80% of the remaining time, through the refresh token the gateway holds. If the session has none,
the page re-authenticates with the provider instead. Once the page is closed (or the service
stopped), access, including open connections, ends at the next expiry, or at once on
`drawbridge client logout`. Browsers slow down timers in background tabs, so keep the provider's ID-token lifetime and
`--session-max-ttl` at a few minutes or more; otherwise renewals can arrive late and access lapses
briefly.

**Client** (`drawbridge client init`; `client.yaml` holds the result, and the same flags and
variables override it for the service)

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--portal-url` | `DRAWBRIDGE_PORTAL_URL` | (required for `init`) | The portal's `https://` URL, as for the gateway. |
| `--ca-cert` | `DRAWBRIDGE_CA_CERT` | | PEM CA certificates to trust for the portal besides the system's, comma-separated. |
| `--no-browser` | `DRAWBRIDGE_NO_BROWSER` | off | `init` only: don't open a browser; `login` still prints the URL. |
| `--insecure-skip-tls-verify` | `DRAWBRIDGE_INSECURE_SKIP_TLS_VERIFY` | off | Don't check the portal's certificate. **For test setups only**: anyone on the path could then pose as the portal and take the session. The service warns at startup, and `client login` shows "(portal certificate checks off)". Can't be combined with `--ca-cert`. Once `init` has saved it, the variable can't turn checks back on; re-run `init` without the flag. (The service talks only to the portal; the browser checks the provider's certificate.) |
| `--config` | `DRAWBRIDGE_CLIENT_CONFIG` | `$XDG_CONFIG_HOME/drawbridge/client.yaml` | The service's settings file. |

`init` writes `~/.config/drawbridge/client.yaml` and the user unit
`~/.config/systemd/user/drawbridge-client.service` (`Type=notify`, `Restart=no`, no core dumps,
a light sandbox), and reloads the user manager. The service opens the browser through
`systemd-run --user`, as a unit of its own outside that sandbox. `systemd-analyze --user verify ~/.config/systemd/user/drawbridge-client.service`
checks the unit.

### Operating Drawbridge

#### Inspecting the rules

```sh
sudo nft list table inet drawbridge            # everything
sudo nft list chain inet drawbridge sessions   # who is logged in, from where
```

With alice logged in from `10.8.0.23`, the session parts look like this:

```text
	chain session_flows {
		ip saddr 10.8.0.23 ct mark 0x5f3a91c2 accept
	}

	chain sessions {
		ip saddr 10.8.0.23 jump session_1597673922
	}

	chain session_1597673922 {
		ip saddr 10.8.0.23 ip daddr 10.0.30.0/24 tcp dport 22 ct mark set 0x5f3a91c2 counter accept
		ip saddr 10.8.0.23 ip daddr 10.0.30.0/24 tcp dport 443 ct mark set 0x5f3a91c2 counter accept
		ip saddr 10.8.0.23 ip daddr 10.8.0.1 tcp dport 9100 ct mark set 0x5f3a91c2 counter accept
	}
```

Each rule has a `counter`, so `nft list` also shows packets and bytes per rule. The counters on
the last rule of the `input` and `forward` chains show how much traffic is being denied (or, in
permissive mode, would be).

#### Dropped-traffic log

Every packet about to be dropped is logged to the kernel log, which journald and syslog collect,
with the prefix `drawbridge drop: ` (`drawbridge would-drop: ` in permissive mode):

```text
drawbridge drop: IN=wg0 OUT=eth1 SRC=10.8.0.23 DST=10.0.30.5 ... PROTO=TCP SPT=51234 DPT=3389 ...
```

`IN` and `OUT` tell forwarded traffic (`OUT` set) from traffic to the gateway itself. To keep the
log readable, each source, destination, protocol and destination port (TCP and UDP) is logged at
most once every 10 seconds; retries and repeated attempts within that window aren't logged again,
but are still dropped. Read it with `journalctl -k -g drawbridge`.

The recently logged keys are kept in the sets `drop_seen4`, `drop_seen4_proto`, `drop_seen6` and
`drop_seen6_proto` (65,536 entries each). `sudo nft list set inet drawbridge drop_seen4` shows
what was logged in the last 10 seconds.

To protect the journal from a scan, each of the four log rules writes at most 50 lines a second
(after a burst of 100). A new key held back by that limit, or because its set is full, isn't
logged then, but is counted by the rule after it (`... != @drop_seen4 counter`), and is logged on
a later packet once there's room. So if those counters in `drop_log` and `drop_log_ports` aren't
zero, the log is incomplete: someone, often a scanner, is generating more new keys than it shows.

> **Note:** the kernel doesn't log from inside containers (non-initial network namespaces) unless
> `net.netfilter.nf_log_all_netns=1` is set on the host. On a normal gateway host this doesn't
> apply.

#### Logs

Drawbridge logs to stderr (the journal under systemd). Set `RUST_LOG=debug` for more detail. Key
messages:

| Message | Meaning |
|---|---|
| `access provisioned` | Startup finished; the rules are in force. |
| `permissive mode: …` | Started with `--permissive`: traffic outside the policy is accepted, not dropped. |
| `portal listening` | The portal is accepting connections on the logged address. |
| `session provisioned` / `session extended` / `session replaced` | A user logged in, renewed (`via="refresh"` or `via="login"`), or a different user took over an IP. |
| `session expired` / `session ended` | A session reached its expiry, or its user logged out; it was removed. |
| `refresh token rejected; refresh disabled for this session` | The provider refused the refresh token. The session runs to its expiry; browsers re-authenticate, the client service stops. |
| `refresh failed; provider unreachable` | A refresh couldn't reach the provider; clients retry. |
| `login refused: no policy for user` | The username isn't in the policy (the user saw "No access"). |
| `login verification failed` / `provider refused the login` | Token verification failed, or the provider returned an error. |
| `session update failed; rebuilding` | An incremental change failed; Drawbridge is rebuilding the whole table from its state. |
| `firewall rebuild failed; will retry` | The rebuild failed too; it retries every 5 seconds. Until it succeeds, the previous rules stay in force, possibly including an expired session. |
| `firewall resynchronised` | A retry succeeded. |
| `access deprovisioned` | Clean shutdown; the table was removed. |

#### Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `external interface "wg0" not found` | The interface isn't up yet. Order the service after it (`After=wg-quick@wg0.service`). |
| `another drawbridge instance holds …` | Another instance is running, or `teardown` is in progress. Only one may manage the table. |
| `… is not https; set --oidc-allow-insecure-http …` | The issuer or one of its endpoints is plain http. Fix the provider URL; use the flag only for tests. |
| `contacting OIDC issuer …` | The gateway can't reach the provider, or the issuer URL is wrong. It must match the provider's `issuer` exactly, including any trailing slash. |
| `the policy has users, but the login portal is disabled` | Set `--portal-listen`, or remove `users`. |
| `portal listen address … must be a specific address` | Use the gateway's client-side address, not `0.0.0.0` or `[::]`. |
| The login page never loads | Clients can't reach the provider or DNS. Add a static `clients` rule for them. |
| "No access" after logging in | The username claim's value doesn't exactly match a `users[].username`. Check the claim name and case; log at `debug` to see the verified username. |
| Access ends while the page is open | The provider issues no refresh tokens and can't re-authenticate silently (it shows its login form instead), or the tab's timers were throttled. Check that `--oidc-scopes` has `offline_access` and the client may use the refresh-token grant, and the provider's token lifetimes. |
| `drawbridge client login` fails with `session lost: the gateway cannot refresh this session` | The provider issued no refresh token, or refused it. As above. |
| The client service logs `client token request from another address` at the gateway / `address_mismatch` | The browser reached the portal from a different address than the service, e.g. over IPv6 while the service used IPv4. Use a portal URL that resolves to one address family. |

### Security notes

- **Fail-open by design.** Stopping Drawbridge removes all filtering on the external interface. If
  an outage must never open the network, add your own default-deny rules outside Drawbridge's
  table.
- **Permissive mode doesn't protect anything.** It accepts all traffic on the external interface
  that the policy doesn't, so use it only while rolling out, and check that production runs
  without `DRAWBRIDGE_PERMISSIVE`.
- **The portal is the only automatic exception.** Every client may connect to the listen
  addresses; everything else, including the provider and DNS, must be allowed in the policy.
- **Host rules are enforced in userspace.** The proxy decides on the SNI or the HTTP request,
  without decrypting TLS, so domain fronting gets past it (see [Host rules](#host-rules)). It
  runs inside the gateway process, so a stopped gateway leaves host-rule traffic, like everything
  else, unfiltered.
- **Source IP is identity.** A session is bound to the TCP peer address the user logged in from.
  Don't put a reverse proxy or NAT in front of the portal, because every user would then share one
  address. On WireGuard, each peer's source addresses are fixed by its `AllowedIPs`, which stops
  peers from spoofing each other.
- **Sessions and cookies.** The browser holds only a random 256-bit session token. It's in a
  `__Host-` cookie marked HttpOnly, Secure and SameSite=Lax, valid only from the same source IP.
  Logins use state, nonce and PKCE, and the login cookie ties each callback to the browser and
  address that started it. Requests that refresh or end a session must carry an `X-Drawbridge`
  header, which another site's page can't send.
- **Refresh tokens stay on the gateway,** in memory, and are dropped (not revoked at the provider)
  when the session ends. A session can therefore last as long as the provider keeps honouring its
  refresh token while a page or client service is running, at most `--session-max-ttl` per
  refresh. Set the provider's idle and absolute refresh-token lifetimes to bound how long one
  login can last. To cut someone off, disable them at the provider: their next refresh fails.
- **The command-line handoff.** For `drawbridge client`, the portal sends the browser to
  `http://127.0.0.1:<port>/` with a one-time code instead of setting a cookie. The code is valid
  for 60 seconds, once, from the same source IP, and only together with the PKCE verifier the
  service holds, so the session token never appears in a URL. Access is provisioned only when the
  code is redeemed. The redirect carries a random state from the service, whose listener ignores
  anything else. The portal never redirects anywhere but `127.0.0.1`.
- **Protect the secrets.** Keep the client secret in an environment file readable only by root,
  and the TLS key readable only by the service.
- **Choose the username claim carefully.** See
  [Choosing the username claim](#choosing-the-username-claim).

## How it works

Implementation details, for anyone who wants to know what Drawbridge does on the wire and in the
kernel.

### How a login works

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser (10.8.0.23)
    participant P as Drawbridge portal
    participant I as OIDC provider
    participant S as Session manager
    participant N as nftables

    B->>P: GET https://10.8.0.1/
    P-->>B: 303 to /login (no session)
    B->>P: GET /login
    P-->>B: 303 to provider (state, nonce, PKCE), login cookie
    B->>I: Authenticate
    I-->>B: 303 to /callback?code=...&state=...
    B->>P: GET /callback
    P->>I: Exchange code (client secret + PKCE verifier)
    I-->>P: ID token
    P->>P: Verify signature, issuer, audience, expiry, nonce
    P->>S: Login alice from 10.8.0.23, until exp
    S->>N: Add session chain + dispatch rule (one transaction)
    P-->>B: Session cookie, 303 to /
    B->>P: GET / and /api/session
    P-->>B: "Access provisioned" page

    loop While the page stays open
        Note over B: At 80% of the remaining lifetime
        B->>P: POST /api/session/refresh
        P->>I: Refresh token grant
        I-->>P: New ID token (and refresh token)
        P->>S: Extend session to the new expiry
        Note over B,P: No refresh token (409): GET /login?silent=1,<br/>prompt=none, through /callback as above
    end

    Note over S: Browser closed: no refresh
    S->>N: At expiry, remove the session chain, cutting its open connections
```

With `drawbridge client`, the user service takes the page's place:

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant C as drawbridge client login
    participant V as drawbridge-client.service
    participant B as Browser
    participant P as Drawbridge portal

    U->>C: drawbridge client login
    C->>V: systemctl --user start
    V->>V: Listen on 127.0.0.1:N, make a PKCE verifier and a state
    V-->>C: STATUS=Log in at /login?cli_port=N&cli_challenge=...&cli_state=...
    V->>B: Open the login URL
    B->>P: GET /login?cli_port=N&..., then the provider, then /callback
    P-->>B: 303 to http://127.0.0.1:N/?code=one-time&state=...
    B->>V: GET /?code=one-time&state=...
    V->>P: POST /api/cli/token (code, verifier)
    P->>P: Provision the session
    P-->>V: Session token
    V-->>C: READY=1: access is live
    loop Until stopped
        V->>P: POST /api/session/refresh, at 80% of the remaining lifetime
    end
    U->>C: drawbridge client logout
    C->>V: systemctl --user stop (SIGTERM)
    V->>P: DELETE /api/session: the session ends now
```

### How the rules are laid out

Drawbridge owns a single table, `inet drawbridge`, which handles IPv4 and IPv6. Packets arriving
on the external interface take this path:

```mermaid
flowchart TD
    in["input / forward hooks<br/>(priority 0, policy accept)"] --> iif{"arrived on wg0?"}
    iif -- no --> pass["accept (not filtered)"]
    iif -- yes --> mark{"ct mark set?<br/>(connection opened by a session)"}
    mark -- yes --> flows{"session_flows:<br/>session still live?"}
    flows -- no --> log
    flows -- yes --> acc0["accept"]
    mark -- no --> est{"established or related?"}
    est -- yes --> acc1["accept"]
    est -- no --> portalr{"portal address and port?"}
    portalr -- yes --> acc2["accept"]
    portalr -- no --> static{"matches a clients rule?"}
    static -- yes --> acc3["accept"]
    static -- no --> sess{"sessions: source IP<br/>has a live session?"}
    sess -- yes --> schain{"session chain:<br/>a rule matches?"}
    schain -- yes --> acc4["set ct mark, accept"]
    schain -- no --> log
    sess -- no --> log
    log["drop_log: log, unless this key<br/>was logged in the last 10s"] --> def["default action:<br/>drop (accept with --permissive)"]
```

- Every session gets its own chain, `session_<id>`. Logins, extensions and expiries each change
  the firewall in one transaction.
- Connections a session opens are tagged with the session's id as their conntrack mark. When the
  session ends, `session_flows` no longer accepts their packets, and they meet the default action,
  so access really stops, not just for new connections.
- There is exactly one default action, the last rule of each base chain. Everything not accepted
  along the way returns to it, after `drop_log`.
- **Drawbridge owns the conntrack mark** on connections arriving on the external interface. Don't
  run other tools that set conntrack marks on that traffic.
- With host rules, a filter `prerouting` chain (priority mangle) runs first. It clears the mark bit
  on traffic from `wg0`, so only Drawbridge sets it there; `forward` clears it too, so if the
  policy routing goes missing, diverted traffic is dropped rather than forwarded past the proxy.
  Its next rule marks
  every packet of the proxy's own sockets except a bare SYN (`socket transparent 1`), which brings
  backend replies and the rest of each client connection to the proxy. Then
  `iifname wg0 jump proxy_tproxy` diverts each host rule's source, `dest` and ports to
  `--proxy-port` with TPROXY and the mark; a session's rules also set its conntrack mark. The
  mark's routing rule delivers the packet locally, so it reaches `input`, never `forward`, and no
  address rule can accept it for the backend. `client_filter` accepts it right after
  `established,related` by the mark (`meta mark & 0x00002000 == 0x00002000`). Only those two
  `prerouting` rules set the mark, so a direct connection to the proxy port, or another tool's
  DNAT to it, meets the default action. `proxy_tproxy` is rebuilt with every session change, in
  the same transaction.
- Session ids start at a random value on each run, so connections marked before a restart can't
  pass as a new session's.

## Building and installing

### Build requirements

- Rust 1.89 or newer.

### Installing

```sh
sudo apt-get install -y build-essential nftables    # Debian/Ubuntu: compiler, and nft to run
cargo build --release
sudo install -m 0755 target/release/drawbridge /usr/local/bin/drawbridge
drawbridge --version
```

### Development

```sh
cargo build
cargo test                            # unit tests, no privileges needed
cargo clippy --all-targets
./e2e/run.sh                          # full end-to-end test in Docker (no root needed)
```

The end-to-end test starts a Docker Compose stack:
- a gateway, a server and three clients on a stand-in for WireGuard;
- [Dex](https://dexidp.io/) as the OIDC provider, with SSO sessions, refresh tokens and 30s ID
  tokens.

It checks static allow and deny paths over IPv4 and IPv6, and portal logins: refused users, IP
binding, refreshes, silent re-authentication from the provider's SSO session, the fallback to the
login form when the provider has no session, and expiry cutting a live connection. It runs
`drawbridge client init`, `login` and `logout` as an unprivileged user, with a stand-in for
`systemctl` (`e2e/systemctl-stub`), and checks that the service's refreshes keep access past the
first token's expiry and that logging out cuts it at once. Gateway and Dex log lines and the CLI's
output are printed with the checks. Finally, it checks that everything opens up again after
shutdown, and restarts the gateway without refresh tokens to check the fallbacks.

To watch re-authentication in a browser on a Linux host (which can reach the stack's bridge
addresses), start the stack on its own from `e2e/` (`run.sh` tears it down when it exits):

```sh
docker compose -p drawbridge-e2e up -d --build --wait
docker compose -p drawbridge-e2e logs -f gateway dex    # in another terminal
```

Open `https://172.30.0.2:8443/`, accept the self-signed certificate and log in
as `alice@example.com` with password `password`. The countdown starts at about 30s; a few seconds
before it ends the page refreshes and the countdown resets. The gateway logs
`session extended … via="refresh"`. Keep the tab
in the foreground, since browsers throttle background timers. Stop the stack with
`docker compose -p drawbridge-e2e down`.

The kernel integration tests need `CAP_NET_ADMIN`. Run them in a throwaway network namespace, or
in the e2e image:

```sh
cargo test --no-run && sudo unshare -n cargo test --test kernel -- --ignored
```

Never run `drawbridge server run` or `teardown` on a development machine; they change its firewall. See
[`AGENTS.md`](AGENTS.md) for the design invariants and code layout, and [`docs/`](docs/) for the
specifications.

## License

The Drawbridge source is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
