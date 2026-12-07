//! Applies the example policy to the running kernel. Needs CAP_NET_ADMIN, so run it in a
//! throwaway network namespace:
//!
//!     cargo test --no-run && sudo unshare -n cargo test --test kernel -- --ignored
//!
//! or, without root, by running the test binary that `cargo test --no-run` prints inside the e2e
//! image (built by `e2e/run.sh`):
//!
//!     docker run --rm --cap-add NET_ADMIN -v "$PWD/target/debug/deps/kernel-<hash>:/t:ro" \
//!         --entrypoint /t drawbridge-e2e --ignored

use std::io::Write;
use std::process::{Command, Stdio};
use tokio::sync::Mutex;

use drawbridge::firewall::{
    Firewall, RoutingConfig,
    ruleset::{
        FILTER_CHAIN, LOG_SETS, Mode, PROXY_TPROXY_CHAIN, Ruleset, SESSION_FLOWS_CHAIN,
        SESSIONS_CHAIN, SessionRules, TABLE,
    },
};
use drawbridge::policy::{Allow, Client, Policy, PortSpec, Proto};

const PORTAL: &str = "192.168.50.1:8443";
const PROXY_PORT: u16 = 3128;

/// Chains without sessions: 2 filter base chains, client_filter, session_flows, sessions, the 2
/// log chains, the prerouting chain and proxy_tproxy.
const CHAINS: usize = 9;
/// Rules outside client_filter and proxy_tproxy: 3 per filter base chain (filter jump, log
/// jump, default action), forward's mark clearing, the prerouting chain's mark clearing, socket
/// rule and jump, and in the log chains 2 gotos and a log and a miss rule per set.
const FIXED_RULES: usize = 2 * 3 + 1 + 3 + 2 + 2 * LOG_SETS.len();

/// The `nft` the tests drive, as the gateway would, with the default policy routing.
fn firewall() -> Firewall {
    Firewall::new("/usr/sbin/nft", RoutingConfig::default())
}

/// Runs `ip` with `args`, panicking on failure, and returns its output.
fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().expect("ip binary");
    assert!(
        out.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The policy routing rules (both families) whose `ip rule` line contains `needle`.
fn rules_with(needle: &str) -> Vec<String> {
    [ip(&["-4", "rule", "show"]), ip(&["-6", "rule", "show"])]
        .concat()
        .lines()
        .filter(|l| l.contains(needle))
        .map(str::to_string)
        .collect()
}

/// The routes (both families, every table) whose `ip route` line contains `needle`.
fn routes_with(needle: &str) -> Vec<String> {
    let all = ["table", "all"];
    [
        ip(&[&["-4", "route", "show"], &all[..]].concat()),
        ip(&[&["-6", "route", "show"], &all[..]].concat()),
    ]
    .concat()
    .lines()
    .filter(|l| l.contains(needle))
    .map(str::to_string)
    .collect()
}

/// `lo` must be up for the local routes to mean anything in a fresh namespace.
fn loopback_up() {
    ip(&["link", "set", "lo", "up"]);
}

/// The tests share one kernel table, so they must not run concurrently.
static KERNEL: Mutex<()> = Mutex::const_new(());

fn nft_json(args: &[&str]) -> Option<serde_json::Value> {
    let out = Command::new("nft")
        .arg("-j")
        .args(args)
        .output()
        .expect("nft binary");
    out.status
        .success()
        .then(|| serde_json::from_slice(&out.stdout).unwrap())
}

fn count(listing: &serde_json::Value, kind: &str) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o.get(kind).is_some())
        .count()
}

/// `nft list` output with per-run noise (counter values) removed.
fn nft_list_normalized() -> String {
    let out = Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .output()
        .expect("nft binary");
    assert!(out.status.success(), "nft list failed");
    let mut lines = Vec::new();
    for line in String::from_utf8(out.stdout).unwrap().lines() {
        let mut tokens = Vec::new();
        let mut words = line.split_whitespace().peekable();
        while let Some(word) = words.next() {
            // A counter's values; `packets` also appears in `limit ... burst N packets`.
            let is_value = words.peek().is_some_and(|w| w.parse::<u64>().is_ok());
            if (word == "packets" || word == "bytes") && is_value {
                words.next();
            } else {
                tokens.push(word);
            }
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        lines.push(format!("{indent}{}", tokens.join(" ")));
    }
    lines.join("\n") + "\n"
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn apply_and_teardown() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let ruleset =
        Ruleset::from_policy(&policy, "wg0", &[PORTAL.parse().unwrap()], Some(PROXY_PORT)).unwrap();

    // Applying twice must replace, not duplicate, the table.
    fw.apply(&ruleset).await.unwrap();
    fw.apply(&ruleset).await.unwrap();

    let listing = nft_json(&["list", "table", "inet", TABLE]).expect("table exists");
    assert_eq!(count(&listing, "chain"), CHAINS);
    assert_eq!(count(&listing, "set"), LOG_SETS.len());
    // In client_filter: the session-flows goto, ct, proxy accept, portal, per-client rules and
    // sessions jump; then the client TPROXY rules.
    assert_eq!(
        count(&listing, "rule"),
        FIXED_RULES + 4 + ruleset.rules.len() + 1 + ruleset.tproxies.len()
    );
    assert!(!ruleset.tproxies.is_empty());
    assert!(nft_json(&["list", "chain", "inet", TABLE, FILTER_CHAIN]).is_some());
    // What the kernel holds must match the reviewed golden listing, so the JSON encoding
    // can't drift from what `check` renders.
    assert_eq!(
        nft_list_normalized(),
        include_str!("data/example.kernel.nft")
    );

    fw.teardown().await.unwrap();
    assert!(nft_json(&["list", "table", "inet", TABLE]).is_none());
    // Teardown is idempotent: a missing table is success.
    fw.teardown().await.unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn policy_routing_follows_apply_and_teardown() {
    let _guard = KERNEL.lock().await;
    loopback_up();
    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let ruleset = Ruleset::from_policy(&policy, "wg0", &[], Some(PROXY_PORT)).unwrap();

    // Twice: the second apply finds its own routing and replaces it.
    fw.apply(&ruleset).await.unwrap();
    fw.apply(&ruleset).await.unwrap();
    let rules = rules_with("proto 219");
    assert_eq!(rules.len(), 2, "{rules:?}");
    for rule in &rules {
        assert!(rule.starts_with("3128:"), "{rule}");
        assert!(rule.contains("fwmark 0x2000/0x2000 lookup 3128"), "{rule}");
    }
    let routes = routes_with("proto 219");
    assert_eq!(routes.len(), 2, "{routes:?}");
    for route in &routes {
        assert!(
            route.starts_with("local default dev lo table 3128"),
            "{route}"
        );
    }

    fw.teardown().await.unwrap();
    assert!(nft_json(&["list", "table", "inet", TABLE]).is_none());
    assert_eq!(rules_with("proto 219"), Vec::<String>::new());
    assert_eq!(routes_with("proto 219"), Vec::<String>::new());
    // With nothing left to remove, teardown still succeeds.
    fw.teardown().await.unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn apply_replaces_tagged_leftovers_and_keeps_other_routing() {
    let _guard = KERNEL.lock().await;
    loopback_up();
    // A previous run's routing at other settings, and someone else's rule on the same mark.
    ip(&[
        "rule", "add", "fwmark", "0x1/0x1", "lookup", "77", "priority", "500", "protocol", "219",
    ]);
    ip(&[
        "route", "add", "local", "default", "dev", "lo", "table", "77", "protocol", "219",
    ]);
    ip(&[
        "rule",
        "add",
        "fwmark",
        "0x2000/0x2000",
        "lookup",
        "99",
        "priority",
        "600",
    ]);

    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let ruleset = Ruleset::from_policy(&policy, "wg0", &[], Some(PROXY_PORT)).unwrap();
    fw.apply(&ruleset).await.unwrap();

    let ours = rules_with("proto 219");
    assert_eq!(ours.len(), 2, "{ours:?}");
    assert!(ours.iter().all(|r| r.contains("lookup 3128")), "{ours:?}");
    assert!(routes_with("table 77").is_empty());
    assert_eq!(rules_with("lookup 99").len(), 1);

    fw.teardown().await.unwrap();
    assert_eq!(rules_with("lookup 99").len(), 1);
    ip(&["rule", "del", "priority", "600"]);
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn no_proxy_port_installs_no_routing() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let ruleset = Ruleset::from_policy(&Policy::default(), "wg0", &[], None).unwrap();
    fw.apply(&ruleset).await.unwrap();
    assert_eq!(rules_with("proto 219"), Vec::<String>::new());
    fw.teardown().await.unwrap();
}

/// 50 clients x 10 dests x 10 ports = 5000 rules: enough acks to overflow a default-sized
/// netlink receive buffer; nft must cope with a batch this size.
fn large_policy() -> Policy {
    let clients = (0..50u8)
        .map(|c| Client {
            cidr: format!("192.168.{c}.0/24").parse().unwrap(),
            allow: vec![Allow {
                dest: (0..10u8)
                    .map(|d| format!("10.{c}.{d}.0/24").parse().unwrap())
                    .collect(),
                proto: Proto::Tcp,
                ports: (1..=10u16)
                    .map(|p| PortSpec {
                        lo: 1000 + p,
                        hi: 1000 + p,
                    })
                    .collect(),
                hosts: vec![],
            }],
        })
        .collect();
    Policy {
        clients,
        users: vec![],
    }
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn apply_large_policy() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let ruleset = Ruleset::from_policy(&large_policy(), "wg0", &[], None).unwrap();
    assert_eq!(ruleset.rules.len(), 5000);

    fw.apply(&ruleset).await.unwrap();
    let listing = nft_json(&["list", "table", "inet", TABLE]).expect("table exists");
    // No proxy port, so no mark clearing, prerouting chain, socket rule or jump to proxy_tproxy.
    assert_eq!(
        count(&listing, "rule"),
        FIXED_RULES - 4 + 2 + ruleset.rules.len() + 1
    );

    fw.teardown().await.unwrap();
}

fn session(policy: &Policy, id: u32, ip: &str) -> SessionRules {
    SessionRules::for_user(policy, id, "alice", ip.parse().unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn add_and_remove_sessions() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let mut ruleset =
        Ruleset::from_policy(&policy, "wg0", &[PORTAL.parse().unwrap()], Some(PROXY_PORT)).unwrap();
    fw.apply(&ruleset).await.unwrap();

    let s1 = session(&policy, 1, "192.168.60.7");
    let s2 = session(&policy, 2, "fd00:60::7");
    let s3 = session(&policy, 3, "192.168.60.8");
    fw.update_sessions(
        &ruleset,
        &[s1.clone(), s2.clone()],
        &[],
        &[s1.clone(), s2.clone()],
    )
    .await
    .unwrap();
    // Replacing a session (2 -> 3) and keeping another happens in one batch.
    let live = [s1.clone(), s3.clone()];
    fw.update_sessions(&ruleset, std::slice::from_ref(&s3), &[2], &live)
        .await
        .unwrap();
    let incremental = nft_list_normalized();
    assert_eq!(incremental, include_str!("data/sessions.kernel.nft"));

    // A full rebuild with the same sessions holds the same rules.
    ruleset.sessions = live.to_vec();
    fw.apply(&ruleset).await.unwrap();
    let rebuilt = nft_json(&["list", "table", "inet", TABLE]).unwrap();
    assert_eq!(count(&rebuilt, "chain"), CHAINS + 2);

    // Removing every session leaves empty dispatch and session_flows chains, so every marked
    // connection falls through to the default action, and no session chains.
    fw.update_sessions(&ruleset, &[], &[1, 3], &[])
        .await
        .unwrap();
    let listing = nft_json(&["list", "chain", "inet", TABLE, SESSIONS_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), 0);
    let listing = nft_json(&["list", "chain", "inet", TABLE, SESSION_FLOWS_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), 0);
    // Only the client TPROXY rules stay.
    let listing = nft_json(&["list", "chain", "inet", TABLE, PROXY_TPROXY_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), ruleset.tproxies.len());
    assert_eq!(
        count(
            &nft_json(&["list", "table", "inet", TABLE]).unwrap(),
            "chain"
        ),
        CHAINS
    );

    fw.teardown().await.unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn session_churn() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let ruleset = Ruleset::from_policy(&policy, "wg0", &[], Some(PROXY_PORT)).unwrap();
    fw.apply(&ruleset).await.unwrap();

    let mut live = Vec::new();
    for id in 1..=200u32 {
        let s = session(
            &policy,
            id,
            &format!("192.168.{}.{}", 60 + id / 250, id % 250 + 1),
        );
        live.push(s.clone());
        fw.update_sessions(&ruleset, &[s], &[], &live)
            .await
            .unwrap();
    }
    let listing = nft_json(&["list", "chain", "inet", TABLE, SESSIONS_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), 200);
    let listing = nft_json(&["list", "chain", "inet", TABLE, SESSION_FLOWS_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), 200);
    // Every session has a host rule, so a TPROXY rule, after the client ones.
    assert!(live.iter().all(|s| s.tproxies.len() == 1));
    let listing = nft_json(&["list", "chain", "inet", TABLE, PROXY_TPROXY_CHAIN]).unwrap();
    assert_eq!(count(&listing, "rule"), ruleset.tproxies.len() + 200);

    while let Some(s) = live.pop() {
        if live.len() % 2 == 0 {
            fw.update_sessions(&ruleset, &[], &[s.id], &live)
                .await
                .unwrap();
        } else {
            // Removing via a replacement exercises add and delete together.
            let replacement = session(&policy, s.id + 1000, "192.168.99.1");
            let mut next = live.clone();
            next.push(replacement.clone());
            fw.update_sessions(&ruleset, std::slice::from_ref(&replacement), &[s.id], &next)
                .await
                .unwrap();
            fw.update_sessions(&ruleset, &[], &[replacement.id], &live)
                .await
                .unwrap();
        }
    }
    let listing = nft_json(&["list", "table", "inet", TABLE]).unwrap();
    assert_eq!(count(&listing, "chain"), CHAINS);

    fw.teardown().await.unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn permissive_accepts_and_logs_would_drop() {
    let _guard = KERNEL.lock().await;
    let fw = firewall();
    let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
    let mut ruleset =
        Ruleset::from_policy(&policy, "wg0", &[PORTAL.parse().unwrap()], Some(PROXY_PORT)).unwrap();
    ruleset.mode = Mode::Permissive;
    fw.apply(&ruleset).await.unwrap();

    // Exactly the enforcing listing, but for the default action and the log prefix.
    let expected = include_str!("data/example.kernel.nft")
        .replace("\"wg0\" counter drop", "\"wg0\" counter accept")
        .replace("\"drawbridge drop: \"", "\"drawbridge would-drop: \"");
    assert_eq!(nft_list_normalized(), expected);
    fw.teardown().await.unwrap();
}

/// The reviewed JSON golden loads into the kernel as the reviewed listing, so the two goldens
/// can't drift apart.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `sudo unshare -n`"]
async fn example_json_loads_as_kernel_golden() {
    let _guard = KERNEL.lock().await;
    // Through stdin, so the test binary runs without the source tree (e.g. in the e2e image).
    let mut child = Command::new("nft")
        .args(["-j", "-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("nft binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(include_bytes!("data/example.json"))
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "nft -j -f example.json failed"
    );
    assert_eq!(
        nft_list_normalized(),
        include_str!("data/example.kernel.nft")
    );
    firewall().teardown().await.unwrap();
}
