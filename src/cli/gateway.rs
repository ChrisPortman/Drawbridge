//! Subcommand implementations.

use std::fs::{File, OpenOptions, TryLockError};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::signal::unix::{SignalKind, signal};
use tracing::{error, info, warn};

use super::{
    CheckArgs, LockArgs, NftArgs, PolicyArgs, PortalArgs, RunArgs, TeardownArgs, TproxyArgs,
};
use crate::firewall::ruleset::{Mode, Ruleset, TABLE};
use crate::firewall::{Firewall, RoutingConfig};
use crate::policy::Policy;
use crate::portal::{OidcConfig, PortalConfig, Prepared, Servers};
use crate::proxy::{self, ProxyConfig};
use crate::session::{self, Kernel, SessionTable};

/// How long open portal connections get to finish at shutdown.
const PORTAL_DRAIN: Duration = Duration::from_secs(2);

fn load(args: &PolicyArgs, tproxy: &TproxyArgs) -> anyhow::Result<(Policy, Ruleset)> {
    let policy = Policy::load(&args.policy)?;
    let mut ruleset = Ruleset::from_policy(
        &policy,
        &args.external_iface,
        &args.portal_listen,
        args.proxy_port,
    )?;
    if args.permissive {
        ruleset.mode = Mode::Permissive;
    }
    ruleset.tproxy_mark = tproxy.tproxy_mark;
    Ok((policy, ruleset))
}

/// Unwraps a required portal option, naming its flag and environment variable.
fn required<T>(value: Option<T>, flag: &str) -> anyhow::Result<T> {
    let env = format!("DRAWBRIDGE_{}", flag.to_uppercase().replace('-', "_"));
    value.with_context(|| format!("--{flag} ({env}) is required when the portal is enabled"))
}

/// Builds the portal's configuration from its flags, which are required once it is enabled.
fn portal_config(args: &PortalArgs, listen: &[SocketAddr]) -> anyhow::Result<PortalConfig> {
    let url = required(args.portal_url.clone(), "portal-url")?;
    if url.scheme() != "https" {
        bail!("--portal-url must be an https URL, got {url}");
    }
    let redirect_url = url.join("callback").context("building the redirect URL")?;
    let tls_cert = required(args.tls_cert.clone(), "tls-cert")?;
    let tls_key = required(args.tls_key.clone(), "tls-key")?;
    Ok(PortalConfig {
        oidc: OidcConfig {
            issuer: required(args.oidc_issuer.clone(), "oidc-issuer")?,
            client_id: required(args.oidc_client_id.clone(), "oidc-client-id")?,
            client_secret: required(args.oidc_client_secret.clone(), "oidc-client-secret")?,
            redirect_url: redirect_url.into(),
            username_claim: args.oidc_username_claim.clone(),
            scopes: args.oidc_scopes.clone(),
            allow_insecure_http: args.oidc_allow_insecure_http,
        },
        tls_cert,
        tls_key,
        listen: listen.to_vec(),
    })
}

/// Takes the instance lock, so one instance can't remove the table another is enforcing with.
/// The lock is released when the returned file is dropped.
fn lock(args: &LockArgs) -> anyhow::Result<File> {
    let path: &Path = &args.lock_file;
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("opening lock file {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            bail!("another drawbridge instance holds {}", path.display())
        }
        Err(TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// Checks `nft --version`; with `--nft-skip-version-check`, only that nft runs, and logs it.
async fn firewall(args: &NftArgs, routing: RoutingConfig) -> anyhow::Result<Firewall> {
    let firewall = Firewall::new(&args.nft_path, routing);
    let skip = args.nft_skip_version_check;
    let raw = firewall.check_version(skip).await.context("checking nft")?;
    if skip {
        warn!(nft = %args.nft_path.display(), version = raw, "nft version check skipped");
    }
    Ok(firewall)
}

pub async fn check(args: &CheckArgs) -> anyhow::Result<()> {
    let (_, ruleset) = load(&args.policy, &args.tproxy)?;
    let firewall = firewall(&args.nft, args.tproxy.routing()).await?;
    print!("{}", plan_text(&ruleset, &firewall));
    Ok(())
}

/// What `check` prints: the ruleset in nft syntax, then (with a proxy port) the policy routing
/// as `#` comments in `ip` syntax, which `run` installs before the ruleset.
fn plan_text(ruleset: &Ruleset, firewall: &Firewall) -> String {
    let mut text = ruleset.to_string();
    let routing = firewall.planned_routing(ruleset);
    if !routing.is_empty() {
        text.push_str("# policy routing, installed before the table\n");
        for line in routing {
            text.push_str(&format!("# {line}\n"));
        }
    }
    text
}

pub async fn run(args: &RunArgs) -> anyhow::Result<()> {
    let (policy, ruleset) = load(&args.policy, &args.tproxy)?;
    let listen = &args.policy.portal_listen;
    if !policy.users.is_empty() && listen.is_empty() {
        bail!("the policy has users, but the login portal is disabled; set --portal-listen");
    }
    let _lock = lock(&args.lock)?;

    // A misnamed interface would install rules that match nothing, leaving clients unfiltered.
    let iface = &ruleset.external_iface;
    let iface_index = nix::net::if_::if_nametoindex(iface.as_str())
        .with_context(|| format!("external interface {iface:?} not found"))?;

    // Fail on a missing nft or capability before any network side effects.
    let firewall = firewall(&args.nft, args.tproxy.routing()).await?;
    firewall
        .probe()
        .await
        .context("checking that nft can change the ruleset")?;

    // Set up before touching nftables, so a misconfiguration can't leave the table provisioned.
    let prepared = if listen.is_empty() {
        None
    } else {
        Some(Prepared::new(portal_config(&args.portal, listen)?).await?)
    };
    let proxy_listener = match ruleset.proxy_port {
        None => None,
        Some(port) => {
            Some(proxy::bind(port).with_context(|| format!("binding the proxy on port {port}"))?)
        }
    };

    // Install handlers before touching nftables so a signal during apply still reaches teardown.
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;

    // The apply batch is atomic: if it fails, the previous state (including any table left by an
    // earlier run) is still in place, so tearing down here could only remove enforcement.
    // Nothing after it may return early: every exit must go through the teardown below.
    firewall
        .apply(&ruleset)
        .await
        .context("provisioning access")?;
    info!(
        table = TABLE,
        iface = %iface,
        iface_index,
        rules = ruleset.rules.len(),
        mode = ?ruleset.mode,
        proxy_port = ruleset.proxy_port,
        tproxy_mark = ruleset.proxy_port.map(|_| format!("{:#x}", ruleset.tproxy_mark)),
        tproxy_table = ruleset.proxy_port.map(|_| args.tproxy.tproxy_table),
        tproxy_rule_priority = ruleset.proxy_port.map(|_| args.tproxy.tproxy_rule_priority),
        "access provisioned"
    );
    if ruleset.mode == Mode::Permissive {
        warn!("permissive mode: traffic outside the policy is logged and allowed, not dropped");
    }

    let mut servers = Servers::default();
    let mut sessions_task = None;
    // Live sessions for the host-rule proxy; constant and empty without a portal.
    let mut session_view = session::idle_view();
    let policy = Arc::new(policy);
    if let Some(portal) = prepared {
        let (sessions, view, task) = session::spawn(SessionTable::new(
            policy.clone(),
            Kernel {
                firewall: firewall.clone(),
                base: ruleset.clone(),
            },
            args.portal.session_max_ttl,
        ));
        sessions_task = Some(task);
        session_view = view;
        servers = portal.serve(sessions);
    }
    let mut proxy_task = proxy_listener.map(|listener| {
        let config = ProxyConfig::new(&policy, session_view, ruleset.mode, listener);
        tokio::spawn(config.run())
    });

    // A dead portal or session manager can't be recovered from; shut down (fail-open) and report.
    let proxy_exited = async {
        match proxy_task.as_mut() {
            Some(task) => task.await,
            None => std::future::pending().await,
        }
    };
    let sessions_exited = async {
        match sessions_task.as_mut() {
            Some(task) => task.await,
            None => std::future::pending().await,
        }
    };
    let failure = tokio::select! {
        _ = sigint.recv() => { info!("received SIGINT"); None }
        _ = sigterm.recv() => { info!("received SIGTERM"); None }
        Some(e) = servers.stopped() => Some(e.into()),
        exited = sessions_exited => {
            // The handle has completed; awaiting it again below would panic and skip teardown.
            sessions_task = None;
            Some(match exited {
                Ok(()) => anyhow::anyhow!("session manager stopped"),
                Err(e) => anyhow::Error::new(e).context("session manager panicked"),
            })
        }
        exited = proxy_exited => {
            proxy_task = None;
            Some(match exited {
                Ok(()) => anyhow::anyhow!("proxy stopped"),
                Err(e) => anyhow::Error::new(e).context("proxy panicked"),
            })
        }
    };
    if let Some(e) = &failure {
        error!("{e:#}");
    }

    servers.shutdown(PORTAL_DRAIN).await;
    // Aborting the proxy also drops the connections it serves.
    if let Some(task) = proxy_task {
        task.abort();
        let _ = task.await;
    }
    // The session manager must be gone before teardown, or a rebuild could recreate the table.
    if let Some(task) = sessions_task {
        task.abort();
        let _ = task.await;
    }

    firewall.teardown().await.context("deprovisioning access")?;
    info!(table = TABLE, "access deprovisioned");
    failure.map_or(Ok(()), Err)
}

pub async fn teardown(args: &TeardownArgs) -> anyhow::Result<()> {
    let _lock = lock(&args.lock)?;
    // Teardown removes routing by its owner tag, so the table and priority don't matter here.
    let firewall = firewall(&args.nft, RoutingConfig::default()).await?;
    // The batch is idempotent: it succeeds whether or not the table exists.
    firewall.teardown().await.context("removing table")?;
    info!(table = TABLE, "table and policy routing removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn tproxy() -> TproxyArgs {
        TproxyArgs {
            tproxy_mark: 0x2000,
            tproxy_table: 3128,
            tproxy_rule_priority: 3128,
        }
    }

    fn args(proxy_port: Option<u16>) -> PolicyArgs {
        PolicyArgs {
            policy: PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/policy.yaml")),
            external_iface: "wg0".into(),
            portal_listen: vec!["192.168.50.1:8443".parse().unwrap()],
            proxy_port,
            permissive: false,
        }
    }

    #[test]
    fn host_rules_without_proxy_port_name_the_flag() {
        let err = load(&args(None), &tproxy()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("--proxy-port"), "{msg}");
        assert!(msg.contains("DRAWBRIDGE_PROXY_PORT"), "{msg}");
    }

    #[test]
    fn check_prints_the_ruleset_and_routing() {
        let (_, ruleset) = load(&args(Some(3128)), &tproxy()).unwrap();
        let firewall = Firewall::new("/usr/sbin/nft", tproxy().routing());
        let text = plan_text(&ruleset, &firewall);
        assert_eq!(text, include_str!("../../tests/data/example.nft"));
    }

    #[test]
    fn check_prints_no_routing_without_a_proxy_port() {
        let mut ruleset = Ruleset::from_policy(&Policy::default(), "wg0", &[], None).unwrap();
        ruleset.tproxy_mark = 0x10;
        let firewall = Firewall::new("/usr/sbin/nft", tproxy().routing());
        assert_eq!(plan_text(&ruleset, &firewall), ruleset.to_string());
    }

    #[test]
    fn host_rules_with_proxy_port_load() {
        let (_, ruleset) = load(&args(Some(3128)), &tproxy()).unwrap();
        assert_eq!(ruleset.proxy_port, Some(3128));
    }
}
