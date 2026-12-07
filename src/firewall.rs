//! Applies a [`Ruleset`] to the kernel by sending `nft -j` batches (built by `json`) through the
//! `nft` binary (run by `nft`).

mod json;
mod nft;
mod routing;
pub mod ruleset;

pub use nft::NftError;
pub use routing::{DEFAULT_PRIORITY, DEFAULT_TABLE, RoutingConfig, RoutingError};

use std::path::PathBuf;

use nftables::schema::{NfObject, Nftables};
use tracing::{debug, error, warn};

use nft::{MIN_VERSION, Nft, parse_version};
use routing::Routing;
use ruleset::{Ruleset, SessionRules};

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error(transparent)]
    Nft(#[from] NftError),
    #[error(
        "the kernel rejected the drop log; check that the nft_log, nf_log_syslog and nft_limit \
         modules are available (built in, or loadable): {stderr}"
    )]
    DropLog { stderr: String },
    #[error(
        "the kernel rejected the transparent proxy's rules; check that the nft_tproxy, \
         nft_socket, nf_tproxy_ipv4 and nf_tproxy_ipv6 modules are available (built in, or \
         loadable): {stderr}"
    )]
    Proxy { stderr: String },
    #[error(
        "can't set up the transparent proxy's policy routing; check that the kernel has \
         CONFIG_IP_MULTIPLE_TABLES and Drawbridge has CAP_NET_ADMIN: {0}"
    )]
    Routing(#[from] RoutingError),
    #[error("nft at {} is v{found}; Drawbridge needs nftables >= {MIN_VERSION}", path.display())]
    UnsupportedVersion { path: PathBuf, found: String },
    #[error(
        "can't parse the version of nft at {} from {raw:?}; if this nft is >= {MIN_VERSION}, \
         set --nft-skip-version-check",
        path.display()
    )]
    UnparseableVersion { path: PathBuf, raw: String },
}

/// The gateway's handle on nftables, through the `nft` binary at an absolute path, and on the
/// transparent proxy's policy routing.
#[derive(Debug, Clone)]
pub struct Firewall {
    nft: Nft,
    /// `None` leaves routing alone: only unit tests, whose fake nft has no kernel behind it.
    routing: Option<RoutingConfig>,
}

impl Firewall {
    pub fn new(nft_path: impl Into<PathBuf>, routing: RoutingConfig) -> Self {
        Self {
            nft: Nft::new(nft_path),
            routing: Some(routing),
        }
    }

    /// Runs `nft --version` and returns its raw output. Unless `skip_floor`, also checks that it
    /// is at least [`MIN_VERSION`]. A missing or hung nft is an error either way.
    pub(crate) async fn check_version(&self, skip_floor: bool) -> Result<String, FirewallError> {
        let raw = self.nft.version().await?;
        if skip_floor {
            return Ok(raw);
        }
        let path = self.nft.path().to_owned();
        match parse_version(&raw) {
            Some(v) if v >= MIN_VERSION => Ok(raw),
            Some(v) => Err(FirewallError::UnsupportedVersion {
                path,
                found: v.to_string(),
            }),
            None => Err(FirewallError::UnparseableVersion { path, raw }),
        }
    }

    /// Dry-runs the teardown batch with `nft -c`, so a missing capability shows up before any
    /// change. Commits nothing.
    pub(crate) async fn probe(&self) -> Result<(), FirewallError> {
        self.dry_run(&json::teardown()).await
    }

    /// Atomically replaces the gateway table with one implementing `ruleset`. The policy routing
    /// goes in first (with a proxy port; otherwise any left by a previous run is only removed): it
    /// does nothing until the table marks packets. If the kernel rejects it but accepts the same
    /// batch without the drop log, reports
    /// [`FirewallError::DropLog`]; failing that, if it accepts the batch without the proxy's rules,
    /// [`FirewallError::Proxy`]. Each dry run leaves out one part only, so a kernel missing both
    /// sets of modules gets the plain rejection.
    pub async fn apply(&self, ruleset: &Ruleset) -> Result<(), FirewallError> {
        // Without a proxy port there is nothing to install, but a previous run's routing is
        // still cleared, as the table is.
        if let Some(config) = self.routing {
            let entries = match ruleset.proxy_port {
                Some(_) => routing::plan(ruleset.tproxy_mark, config),
                None => Vec::new(),
            };
            Routing::connect()?.install(&entries).await?;
        }
        let err = match self.send(&json::apply(ruleset)).await {
            Ok(()) => return Ok(()),
            Err(FirewallError::Nft(NftError::Rejected { stderr })) => stderr,
            Err(e) => return Err(e),
        };
        // Kernel errors carry no command index; dry-run without the drop log to attribute it.
        match self.dry_run(&json::apply_without_drop_log(ruleset)).await {
            Ok(()) => return Err(FirewallError::DropLog { stderr: err }),
            Err(retry) => debug!(error = %retry, "the batch without the drop log was rejected too"),
        }
        match self.dry_run(&json::apply_without_proxy(ruleset)).await {
            Ok(()) => Err(FirewallError::Proxy { stderr: err }),
            Err(retry) => {
                debug!(error = %retry, "the batch without the proxy's rules was rejected too");
                Err(NftError::Rejected { stderr: err }.into())
            }
        }
    }

    /// Atomically installs `added` sessions, removes the chains of the `removed` session ids, and
    /// rewrites the dispatch chains and `proxy_tproxy` for the `live` sessions, which must
    /// include `added`, on top of `base`'s client diversions. Never touches the routing. The table must already exist (see
    /// [`Firewall::apply`]).
    pub async fn update_sessions(
        &self,
        base: &Ruleset,
        added: &[SessionRules],
        removed: &[u32],
        live: &[SessionRules],
    ) -> Result<(), FirewallError> {
        self.send(&json::update_sessions(base, added, removed, live))
            .await
    }

    /// Deletes the gateway table, which succeeds whether or not it exists, then any policy
    /// routing Drawbridge added. The table goes first, so the gateway fails open even if the
    /// routing can't be removed; leftover routing does nothing once nothing marks packets, so
    /// failing to remove it is only logged.
    pub async fn teardown(&self) -> Result<(), FirewallError> {
        self.send(&json::teardown()).await?;
        if self.routing.is_some() {
            let cleared = async { Routing::connect()?.clear().await }.await;
            if let Err(e) = cleared {
                warn!("couldn't remove the transparent proxy's policy routing: {e}");
            }
        }
        Ok(())
    }

    /// The policy routing [`Firewall::apply`] installs for `ruleset`, for `check` to print.
    /// Empty without a proxy port.
    pub(crate) fn planned_routing(&self, ruleset: &Ruleset) -> Vec<String> {
        match (self.routing, ruleset.proxy_port) {
            (Some(config), Some(_)) => routing::plan(ruleset.tproxy_mark, config)
                .iter()
                .map(ToString::to_string)
                .collect(),
            _ => Vec::new(),
        }
    }

    async fn send(&self, doc: &Nftables<'_>) -> Result<(), FirewallError> {
        let result = self.nft.apply(&to_json(doc)).await;
        Ok(result.inspect_err(|e| log_invalid(doc, e))?)
    }

    async fn dry_run(&self, doc: &Nftables<'_>) -> Result<(), FirewallError> {
        let result = self.nft.check(&to_json(doc)).await;
        Ok(result.inspect_err(|e| log_invalid(doc, e))?)
    }
}

fn to_json(doc: &Nftables) -> String {
    serde_json::to_string(doc).expect("nftables documents always serialize")
}

/// Logs the command nft refused to parse: a Drawbridge bug.
fn log_invalid(doc: &Nftables, e: &NftError) {
    if let NftError::InvalidJson { index, .. } = e {
        let cmd =
            invalid_command(doc, *index).map(|c| serde_json::to_string(c).unwrap_or_default());
        error!(
            index,
            command = cmd.as_deref().unwrap_or("?"),
            "nft rejected a command as invalid JSON"
        );
    }
}

/// The command at nft's "command array" `index`. nft counts every array element (a `metainfo`
/// object too), so this is a plain index into `objects`.
fn invalid_command<'a, 'b>(doc: &'a Nftables<'b>, index: usize) -> Option<&'a NfObject<'b>> {
    doc.objects.get(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use nft::tests::fake_nft;

    impl Firewall {
        /// A firewall that never touches routing, for a fake nft.
        fn without_routing(nft_path: impl Into<PathBuf>) -> Self {
            Self {
                nft: Nft::new(nft_path),
                routing: None,
            }
        }
    }

    fn ruleset() -> Ruleset {
        let policy = Policy::parse(include_str!("../examples/policy.yaml")).unwrap();
        Ruleset::from_policy(
            &policy,
            "wg0",
            &["192.168.50.1:8443".parse().unwrap()],
            Some(3128),
        )
        .unwrap()
    }

    /// A fake nft whose `-j -f -` (apply) and `-c -j -f -` (check) runs exit with the given
    /// script fragments.
    fn nft(name: &str, apply: &str, check: &str) -> Firewall {
        Firewall::without_routing(fake_nft(
            name,
            &format!(
                r#"cat >/dev/null
case "$*" in
  "-j -f -") {apply} ;;
  "-c -j -f -") {check} ;;
  *) echo "args: $*" >&2; exit 2 ;;
esac"#
            ),
        ))
    }

    const REJECT: &str =
        "echo 'Error: Could not process rule: No such file or directory' >&2; exit 1";

    #[tokio::test]
    async fn drop_log_is_blamed_when_the_batch_passes_without_it() {
        let fw = nft("fw-droplog", REJECT, "exit 0");
        let e = fw.apply(&ruleset()).await.unwrap_err();
        assert!(
            matches!(e, FirewallError::DropLog { ref stderr } if stderr.contains("No such file")),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn rejection_stands_when_the_retry_also_fails() {
        let fw = nft("fw-rejected", REJECT, REJECT);
        let e = fw.apply(&ruleset()).await.unwrap_err();
        assert!(
            matches!(e, FirewallError::Nft(NftError::Rejected { .. })),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn proxy_is_blamed_when_only_the_batch_without_the_proxy_passes() {
        let fw = Firewall::without_routing(fake_nft(
            "fw-proxy",
            &format!(
                r#"doc=$(cat)
case "$*" in
  "-c -j -f -") case "$doc" in *'"prerouting"'*) {REJECT} ;; *) exit 0 ;; esac ;;
  *) {REJECT} ;;
esac"#
            ),
        ));
        let e = fw.apply(&ruleset()).await.unwrap_err();
        assert!(
            matches!(e, FirewallError::Proxy { ref stderr } if stderr.contains("No such file")),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn permission_denied_is_not_retried() {
        let fw = nft(
            "fw-eperm",
            "echo 'Error: Operation not permitted' >&2; exit 1",
            "exit 0",
        );
        let e = fw.apply(&ruleset()).await.unwrap_err();
        assert!(
            matches!(e, FirewallError::Nft(NftError::PermissionDenied { .. })),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn session_updates_skip_the_drop_log_check() {
        let fw = nft("fw-sessions", REJECT, "exit 0");
        let e = fw
            .update_sessions(&ruleset(), &[], &[1], &[])
            .await
            .unwrap_err();
        assert!(
            matches!(e, FirewallError::Nft(NftError::Rejected { .. })),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn probe_dry_runs_and_teardown_applies() {
        let fw = nft("fw-probe", REJECT, "exit 0");
        fw.probe().await.unwrap();
        assert!(fw.teardown().await.is_err());
    }

    /// Captured from nft v1.1.3 given three commands whose third (a chain without a name) is
    /// invalid. A leading `metainfo` object gives the same index.
    const INVALID_AT_2: &str = "Error: Object item not found: name\n\
        {\"nftables\":[...]}\n   ^\n\
        internal:0:0-0: Error: Parsing command array at index 2 failed.\n";

    #[test]
    fn invalid_json_index_names_the_bad_command() {
        let doc = json::apply(&ruleset());
        let NftError::InvalidJson { index, .. } = nft::classify(INVALID_AT_2) else {
            panic!("not InvalidJson");
        };
        assert_eq!(index, 2);
        assert!(std::ptr::eq(
            invalid_command(&doc, index).unwrap(),
            &doc.objects[2]
        ));
    }

    fn version(name: &str, out: &str) -> Firewall {
        Firewall::without_routing(fake_nft(name, &format!("echo '{out}'")))
    }

    #[tokio::test]
    async fn skipped_version_check_still_needs_nft() {
        let raw = version("fw-v-skip", "nft 2 (new format)")
            .check_version(true)
            .await
            .unwrap();
        assert_eq!(raw, "nft 2 (new format)");

        let e = Firewall::without_routing("/nonexistent/nft")
            .check_version(true)
            .await
            .unwrap_err();
        assert!(matches!(e, FirewallError::Nft(_)), "{e:?}");
    }

    #[tokio::test]
    async fn version_check() {
        let raw = version("fw-v-ok", "nftables v1.0.6 (Lester Gooch #5)")
            .check_version(false)
            .await
            .unwrap();
        assert_eq!(raw, "nftables v1.0.6 (Lester Gooch #5)");

        let e = version("fw-v-old", "nftables v0.9.1 (Headless Horseman)")
            .check_version(false)
            .await
            .unwrap_err();
        assert!(
            e.to_string()
                .ends_with("is v0.9.1; Drawbridge needs nftables >= 0.9.3"),
            "{e}"
        );

        let e = version("fw-v-odd", "nft 2 (new format)")
            .check_version(false)
            .await
            .unwrap_err();
        let msg = e.to_string();
        assert!(
            msg.contains("\"nft 2 (new format)\"") && msg.contains("--nft-skip-version-check"),
            "{msg}"
        );
    }
}
