//! The policy routing that TPROXY needs (ADR 0005): a rule sending packets with the proxy's mark
//! bit to a table whose only route delivers everything locally, for IPv4 and IPv6. Without it, a
//! diverted packet aimed at a backend would be forwarded instead of reaching the proxy's socket.
//!
//! The routing can't join the nft batch, so it is ordered to keep every partial state harmless:
//! [`Routing::install`] runs before the nft batch (the rule matches nothing until the batch marks
//! packets), and [`Routing::clear`] after the table is gone. Everything Drawbridge adds carries
//! [`OWNER_PROTOCOL`], so a restart clears a previous run's leftovers without touching anyone
//! else's rules or routes.

use nix::errno::Errno;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use futures_util::TryStreamExt;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{RouteMessage, RouteProtocol, RouteScope, RouteType};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};

/// The routing table Drawbridge's local route lives in, unless `--tproxy-table` says otherwise.
pub const DEFAULT_TABLE: u32 = 3128;
/// The priority of Drawbridge's routing rule, unless `--tproxy-rule-priority` says otherwise.
pub const DEFAULT_PRIORITY: u32 = 3128;
/// The `protocol` (owner tag) of every rule and route Drawbridge adds. 219 (0xdb) is unassigned
/// in the kernel's `rtnetlink.h`, whose named values sit at 0-4, 8-19 and 42, and outside the
/// 186-188 that FRR uses. Only Drawbridge reads it.
pub(crate) const OWNER_PROTOCOL: u8 = 219;
/// The loopback interface's index, which the kernel always gives `lo`.
const LOOPBACK_IFINDEX: u32 = 1;

/// Where the policy routing goes. The mark comes from the ruleset (`tproxy_mark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingConfig {
    pub table: u32,
    pub priority: u32,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        RoutingConfig {
            table: DEFAULT_TABLE,
            priority: DEFAULT_PRIORITY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

impl Family {
    const BOTH: [Family; 2] = [Family::V4, Family::V6];

    fn flag(self) -> &'static str {
        match self {
            Family::V4 => "",
            Family::V6 => " -6",
        }
    }
}

/// One piece of the planned routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    /// `ip rule add fwmark M/M lookup T priority P`.
    Rule {
        family: Family,
        mark: u32,
        table: u32,
        priority: u32,
    },
    /// `ip route add local default dev lo table T`.
    LocalRoute { family: Family, table: u32 },
}

/// The routing for a mark bit and config: one rule and one local route per family. The mask is
/// the mark itself, so other users of the packet mark keep their bits.
pub(crate) fn plan(mark: u32, config: RoutingConfig) -> Vec<Entry> {
    let RoutingConfig { table, priority } = config;
    Family::BOTH
        .into_iter()
        .flat_map(|family| {
            [
                Entry::Rule {
                    family,
                    mark,
                    table,
                    priority,
                },
                Entry::LocalRoute { family, table },
            ]
        })
        .collect()
}

/// `ip` command syntax, for `check` output.
impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Entry::Rule {
                family,
                mark,
                table,
                priority,
            } => write!(
                f,
                "ip{} rule add fwmark {mark:#x}/{mark:#x} lookup {table} priority {priority} protocol {OWNER_PROTOCOL}",
                family.flag()
            ),
            Entry::LocalRoute { family, table } => write!(
                f,
                "ip{} route add local default dev lo table {table} protocol {OWNER_PROTOCOL}",
                family.flag()
            ),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{op} failed: {source}")]
pub struct RoutingError {
    op: &'static str,
    #[source]
    source: io::Error,
}

impl RoutingError {
    fn new(op: &'static str, e: rtnetlink::Error) -> Self {
        RoutingError {
            op,
            source: to_io(e),
        }
    }
}

fn to_io(e: rtnetlink::Error) -> io::Error {
    match e {
        rtnetlink::Error::NetlinkError(msg) => msg.to_io(),
        other => io::Error::other(other.to_string()),
    }
}

/// An error that means the change was already made: "exists" on an add, "not found" on a delete.
fn is_benign(e: &rtnetlink::Error, errno: Errno) -> bool {
    matches!(e, rtnetlink::Error::NetlinkError(msg) if msg.to_io().raw_os_error() == Some(errno as i32))
}

/// A netlink connection to the kernel's routing.
pub(crate) struct Routing {
    handle: Handle,
}

impl Routing {
    /// Opens the connection; its task runs on the current tokio runtime.
    pub(crate) fn connect() -> Result<Self, RoutingError> {
        let (conn, handle, _) = rtnetlink::new_connection().map_err(|source| RoutingError {
            op: "opening a netlink socket",
            source,
        })?;
        tokio::spawn(conn);
        Ok(Routing { handle })
    }

    /// Clears any routing a previous run left, then adds `entries`. An entry that already exists
    /// counts as added.
    pub(crate) async fn install(&self, entries: &[Entry]) -> Result<(), RoutingError> {
        self.clear().await?;
        for &entry in entries {
            let result = match entry {
                Entry::Rule {
                    family,
                    mark,
                    table,
                    priority,
                } => self.add_rule(family, mark, table, priority).await,
                Entry::LocalRoute { family, table } => self.add_route(family, table).await,
            };
            match result {
                Err(e) if is_benign(&e, Errno::EEXIST) => {}
                other => other.map_err(|e| RoutingError::new("adding policy routing", e))?,
            }
        }
        Ok(())
    }

    /// Deletes every rule and route carrying [`OWNER_PROTOCOL`], in both families. One that is
    /// already gone counts as deleted.
    pub(crate) async fn clear(&self) -> Result<(), RoutingError> {
        for version in [IpVersion::V4, IpVersion::V6] {
            let rules: Vec<RuleMessage> = self
                .handle
                .rule()
                .get(version.clone())
                .execute()
                .try_collect()
                .await
                .map_err(|e| RoutingError::new("listing routing rules", e))?;
            for rule in rules.into_iter().filter(is_ours_rule) {
                let result = self.handle.rule().del(rule).execute().await;
                ignore_missing(result)
                    .map_err(|e| RoutingError::new("deleting a routing rule", e))?;
            }

            let mut dump = RouteMessage::default();
            dump.header.address_family = match version {
                IpVersion::V4 => AddressFamily::Inet,
                IpVersion::V6 => AddressFamily::Inet6,
            };
            let routes: Vec<RouteMessage> = self
                .handle
                .route()
                .get(dump)
                .execute()
                .try_collect()
                .await
                .map_err(|e| RoutingError::new("listing routes", e))?;
            for route in routes.into_iter().filter(is_ours_route) {
                let result = self.handle.route().del(route).execute().await;
                ignore_missing(result).map_err(|e| RoutingError::new("deleting a route", e))?;
            }
        }
        Ok(())
    }

    async fn add_rule(
        &self,
        family: Family,
        mark: u32,
        table: u32,
        priority: u32,
    ) -> Result<(), rtnetlink::Error> {
        let add = self
            .handle
            .rule()
            .add()
            .fw_mark(mark)
            .table_id(table)
            .priority(priority)
            .action(RuleAction::ToTable);
        let attrs = [
            RuleAttribute::FwMask(mark),
            RuleAttribute::Protocol(RouteProtocol::from(OWNER_PROTOCOL)),
        ];
        match family {
            Family::V4 => {
                let mut add = add.v4();
                add.message_mut().attributes.extend(attrs);
                add.execute().await
            }
            Family::V6 => {
                let mut add = add.v6();
                add.message_mut().attributes.extend(attrs);
                add.execute().await
            }
        }
    }

    async fn add_route(&self, family: Family, table: u32) -> Result<(), rtnetlink::Error> {
        let route = match family {
            Family::V4 => local_route(RouteMessageBuilder::<Ipv4Addr>::new(), table)
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .build(),
            Family::V6 => local_route(RouteMessageBuilder::<Ipv6Addr>::new(), table)
                .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .build(),
        };
        self.handle.route().add(route).execute().await
    }
}

fn local_route<T>(builder: RouteMessageBuilder<T>, table: u32) -> RouteMessageBuilder<T> {
    builder
        .kind(RouteType::Local)
        // The kernel refuses a local route with the builder's default (universe) scope.
        .scope(RouteScope::Host)
        .table_id(table)
        .protocol(RouteProtocol::from(OWNER_PROTOCOL))
        .output_interface(LOOPBACK_IFINDEX)
}

fn is_ours_rule(rule: &RuleMessage) -> bool {
    rule.attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Protocol(p) if u8::from(*p) == OWNER_PROTOCOL))
}

fn is_ours_route(route: &RouteMessage) -> bool {
    u8::from(route.header.protocol) == OWNER_PROTOCOL
}

fn ignore_missing(result: Result<(), rtnetlink::Error>) -> Result<(), rtnetlink::Error> {
    match result {
        Err(e) if is_benign(&e, Errno::ENOENT) || is_benign(&e, Errno::ESRCH) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_has_a_rule_and_a_local_route_per_family() {
        let text: Vec<String> = plan(0x2000, RoutingConfig::default())
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            text,
            [
                "ip rule add fwmark 0x2000/0x2000 lookup 3128 priority 3128 protocol 219",
                "ip route add local default dev lo table 3128 protocol 219",
                "ip -6 rule add fwmark 0x2000/0x2000 lookup 3128 priority 3128 protocol 219",
                "ip -6 route add local default dev lo table 3128 protocol 219",
            ]
        );
    }

    #[test]
    fn plan_follows_the_config() {
        let config = RoutingConfig {
            table: 200,
            priority: 90,
        };
        assert!(plan(0x10, config).contains(&Entry::Rule {
            family: Family::V6,
            mark: 0x10,
            table: 200,
            priority: 90,
        }));
        assert!(plan(0x10, config).contains(&Entry::LocalRoute {
            family: Family::V4,
            table: 200,
        }));
    }

    #[test]
    fn only_tagged_rules_and_routes_are_ours() {
        let mut rule = RuleMessage::default();
        assert!(!is_ours_rule(&rule));
        rule.attributes
            .push(RuleAttribute::Protocol(RouteProtocol::Static));
        assert!(!is_ours_rule(&rule));
        rule.attributes
            .push(RuleAttribute::Protocol(RouteProtocol::from(OWNER_PROTOCOL)));
        assert!(is_ours_rule(&rule));

        let mut route = RouteMessage::default();
        assert!(!is_ours_route(&route));
        route.header.protocol = RouteProtocol::from(OWNER_PROTOCOL);
        assert!(is_ours_route(&route));
    }
}
