use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hickory_resolver::Resolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, RecordType as HickoryRecordType};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::cli::{SortBy, Transport};
use crate::servers::DnsServer;

const MAX_CONCURRENT_QUERIES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Soa,
    Ptr,
    Srv,
    Caa,
    Https,
    Svcb,
    Ds,
    Dnskey,
    Tlsa,
    Sshfp,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Soa => "SOA",
            Self::Ptr => "PTR",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Https => "HTTPS",
            Self::Svcb => "SVCB",
            Self::Ds => "DS",
            Self::Dnskey => "DNSKEY",
            Self::Tlsa => "TLSA",
            Self::Sshfp => "SSHFP",
        }
    }

    fn hickory(self) -> HickoryRecordType {
        match self {
            Self::A => HickoryRecordType::A,
            Self::Aaaa => HickoryRecordType::AAAA,
            Self::Cname => HickoryRecordType::CNAME,
            Self::Mx => HickoryRecordType::MX,
            Self::Txt => HickoryRecordType::TXT,
            Self::Ns => HickoryRecordType::NS,
            Self::Soa => HickoryRecordType::SOA,
            Self::Ptr => HickoryRecordType::PTR,
            Self::Srv => HickoryRecordType::SRV,
            Self::Caa => HickoryRecordType::CAA,
            Self::Https => HickoryRecordType::HTTPS,
            Self::Svcb => HickoryRecordType::SVCB,
            Self::Ds => HickoryRecordType::DS,
            Self::Dnskey => HickoryRecordType::DNSKEY,
            Self::Tlsa => HickoryRecordType::TLSA,
            Self::Sshfp => HickoryRecordType::SSHFP,
        }
    }
}

impl TryFrom<&str> for RecordType {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "A" => Ok(Self::A),
            "AAAA" => Ok(Self::Aaaa),
            "CNAME" => Ok(Self::Cname),
            "MX" => Ok(Self::Mx),
            "TXT" => Ok(Self::Txt),
            "NS" => Ok(Self::Ns),
            "SOA" => Ok(Self::Soa),
            "PTR" => Ok(Self::Ptr),
            "SRV" => Ok(Self::Srv),
            "CAA" => Ok(Self::Caa),
            "HTTPS" => Ok(Self::Https),
            "SVCB" => Ok(Self::Svcb),
            "DS" => Ok(Self::Ds),
            "DNSKEY" => Ok(Self::Dnskey),
            "TLSA" => Ok(Self::Tlsa),
            "SSHFP" => Ok(Self::Sshfp),
            other => anyhow::bail!(
                "unsupported record type {other:?}; choose A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, CAA, HTTPS, SVCB, DS, DNSKEY, TLSA, or SSHFP"
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServerResult {
    pub catalog_index: usize,
    pub record_type: RecordType,
    pub server: DnsServer,
    pub records: Vec<String>,
    pub ttl: Option<u32>,
    pub cname_chain: Vec<String>,
    pub response_code: Option<String>,
    pub authentic_data: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub matched_expectation: Option<bool>,
}

#[derive(Debug)]
pub enum QueryEvent {
    Discovering,
    DiscoveryWarning(String),
    Started { servers: Vec<DnsServer> },
    Completed(Box<ServerResult>),
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct OutcomeGroup {
    pub outcome: String,
    pub count: usize,
    pub percentage: f64,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct LatencySummary {
    pub min_ms: Option<u64>,
    pub p50_ms: Option<u64>,
    pub avg_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub max_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct AuthoritativeBaseline {
    pub server: String,
    pub ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PropagationSummary {
    pub propagated: usize,
    pub total: usize,
    pub percentage: f64,
    pub consensus: Option<String>,
    pub groups: Vec<OutcomeGroup>,
    pub latency: LatencySummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_matches: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authoritative: Vec<AuthoritativeBaseline>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches_authoritative: Option<bool>,
}

pub async fn discover_authoritative_servers(
    domain: &Name,
    include_ipv6: bool,
    timeout: Duration,
) -> Result<Vec<DnsServer>> {
    let mut options = ResolverOpts::default();
    options.timeout = timeout;
    options.attempts = 1;
    options.try_tcp_on_error = true;
    options.use_hosts_file = ResolveHosts::Never;
    let bootstrap_config = ResolverConfig::from_name_servers(vec![
        NameServerConfig::udp_and_tcp(IpAddr::from([1, 1, 1, 1])),
        NameServerConfig::udp_and_tcp(IpAddr::from([8, 8, 8, 8])),
    ]);
    let resolver = Resolver::builder_with_config(bootstrap_config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
        .context("could not build bootstrap resolver for authoritative discovery")?;

    let mut ns_hosts: Vec<Name> = Vec::new();
    let mut candidate = domain.clone();
    while !candidate.is_root() {
        if let Ok(Ok(lookup)) = tokio::time::timeout(
            timeout,
            resolver.lookup(candidate.clone(), HickoryRecordType::NS),
        )
        .await
        {
            for record in lookup.answers() {
                if let RData::NS(ns) = &record.data
                    && !ns_hosts.contains(&ns.0)
                {
                    ns_hosts.push(ns.0.clone());
                }
            }
            if !ns_hosts.is_empty() {
                break;
            }
        }
        candidate = candidate.base_name();
    }

    if ns_hosts.is_empty() {
        bail!("could not discover authoritative nameservers for {domain}");
    }

    let mut servers = Vec::new();
    let mut seen_ips = HashSet::new();
    for ns_host in ns_hosts {
        let host_label = ns_host.to_ascii();
        let display_host = host_label.trim_end_matches('.');
        if let Ok(Ok(a_lookup)) = tokio::time::timeout(
            timeout,
            resolver.lookup(ns_host.clone(), HickoryRecordType::A),
        )
        .await
        {
            for record in a_lookup.answers() {
                if let RData::A(addr) = record.data {
                    let ip = IpAddr::V4(addr.0);
                    if seen_ips.insert(ip) {
                        servers.push(DnsServer {
                            id: "authoritative".to_owned(),
                            name: format!("AUTH · {display_host}"),
                            ip,
                            port: 53,
                            location: Some("Authoritative".to_owned()),
                            tls_dns_name: None,
                            doh_path: None,
                            is_authoritative: true,
                        });
                    }
                }
            }
        }
        if include_ipv6
            && let Ok(Ok(aaaa_lookup)) = tokio::time::timeout(
                timeout,
                resolver.lookup(ns_host.clone(), HickoryRecordType::AAAA),
            )
            .await
        {
            for record in aaaa_lookup.answers() {
                if let RData::AAAA(addr) = record.data {
                    let ip = IpAddr::V6(addr.0);
                    if seen_ips.insert(ip) {
                        servers.push(DnsServer {
                            id: "authoritative".to_owned(),
                            name: format!("AUTH · {display_host}"),
                            ip,
                            port: 53,
                            location: Some("Authoritative".to_owned()),
                            tls_dns_name: None,
                            doh_path: None,
                            is_authoritative: true,
                        });
                    }
                }
            }
        }
    }

    if servers.is_empty() {
        bail!("authoritative nameservers for {domain} resolved to no IP addresses");
    }
    Ok(servers)
}

pub async fn run_queries(
    domain: Name,
    record_types: Vec<RecordType>,
    servers: Vec<DnsServer>,
    transport: Transport,
    timeout: Duration,
    events: mpsc::Sender<QueryEvent>,
) -> Result<()> {
    if events
        .send(QueryEvent::Started {
            servers: servers.clone(),
        })
        .await
        .is_err()
    {
        return Ok(());
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
    let mut tasks = JoinSet::new();
    for record_type in record_types {
        for (catalog_index, server) in servers.iter().cloned().enumerate() {
            let domain = domain.clone();
            let semaphore = Arc::clone(&semaphore);
            tasks.spawn(async move {
                let permit = semaphore
                    .acquire_owned()
                    .await
                    .context("DNS concurrency limiter closed")?;
                let result = query_one(
                    catalog_index,
                    server,
                    domain,
                    record_type,
                    transport,
                    timeout,
                )
                .await;
                drop(permit);
                Ok::<_, anyhow::Error>(result)
            });
        }
    }

    while let Some(joined) = tasks.join_next().await {
        let result = joined.context("DNS worker task panicked")??;
        if events
            .send(QueryEvent::Completed(Box::new(result)))
            .await
            .is_err()
        {
            tasks.abort_all();
            break;
        }
    }
    Ok(())
}

fn build_nameserver_config(server: &DnsServer, transport: Transport) -> Result<NameServerConfig> {
    if server.is_authoritative {
        let mut udp = ConnectionConfig::udp();
        udp.port = server.port;
        let mut tcp = ConnectionConfig::tcp();
        tcp.port = server.port;
        return Ok(NameServerConfig::new(server.ip, true, vec![udp, tcp]));
    }

    match transport {
        Transport::Udp => {
            let mut udp = ConnectionConfig::udp();
            udp.port = server.port;
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = server.port;
            Ok(NameServerConfig::new(server.ip, true, vec![udp, tcp]))
        }
        Transport::Tcp => {
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = server.port;
            Ok(NameServerConfig::new(server.ip, true, vec![tcp]))
        }
        Transport::Dot => {
            let tls_name = server.tls_dns_name.as_deref().with_context(|| {
                format!(
                    "resolver {} does not have a TLS server name for DoT",
                    server.name
                )
            })?;
            let mut tls = ConnectionConfig::tls(Arc::from(tls_name));
            if server.port != 53 {
                tls.port = server.port;
            }
            Ok(NameServerConfig::new(server.ip, true, vec![tls]))
        }
        Transport::Doh => {
            let tls_name = server.tls_dns_name.as_deref().with_context(|| {
                format!(
                    "resolver {} does not have a TLS server name for DoH",
                    server.name
                )
            })?;
            let path = server.doh_path.as_deref().map(Arc::from);
            let mut https = ConnectionConfig::https(Arc::from(tls_name), path);
            if server.port != 53 {
                https.port = server.port;
            }
            Ok(NameServerConfig::new(server.ip, true, vec![https]))
        }
    }
}

async fn query_one(
    catalog_index: usize,
    server: DnsServer,
    domain: Name,
    record_type: RecordType,
    transport: Transport,
    timeout: Duration,
) -> ServerResult {
    let ns_config = match build_nameserver_config(&server, transport) {
        Ok(cfg) => cfg,
        Err(error) => {
            return ServerResult {
                catalog_index,
                record_type,
                server,
                records: Vec::new(),
                ttl: None,
                cname_chain: Vec::new(),
                response_code: None,
                authentic_data: false,
                latency_ms: 0,
                error: Some(error.to_string()),
                matched_expectation: None,
            };
        }
    };

    let mut options = ResolverOpts::default();
    options.timeout = timeout;
    options.attempts = 1;
    options.try_tcp_on_error = matches!(transport, Transport::Udp) || server.is_authoritative;
    options.use_hosts_file = ResolveHosts::Never;

    let config = ResolverConfig::from_name_servers(vec![ns_config]);
    let resolver = match Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
    {
        Ok(resolver) => resolver,
        Err(error) => {
            return ServerResult {
                catalog_index,
                record_type,
                server,
                records: Vec::new(),
                ttl: None,
                cname_chain: Vec::new(),
                response_code: None,
                authentic_data: false,
                latency_ms: 0,
                error: Some(error.to_string()),
                matched_expectation: None,
            };
        }
    };

    let started = Instant::now();
    let lookup =
        tokio::time::timeout(timeout, resolver.lookup(domain, record_type.hickory())).await;
    let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    let (records, ttl, cname_chain, response_code, authentic_data, error) = match lookup {
        Ok(Ok(lookup)) => {
            let ad = lookup.message().metadata.authentic_data;
            let mut values = Vec::new();
            let mut min_ttl: Option<u32> = None;
            let mut cnames = Vec::new();
            for record in lookup.answers() {
                let rtype = record.record_type();
                if rtype == record_type.hickory() {
                    min_ttl = Some(min_ttl.map_or(record.ttl, |current| current.min(record.ttl)));
                    values.push(normalize_record(record.data.to_string(), record_type));
                } else if rtype == HickoryRecordType::CNAME && record_type != RecordType::Cname {
                    let target = normalize_record(record.data.to_string(), RecordType::Cname);
                    if !cnames.contains(&target) {
                        cnames.push(target);
                    }
                }
            }
            values.sort();
            values.dedup();
            (
                values,
                min_ttl,
                cnames,
                Some("NOERROR".to_owned()),
                ad,
                None,
            )
        }
        Ok(Err(NetError::Dns(DnsError::NoRecordsFound(no_records)))) => (
            Vec::new(),
            None,
            Vec::new(),
            Some(format_response_code(no_records.response_code)),
            false,
            None,
        ),
        Ok(Err(NetError::Dns(DnsError::ResponseCode(code)))) => (
            Vec::new(),
            None,
            Vec::new(),
            Some(format_response_code(code)),
            false,
            None,
        ),
        Ok(Err(error)) => (
            Vec::new(),
            None,
            Vec::new(),
            None,
            false,
            Some(error.to_string()),
        ),
        Err(_) => (
            Vec::new(),
            None,
            Vec::new(),
            None,
            false,
            Some(format!(
                "timeout after {}",
                humantime::format_duration(timeout)
            )),
        ),
    };

    ServerResult {
        catalog_index,
        record_type,
        server,
        records,
        ttl,
        cname_chain,
        response_code,
        authentic_data,
        latency_ms,
        error,
        matched_expectation: None,
    }
}

fn format_response_code(code: ResponseCode) -> String {
    format!("{code:?}").to_ascii_uppercase()
}

fn normalize_record(value: String, record_type: RecordType) -> String {
    if matches!(
        record_type,
        RecordType::Cname
            | RecordType::Mx
            | RecordType::Ns
            | RecordType::Soa
            | RecordType::Ptr
            | RecordType::Srv
    ) {
        value.to_ascii_lowercase()
    } else {
        value
    }
}

fn outcome_key(result: &ServerResult) -> Option<(String, Vec<String>)> {
    result
        .response_code
        .as_ref()
        .map(|code| (code.clone(), result.records.clone()))
}

pub fn outcome_label(result: &ServerResult) -> Option<String> {
    let (code, records) = outcome_key(result)?;
    Some(format_outcome(&code, &records))
}

fn format_outcome(code: &str, records: &[String]) -> String {
    if records.is_empty() {
        format!("{code} (no records)")
    } else {
        format!("{code}: {}", records.join(", "))
    }
}

fn is_response_code(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_uppercase().as_str(),
        "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "FORMERR" | "NOTIMP"
    )
}

pub fn evaluate_expectation(
    result: &ServerResult,
    record_type: RecordType,
    expected: &[String],
) -> bool {
    if result.error.is_some() {
        return false;
    }
    expected.iter().all(|raw| {
        let exp = raw.trim();
        if is_response_code(exp) {
            return result
                .response_code
                .as_deref()
                .is_some_and(|code| code.eq_ignore_ascii_case(exp));
        }
        if record_type == RecordType::Txt {
            let needle = exp.to_ascii_lowercase();
            let unquoted_needle = needle.trim_matches('"');
            return result.records.iter().any(|record| {
                let hay = record.to_ascii_lowercase();
                let unquoted_hay = hay.trim_matches('"');
                hay.contains(&needle) || unquoted_hay.contains(unquoted_needle)
            });
        }
        let normalized = normalize_record(exp.to_owned(), record_type);
        let normalized_trimmed = normalized.trim_end_matches('.');
        result.records.iter().any(|record| {
            record == &normalized || record.trim_end_matches('.') == normalized_trimmed
        })
    })
}

pub fn apply_expectations(
    results: &mut [ServerResult],
    record_type: RecordType,
    expected: &[String],
) {
    if expected.is_empty() {
        for result in results {
            result.matched_expectation = None;
        }
        return;
    }
    for result in results {
        result.matched_expectation = Some(evaluate_expectation(result, record_type, expected));
    }
}

pub fn compute_latency_summary(results: &[ServerResult]) -> LatencySummary {
    let mut latencies: Vec<u64> = results
        .iter()
        .filter(|result| result.error.is_none())
        .map(|result| result.latency_ms)
        .collect();
    if latencies.is_empty() {
        return LatencySummary::default();
    }
    latencies.sort_unstable();
    let len = latencies.len();
    let sum: u128 = latencies.iter().map(|&v| u128::from(v)).sum();
    let p50_idx = (len - 1) / 2;
    let p95_idx = ((len - 1) * 95) / 100;
    LatencySummary {
        min_ms: latencies.first().copied(),
        p50_ms: latencies.get(p50_idx).copied(),
        avg_ms: Some((sum / len as u128) as u64),
        p95_ms: latencies.get(p95_idx).copied(),
        max_ms: latencies.last().copied(),
    }
}

pub fn sort_results(results: &mut [ServerResult], sort: SortBy, consensus: Option<&str>) {
    match sort {
        SortBy::Catalog => results.sort_by(|a, b| {
            b.server
                .is_authoritative
                .cmp(&a.server.is_authoritative)
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Latency => results.sort_by(|a, b| {
            b.server
                .is_authoritative
                .cmp(&a.server.is_authoritative)
                .then_with(|| a.error.is_some().cmp(&b.error.is_some()))
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Server => results.sort_by(|a, b| {
            b.server
                .is_authoritative
                .cmp(&a.server.is_authoritative)
                .then_with(|| {
                    a.server
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.server.name.to_ascii_lowercase())
                })
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Location => results.sort_by(|a, b| {
            b.server
                .is_authoritative
                .cmp(&a.server.is_authoritative)
                .then_with(|| {
                    a.server
                        .location
                        .as_deref()
                        .unwrap_or("zzzz")
                        .cmp(b.server.location.as_deref().unwrap_or("zzzz"))
                })
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Status => results.sort_by(|a, b| {
            let rank = |r: &ServerResult| -> u8 {
                if r.error.is_some() {
                    2
                } else if let Some(matched) = r.matched_expectation {
                    if matched { 0 } else { 1 }
                } else if outcome_label(r).as_deref() == consensus && consensus.is_some() {
                    0
                } else {
                    1
                }
            };
            b.server
                .is_authoritative
                .cmp(&a.server.is_authoritative)
                .then_with(|| rank(a).cmp(&rank(b)))
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
    }
}

#[cfg(test)]
pub fn summarize(results: &[ServerResult]) -> PropagationSummary {
    summarize_with_expectation(results, &[])
}

pub fn summarize_with_expectation(
    results: &[ServerResult],
    expected: &[String],
) -> PropagationSummary {
    let auth_results: Vec<&ServerResult> = results
        .iter()
        .filter(|r| r.server.is_authoritative)
        .collect();
    let recursive_results: Vec<ServerResult> = results
        .iter()
        .filter(|r| !r.server.is_authoritative)
        .cloned()
        .collect();
    let pool: &[ServerResult] = if recursive_results.is_empty() {
        results
    } else {
        &recursive_results
    };

    let mut group_counts = HashMap::<(String, Vec<String>), usize>::new();
    for result in pool {
        if let Some(key) = outcome_key(result) {
            *group_counts.entry(key).or_default() += 1;
        }
    }
    let total = pool.len();
    let mut groups: Vec<OutcomeGroup> = group_counts
        .into_iter()
        .map(|((code, records), count)| OutcomeGroup {
            outcome: format_outcome(&code, &records),
            count,
            percentage: if total == 0 {
                0.0
            } else {
                count as f64 * 100.0 / total as f64
            },
        })
        .collect();
    groups.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.outcome.cmp(&b.outcome))
    });

    let largest = groups.first().map_or(0, |group| group.count);
    let tied = groups.get(1).is_some_and(|second| second.count == largest);
    let consensus = if largest == 0 || tied {
        None
    } else {
        groups.first().map(|group| group.outcome.clone())
    };
    let expected_opt = if expected.is_empty() {
        None
    } else {
        Some(expected.to_vec())
    };
    let expected_matches = if expected.is_empty() {
        None
    } else {
        Some(
            pool.iter()
                .filter(|r| r.matched_expectation == Some(true))
                .count(),
        )
    };

    let authoritative: Vec<AuthoritativeBaseline> = auth_results
        .iter()
        .map(|r| AuthoritativeBaseline {
            server: r.server.name.clone(),
            ip: r.server.ip,
            outcome: outcome_label(r),
            error: r.error.clone(),
        })
        .collect();
    let auth_outcomes: Vec<&str> = authoritative
        .iter()
        .filter_map(|a| a.outcome.as_deref())
        .collect();
    let matches_authoritative = if auth_outcomes.is_empty() || recursive_results.is_empty() {
        None
    } else {
        Some(
            consensus
                .as_deref()
                .is_some_and(|c| auth_outcomes.contains(&c)),
        )
    };

    PropagationSummary {
        propagated: largest,
        total,
        percentage: if total == 0 {
            0.0
        } else {
            largest as f64 * 100.0 / total as f64
        },
        consensus,
        groups,
        latency: compute_latency_summary(pool),
        expected: expected_opt,
        expected_matches,
        authoritative,
        matches_authoritative,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn sample_result(
        index: usize,
        name: &str,
        records: Vec<&str>,
        response_code: Option<&str>,
        error: Option<&str>,
    ) -> ServerResult {
        ServerResult {
            catalog_index: index,
            record_type: RecordType::A,
            server: DnsServer::plain(
                name.to_ascii_lowercase(),
                name,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, index as u8 + 1)),
                53,
                Some("Global".to_owned()),
            ),
            records: records.into_iter().map(str::to_owned).collect(),
            ttl: Some(300),
            cname_chain: Vec::new(),
            response_code: response_code.map(str::to_owned),
            authentic_data: false,
            latency_ms: 20,
            error: error.map(str::to_owned),
            matched_expectation: None,
        }
    }

    #[test]
    fn summarize_unanimous_consensus() {
        let results = vec![
            sample_result(0, "Cloudflare", vec!["1.2.3.4"], Some("NOERROR"), None),
            sample_result(1, "Google", vec!["1.2.3.4"], Some("NOERROR"), None),
        ];
        let summary = summarize(&results);
        assert_eq!(summary.propagated, 2);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.consensus.as_deref(), Some("NOERROR: 1.2.3.4"));
        assert_eq!(summary.groups.len(), 1);
    }

    #[test]
    fn summarize_tie_has_no_consensus_and_orders_groups() {
        let results = vec![
            sample_result(0, "Cloudflare", vec!["1.2.3.4"], Some("NOERROR"), None),
            sample_result(1, "Google", vec!["5.6.7.8"], Some("NOERROR"), None),
            sample_result(2, "Quad9", vec![], None, Some("timeout after 5s")),
        ];
        let summary = summarize(&results);
        assert_eq!(summary.propagated, 1);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.consensus, None);
        assert_eq!(summary.groups.len(), 2);
        assert_eq!(summary.groups[0].outcome, "NOERROR: 1.2.3.4");
        assert_eq!(summary.groups[1].outcome, "NOERROR: 5.6.7.8");
    }

    #[test]
    fn summarize_separates_authoritative_from_recursive_counts() {
        let mut auth = sample_result(0, "AUTH · ns1", vec!["9.9.9.9"], Some("NOERROR"), None);
        auth.server.is_authoritative = true;
        let r1 = sample_result(1, "Cloudflare", vec!["1.2.3.4"], Some("NOERROR"), None);
        let r2 = sample_result(2, "Google", vec!["1.2.3.4"], Some("NOERROR"), None);
        let summary = summarize(&[auth, r1, r2]);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.propagated, 2);
        assert_eq!(summary.authoritative.len(), 1);
        assert_eq!(summary.matches_authoritative, Some(false));
    }

    #[test]
    fn record_type_supports_modern_types() {
        for name in ["HTTPS", "SVCB", "DS", "DNSKEY", "TLSA", "SSHFP"] {
            assert!(RecordType::try_from(name).is_ok());
        }
    }

    #[test]
    fn normalize_record_lowercases_host_records_only() {
        assert_eq!(
            normalize_record("MX.EXAMPLE.COM.".to_owned(), RecordType::Mx),
            "mx.example.com."
        );
        assert_eq!(
            normalize_record("v=spf1 -all".to_owned(), RecordType::Txt),
            "v=spf1 -all"
        );
    }

    #[test]
    fn latency_summary_computes_percentiles() {
        let mut results = Vec::new();
        for (idx, ms) in [10u64, 20, 30, 40, 200].into_iter().enumerate() {
            let mut r = sample_result(idx, "S", vec!["1.1.1.1"], Some("NOERROR"), None);
            r.latency_ms = ms;
            results.push(r);
        }
        let summary = compute_latency_summary(&results);
        assert_eq!(summary.min_ms, Some(10));
        assert_eq!(summary.p50_ms, Some(30));
        assert_eq!(summary.avg_ms, Some(60));
        assert_eq!(summary.p95_ms, Some(40));
        assert_eq!(summary.max_ms, Some(200));
    }

    #[test]
    fn evaluate_expectation_handles_ip_txt_and_rcode() {
        let a_res = sample_result(0, "CF", vec!["93.184.216.34"], Some("NOERROR"), None);
        assert!(evaluate_expectation(
            &a_res,
            RecordType::A,
            &["93.184.216.34".to_owned()]
        ));
        assert!(!evaluate_expectation(
            &a_res,
            RecordType::A,
            &["0.0.0.0".to_owned()]
        ));

        let txt_res = sample_result(
            1,
            "CF",
            vec!["\"v=spf1 include:_spf.google.com ~all\""],
            Some("NOERROR"),
            None,
        );
        assert!(evaluate_expectation(
            &txt_res,
            RecordType::Txt,
            &["_spf.google.com".to_owned()]
        ));

        let nx_res = sample_result(2, "CF", vec![], Some("NXDOMAIN"), None);
        assert!(evaluate_expectation(
            &nx_res,
            RecordType::A,
            &["nxdomain".to_owned()]
        ));
    }

    #[test]
    fn sort_results_orders_by_latency_and_puts_errors_last() {
        let mut slow = sample_result(0, "Slow", vec!["1.1.1.1"], Some("NOERROR"), None);
        slow.latency_ms = 90;
        let mut fast = sample_result(1, "Fast", vec!["1.1.1.1"], Some("NOERROR"), None);
        fast.latency_ms = 10;
        let mut err = sample_result(2, "Err", vec![], None, Some("timeout"));
        err.latency_ms = 5;
        let mut results = vec![slow, err, fast];
        sort_results(&mut results, SortBy::Latency, None);
        assert_eq!(results[0].server.name, "Fast");
        assert_eq!(results[1].server.name, "Slow");
        assert_eq!(results[2].server.name, "Err");
    }
}
