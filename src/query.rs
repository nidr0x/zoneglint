use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hickory_resolver::Resolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RecordType as HickoryRecordType};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::cli::SortBy;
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
            other => anyhow::bail!(
                "unsupported record type {other:?}; choose A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, or CAA"
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServerResult {
    pub catalog_index: usize,
    pub server: DnsServer,
    pub records: Vec<String>,
    pub ttl: Option<u32>,
    pub cname_chain: Vec<String>,
    pub response_code: Option<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub matched_expectation: Option<bool>,
}

#[derive(Debug)]
pub enum QueryEvent {
    Discovering,
    DiscoveryWarning(String),
    Started { servers: Vec<DnsServer> },
    Completed(ServerResult),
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
}

pub async fn run_queries(
    domain: Name,
    record_type: RecordType,
    servers: Vec<DnsServer>,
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
    for (catalog_index, server) in servers.into_iter().enumerate() {
        let domain = domain.clone();
        let semaphore = Arc::clone(&semaphore);
        tasks.spawn(async move {
            let permit = semaphore
                .acquire_owned()
                .await
                .context("DNS concurrency limiter closed")?;
            let result = query_one(catalog_index, server, domain, record_type, timeout).await;
            drop(permit);
            Ok::<_, anyhow::Error>(result)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        let result = joined.context("DNS worker task panicked")??;
        if events.send(QueryEvent::Completed(result)).await.is_err() {
            tasks.abort_all();
            break;
        }
    }
    Ok(())
}

async fn query_one(
    catalog_index: usize,
    server: DnsServer,
    domain: Name,
    record_type: RecordType,
    timeout: Duration,
) -> ServerResult {
    let mut options = ResolverOpts::default();
    options.timeout = timeout;
    options.attempts = 1;
    options.try_tcp_on_error = true;
    options.use_hosts_file = ResolveHosts::Never;
    let mut udp = ConnectionConfig::udp();
    udp.port = server.port;
    let mut tcp = ConnectionConfig::tcp();
    tcp.port = server.port;
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
        server.ip,
        true,
        vec![udp, tcp],
    )]);
    let resolver = match Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
    {
        Ok(resolver) => resolver,
        Err(error) => {
            return ServerResult {
                catalog_index,
                server,
                records: Vec::new(),
                ttl: None,
                cname_chain: Vec::new(),
                response_code: None,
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
    let (records, ttl, cname_chain, response_code, error) = match lookup {
        Ok(Ok(lookup)) => {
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
            (values, min_ttl, cnames, Some("NOERROR".to_owned()), None)
        }
        Ok(Err(NetError::Dns(DnsError::NoRecordsFound(no_records)))) => (
            Vec::new(),
            None,
            Vec::new(),
            Some(format_response_code(no_records.response_code)),
            None,
        ),
        Ok(Err(NetError::Dns(DnsError::ResponseCode(code)))) => (
            Vec::new(),
            None,
            Vec::new(),
            Some(format_response_code(code)),
            None,
        ),
        Ok(Err(error)) => (Vec::new(), None, Vec::new(), None, Some(error.to_string())),
        Err(_) => (
            Vec::new(),
            None,
            Vec::new(),
            None,
            Some(format!(
                "timeout after {}",
                humantime::format_duration(timeout)
            )),
        ),
    };

    ServerResult {
        catalog_index,
        server,
        records,
        ttl,
        cname_chain,
        response_code,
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
        SortBy::Catalog => results.sort_by_key(|r| r.catalog_index),
        SortBy::Latency => results.sort_by(|a, b| {
            a.error
                .is_some()
                .cmp(&b.error.is_some())
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Server => results.sort_by(|a, b| {
            a.server
                .name
                .to_ascii_lowercase()
                .cmp(&b.server.name.to_ascii_lowercase())
                .then_with(|| a.catalog_index.cmp(&b.catalog_index))
        }),
        SortBy::Location => results.sort_by(|a, b| {
            a.server
                .location
                .as_deref()
                .unwrap_or("zzzz")
                .cmp(b.server.location.as_deref().unwrap_or("zzzz"))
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
            rank(a)
                .cmp(&rank(b))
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
    let mut group_counts = HashMap::<(String, Vec<String>), usize>::new();
    for result in results {
        if let Some(key) = outcome_key(result) {
            *group_counts.entry(key).or_default() += 1;
        }
    }
    let total = results.len();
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
            results
                .iter()
                .filter(|r| r.matched_expectation == Some(true))
                .count(),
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
        latency: compute_latency_summary(results),
        expected: expected_opt,
        expected_matches,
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
            server: DnsServer {
                id: name.to_ascii_lowercase(),
                name: name.to_owned(),
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, index as u8 + 1)),
                port: 53,
                location: Some("Global".to_owned()),
            },
            records: records.into_iter().map(str::to_owned).collect(),
            ttl: Some(300),
            cname_chain: Vec::new(),
            response_code: response_code.map(str::to_owned),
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
