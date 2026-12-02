use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hickory_resolver::Resolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RecordType as HickoryRecordType};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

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

#[derive(Clone, Debug, Serialize)]
pub struct PropagationSummary {
    pub propagated: usize,
    pub total: usize,
    pub percentage: f64,
    pub consensus: Option<String>,
    pub groups: Vec<OutcomeGroup>,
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
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::udp_and_tcp(server.ip)]);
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

pub fn summarize(results: &[ServerResult]) -> PropagationSummary {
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
                location: Some("Global".to_owned()),
            },
            records: records.into_iter().map(str::to_owned).collect(),
            ttl: Some(300),
            cname_chain: Vec::new(),
            response_code: response_code.map(str::to_owned),
            latency_ms: 20,
            error: error.map(str::to_owned),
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
}
