use std::net::IpAddr;

use anyhow::{Context, Result};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::cli::Transport;
use crate::query::{PropagationSummary, QueryEvent, RecordType, ServerResult, outcome_label};

pub async fn collect_results(
    events: &mut tokio::sync::mpsc::Receiver<QueryEvent>,
) -> Vec<ServerResult> {
    let mut results = Vec::new();
    while let Some(event) = events.recv().await {
        match event {
            QueryEvent::Discovering | QueryEvent::Started { .. } => {}
            QueryEvent::DiscoveryWarning(msg) => {
                eprintln!("warning: public resolver discovery failed: {msg}");
            }
            QueryEvent::Completed(result) => {
                results.push(*result);
            }
        }
    }
    results.sort_by(|a, b| {
        b.server
            .is_authoritative
            .cmp(&a.server.is_authoritative)
            .then_with(|| a.catalog_index.cmp(&b.catalog_index))
    });
    results
}

fn format_detail(result: &ServerResult) -> String {
    if let Some(error) = &result.error {
        return format!("ERROR: {error}");
    }
    let Some(code) = &result.response_code else {
        return "no response".to_owned();
    };
    let ad_badge = if result.authentic_data { " [AD]" } else { "" };
    let mut base = if result.records.is_empty() {
        format!("{code}{ad_badge} (no records)")
    } else {
        format!("{code}{ad_badge}: {}", result.records.join(", "))
    };
    if !result.cname_chain.is_empty() {
        base.push_str(&format!(" (via {})", result.cname_chain.join(" -> ")));
    }
    base
}

fn format_ttl(ttl: Option<u32>) -> String {
    ttl.map_or_else(|| "—".to_owned(), |seconds| format!("{seconds}s"))
}

pub fn render_table(
    domain: &str,
    record_type: RecordType,
    transport: Transport,
    results: &[ServerResult],
    summary: &PropagationSummary,
) -> String {
    struct TableRow {
        server: String,
        ip: String,
        location: String,
        detail: String,
        ttl: String,
        latency: String,
        status: String,
    }

    let rows: Vec<TableRow> = results
        .iter()
        .map(|result| {
            let status = if result.error.is_some() {
                "failed"
            } else if result.server.is_authoritative {
                "auth"
            } else if let Some(matched) = result.matched_expectation {
                if matched { "match" } else { "mismatch" }
            } else {
                match (outcome_label(result), summary.consensus.as_deref()) {
                    (Some(label), Some(consensus)) if label == consensus => "agree",
                    (Some(_), _) => "split/unknown",
                    _ => "unknown",
                }
            };
            TableRow {
                server: result.server.name.clone(),
                ip: if result.server.port == 53 {
                    result.server.ip.to_string()
                } else {
                    format!("{}:{}", result.server.ip, result.server.port)
                },
                location: result.server.location.as_deref().unwrap_or("—").to_owned(),
                detail: format_detail(result),
                ttl: format_ttl(result.ttl),
                latency: format!("{} ms", result.latency_ms),
                status: status.to_owned(),
            }
        })
        .collect();

    let w_server = rows
        .iter()
        .map(|r| r.server.chars().count())
        .max()
        .unwrap_or(0)
        .max("SERVER".len());
    let w_ip = rows
        .iter()
        .map(|r| r.ip.chars().count())
        .max()
        .unwrap_or(0)
        .max("IP".len());
    let w_loc = rows
        .iter()
        .map(|r| r.location.chars().count())
        .max()
        .unwrap_or(0)
        .max("LOCATION".len());
    let w_detail = rows
        .iter()
        .map(|r| r.detail.chars().count())
        .max()
        .unwrap_or(0)
        .max("RESULT".len());
    let w_ttl = rows
        .iter()
        .map(|r| r.ttl.chars().count())
        .max()
        .unwrap_or(0)
        .max("TTL".len());
    let w_lat = rows
        .iter()
        .map(|r| r.latency.chars().count())
        .max()
        .unwrap_or(0)
        .max("LATENCY".len());
    let w_status = rows
        .iter()
        .map(|r| r.status.chars().count())
        .max()
        .unwrap_or(0)
        .max("STATUS".len());

    let mut output = format!(
        "Zoneglint · {} {} ({})\n",
        domain,
        record_type.as_str(),
        transport.as_str()
    );
    output.push_str(&format!(
        "{:<w_server$}  {:<w_ip$}  {:<w_loc$}  {:<w_detail$}  {:>w_ttl$}  {:>w_lat$}  {:<w_status$}\n",
        "SERVER", "IP", "LOCATION", "RESULT", "TTL", "LATENCY", "STATUS"
    ));
    output.push_str(&format!(
        "{}  {}  {}  {}  {}  {}  {}\n",
        "─".repeat(w_server),
        "─".repeat(w_ip),
        "─".repeat(w_loc),
        "─".repeat(w_detail),
        "─".repeat(w_ttl),
        "─".repeat(w_lat),
        "─".repeat(w_status),
    ));
    for row in &rows {
        output.push_str(&format!(
            "{:<w_server$}  {:<w_ip$}  {:<w_loc$}  {:<w_detail$}  {:>w_ttl$}  {:>w_lat$}  {}\n",
            row.server, row.ip, row.location, row.detail, row.ttl, row.latency, row.status
        ));
    }
    let consensus = summary.consensus.as_deref().unwrap_or("split/unknown");
    output.push_str(&format!(
        "\nPropagation: {}/{} ({:.1}%) · {}\n",
        summary.propagated, summary.total, summary.percentage, consensus
    ));
    if summary.groups.len() > 1 {
        let breakdown: Vec<String> = summary
            .groups
            .iter()
            .map(|group| format!("{}× {}", group.count, group.outcome))
            .collect();
        output.push_str(&format!("Groups: {}\n", breakdown.join(" · ")));
    }
    if let Some(matches_auth) = summary.matches_authoritative {
        let label = if matches_auth {
            "matches recursive consensus"
        } else {
            "differs from recursive consensus"
        };
        output.push_str(&format!("Authoritative: {label}\n"));
    }
    if let (Some(min), Some(p50), Some(avg), Some(p95), Some(max)) = (
        summary.latency.min_ms,
        summary.latency.p50_ms,
        summary.latency.avg_ms,
        summary.latency.p95_ms,
        summary.latency.max_ms,
    ) {
        output.push_str(&format!(
            "Latency: min {min} ms · p50 {p50} ms · avg {avg} ms · p95 {p95} ms · max {max} ms\n"
        ));
    }
    if let (Some(expected), Some(matches)) = (&summary.expected, summary.expected_matches) {
        output.push_str(&format!(
            "Expected: {}/{} matched ({})\n",
            matches,
            summary.total,
            expected.join(", ")
        ));
    }
    output
}

fn str_slice_is_empty(values: &&[String]) -> bool {
    values.is_empty()
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize)]
struct JsonDocument<'a> {
    domain: &'a str,
    record_type: &'static str,
    transport: &'static str,
    timestamp: String,
    results: Vec<JsonResult<'a>>,
    propagation: &'a PropagationSummary,
}

#[derive(Serialize)]
struct MultiJsonDocument<'a> {
    domain: &'a str,
    transport: &'static str,
    timestamp: String,
    queries: Vec<MultiJsonEntry<'a>>,
}

#[derive(Serialize)]
struct MultiJsonEntry<'a> {
    record_type: &'static str,
    results: Vec<JsonResult<'a>>,
    propagation: &'a PropagationSummary,
}

#[derive(Serialize)]
struct JsonResult<'a> {
    server_id: &'a str,
    server: &'a str,
    ip: IpAddr,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<&'a str>,
    #[serde(skip_serializing_if = "is_false")]
    authoritative: bool,
    records: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u32>,
    #[serde(skip_serializing_if = "str_slice_is_empty")]
    cname_chain: &'a [String],
    #[serde(skip_serializing_if = "is_false")]
    authentic_data: bool,
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_expectation: Option<bool>,
}

fn map_json_results(results: &[ServerResult]) -> Vec<JsonResult<'_>> {
    results
        .iter()
        .map(|result| JsonResult {
            server_id: &result.server.id,
            server: &result.server.name,
            ip: result.server.ip,
            port: result.server.port,
            location: result.server.location.as_deref(),
            authoritative: result.server.is_authoritative,
            records: &result.records,
            ttl: result.ttl,
            cname_chain: &result.cname_chain,
            authentic_data: result.authentic_data,
            latency_ms: result.latency_ms,
            response_code: result.response_code.as_deref(),
            error: result.error.as_deref(),
            matched_expectation: result.matched_expectation,
        })
        .collect()
}

pub fn render_json_bundle(
    domain: &str,
    transport: Transport,
    timestamp: OffsetDateTime,
    sections: &[(RecordType, Vec<ServerResult>, PropagationSummary)],
    pretty: bool,
) -> Result<String> {
    let timestamp = timestamp
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .context("could not format UTC timestamp")?;

    if sections.len() == 1 {
        let (record_type, results, summary) = &sections[0];
        let document = JsonDocument {
            domain,
            record_type: record_type.as_str(),
            transport: transport.as_str(),
            timestamp,
            results: map_json_results(results),
            propagation: summary,
        };
        return if pretty {
            serde_json::to_string_pretty(&document)
        } else {
            serde_json::to_string(&document)
        }
        .context("could not serialize DNS results");
    }

    let document = MultiJsonDocument {
        domain,
        transport: transport.as_str(),
        timestamp,
        queries: sections
            .iter()
            .map(|(record_type, results, summary)| MultiJsonEntry {
                record_type: record_type.as_str(),
                results: map_json_results(results),
                propagation: summary,
            })
            .collect(),
    };
    if pretty {
        serde_json::to_string_pretty(&document)
    } else {
        serde_json::to_string(&document)
    }
    .context("could not serialize DNS results")
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::query::summarize;
    use crate::servers::DnsServer;

    #[test]
    fn render_table_aligns_long_txt_and_shows_ttl_and_groups() {
        let long_txt = "\"v=spf1 include:_spf.example.com include:mail.example.net ~all\"";
        let results = vec![
            ServerResult {
                catalog_index: 0,
                record_type: RecordType::Txt,
                server: DnsServer::plain(
                    "cloudflare",
                    "Cloudflare",
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    53,
                    Some("Global".to_owned()),
                ),
                records: vec![long_txt.to_owned()],
                ttl: Some(300),
                cname_chain: vec!["alias.example.com.".to_owned()],
                response_code: Some("NOERROR".to_owned()),
                authentic_data: true,
                latency_ms: 12,
                error: None,
                matched_expectation: None,
            },
            ServerResult {
                catalog_index: 1,
                record_type: RecordType::Txt,
                server: DnsServer::plain(
                    "google",
                    "Google Public DNS",
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    53,
                    Some("Global".to_owned()),
                ),
                records: vec!["\"v=spf1 -all\"".to_owned()],
                ttl: Some(60),
                cname_chain: Vec::new(),
                response_code: Some("NOERROR".to_owned()),
                authentic_data: false,
                latency_ms: 25,
                error: None,
                matched_expectation: None,
            },
        ];
        let summary = summarize(&results);
        let table = render_table(
            "example.com",
            RecordType::Txt,
            Transport::Doh,
            &results,
            &summary,
        );
        assert!(table.contains("(DoH)"));
        assert!(table.contains("[AD]"));
        assert!(table.contains("TTL"));
        assert!(table.contains("300s"));
        assert!(table.contains("(via alias.example.com.)"));
        assert!(table.contains("Groups: "));
        let table_lines: Vec<&str> = table.lines().skip(1).take(4).collect();
        let header_ttl_col = table_lines[0].find("TTL").expect("TTL header");
        let row1_ttl_col = table_lines[2].find("300s").expect("300s value");
        let row2_ttl_col = table_lines[3].find("60s").expect("60s value");
        assert_eq!(header_ttl_col, row1_ttl_col + 1);
        assert_eq!(header_ttl_col, row2_ttl_col);
    }

    #[test]
    fn render_json_includes_ttl_server_id_and_groups() {
        let results = vec![ServerResult {
            catalog_index: 0,
            record_type: RecordType::A,
            server: DnsServer::plain(
                "cloudflare",
                "Cloudflare",
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
                Some("Global".to_owned()),
            ),
            records: vec!["93.184.216.34".to_owned()],
            ttl: Some(600),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            authentic_data: true,
            latency_ms: 14,
            error: None,
            matched_expectation: None,
        }];
        let summary = summarize(&results);
        let json = render_json_bundle(
            "example.com",
            Transport::Udp,
            OffsetDateTime::UNIX_EPOCH,
            &[(RecordType::A, results, summary)],
            true,
        )
        .expect("JSON renders");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["results"][0]["server_id"], "cloudflare");
        assert_eq!(parsed["results"][0]["ttl"], 600);
        assert_eq!(parsed["results"][0]["authentic_data"], true);
        assert_eq!(parsed["propagation"]["groups"][0]["count"], 1);
    }
}
