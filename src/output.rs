use std::net::IpAddr;

use anyhow::{Context, Result};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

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
                results.push(result);
            }
        }
    }
    results.sort_by_key(|result| result.catalog_index);
    results
}

fn format_detail(result: &ServerResult) -> String {
    if let Some(error) = &result.error {
        return format!("ERROR: {error}");
    }
    let Some(code) = &result.response_code else {
        return "no response".to_owned();
    };
    let mut base = if result.records.is_empty() {
        format!("{code} (no records)")
    } else {
        format!("{code}: {}", result.records.join(", "))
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

    let mut output = format!("Zoneglint · {} {}\n", domain, record_type.as_str());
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

#[derive(Serialize)]
struct JsonDocument<'a> {
    domain: &'a str,
    record_type: &'static str,
    timestamp: String,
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
    records: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u32>,
    #[serde(skip_serializing_if = "str_slice_is_empty")]
    cname_chain: &'a [String],
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_expectation: Option<bool>,
}

fn build_json_document<'a>(
    domain: &'a str,
    record_type: RecordType,
    timestamp: OffsetDateTime,
    results: &'a [ServerResult],
    summary: &'a PropagationSummary,
) -> Result<JsonDocument<'a>> {
    let timestamp = timestamp
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .context("could not format UTC timestamp")?;
    Ok(JsonDocument {
        domain,
        record_type: record_type.as_str(),
        timestamp,
        results: results
            .iter()
            .map(|result| JsonResult {
                server_id: &result.server.id,
                server: &result.server.name,
                ip: result.server.ip,
                port: result.server.port,
                location: result.server.location.as_deref(),
                records: &result.records,
                ttl: result.ttl,
                cname_chain: &result.cname_chain,
                latency_ms: result.latency_ms,
                response_code: result.response_code.as_deref(),
                error: result.error.as_deref(),
                matched_expectation: result.matched_expectation,
            })
            .collect(),
        propagation: summary,
    })
}

pub fn render_json(
    domain: &str,
    record_type: RecordType,
    timestamp: OffsetDateTime,
    results: &[ServerResult],
    summary: &PropagationSummary,
) -> Result<String> {
    let document = build_json_document(domain, record_type, timestamp, results, summary)?;
    serde_json::to_string_pretty(&document).context("could not serialize DNS results")
}

pub fn render_json_line(
    domain: &str,
    record_type: RecordType,
    timestamp: OffsetDateTime,
    results: &[ServerResult],
    summary: &PropagationSummary,
) -> Result<String> {
    let document = build_json_document(domain, record_type, timestamp, results, summary)?;
    serde_json::to_string(&document).context("could not serialize DNS results")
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
                server: DnsServer {
                    id: "cloudflare".to_owned(),
                    name: "Cloudflare".to_owned(),
                    ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    port: 53,
                    location: Some("Global".to_owned()),
                },
                records: vec![long_txt.to_owned()],
                ttl: Some(300),
                cname_chain: vec!["alias.example.com.".to_owned()],
                response_code: Some("NOERROR".to_owned()),
                latency_ms: 12,
                error: None,
                matched_expectation: None,
            },
            ServerResult {
                catalog_index: 1,
                server: DnsServer {
                    id: "google".to_owned(),
                    name: "Google Public DNS".to_owned(),
                    ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    port: 53,
                    location: Some("Global".to_owned()),
                },
                records: vec!["\"v=spf1 -all\"".to_owned()],
                ttl: Some(60),
                cname_chain: Vec::new(),
                response_code: Some("NOERROR".to_owned()),
                latency_ms: 25,
                error: None,
                matched_expectation: None,
            },
        ];
        let summary = summarize(&results);
        let table = render_table("example.com", RecordType::Txt, &results, &summary);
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
            server: DnsServer {
                id: "cloudflare".to_owned(),
                name: "Cloudflare".to_owned(),
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 53,
                location: Some("Global".to_owned()),
            },
            records: vec!["93.184.216.34".to_owned()],
            ttl: Some(600),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            latency_ms: 14,
            error: None,
            matched_expectation: None,
        }];
        let summary = summarize(&results);
        let json = render_json(
            "example.com",
            RecordType::A,
            OffsetDateTime::UNIX_EPOCH,
            &results,
            &summary,
        )
        .expect("JSON renders");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["results"][0]["server_id"], "cloudflare");
        assert_eq!(parsed["results"][0]["ttl"], 600);
        assert_eq!(parsed["propagation"]["groups"][0]["count"], 1);
    }
}
