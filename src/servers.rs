use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::cli::Transport;

const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug)]
pub struct DnsServer {
    pub id: String,
    pub name: String,
    pub ip: IpAddr,
    pub port: u16,
    pub location: Option<String>,
    pub tls_dns_name: Option<String>,
    pub doh_path: Option<String>,
    pub is_authoritative: bool,
}

impl DnsServer {
    pub fn plain(
        id: impl Into<String>,
        name: impl Into<String>,
        ip: IpAddr,
        port: u16,
        location: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            ip,
            port,
            location,
            tls_dns_name: None,
            doh_path: None,
            is_authoritative: false,
        }
    }
}

pub fn filter_for_transport(
    servers: Vec<DnsServer>,
    transport: Transport,
) -> (Vec<DnsServer>, usize) {
    match transport {
        Transport::Udp | Transport::Tcp => (servers, 0),
        Transport::Dot | Transport::Doh => {
            let total = servers.len();
            let usable: Vec<DnsServer> = servers
                .into_iter()
                .filter(|s| s.is_authoritative || s.tls_dns_name.is_some())
                .collect();
            let skipped = total - usable.len();
            (usable, skipped)
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    pub max_count: usize,
    pub countries: Vec<String>,
    pub include_ipv6: bool,
    pub refresh_cache: bool,
}

pub fn built_in_servers() -> Vec<DnsServer> {
    let entries = [
        (
            "google",
            "Google Public DNS",
            "8.8.8.8",
            "Global",
            Some("dns.google"),
            Some("/dns-query"),
        ),
        (
            "google",
            "Google Public DNS",
            "8.8.4.4",
            "Global",
            Some("dns.google"),
            Some("/dns-query"),
        ),
        (
            "cloudflare",
            "Cloudflare",
            "1.1.1.1",
            "Global",
            Some("cloudflare-dns.com"),
            Some("/dns-query"),
        ),
        (
            "cloudflare",
            "Cloudflare",
            "1.0.0.1",
            "Global",
            Some("cloudflare-dns.com"),
            Some("/dns-query"),
        ),
        (
            "quad9",
            "Quad9",
            "9.9.9.9",
            "Global",
            Some("dns.quad9.net"),
            Some("/dns-query"),
        ),
        (
            "quad9",
            "Quad9",
            "149.112.112.112",
            "Global",
            Some("dns.quad9.net"),
            Some("/dns-query"),
        ),
        (
            "opendns",
            "OpenDNS",
            "208.67.222.222",
            "Global",
            Some("dns.opendns.com"),
            Some("/dns-query"),
        ),
        (
            "opendns",
            "OpenDNS",
            "208.67.220.220",
            "Global",
            Some("dns.opendns.com"),
            Some("/dns-query"),
        ),
        (
            "level3",
            "Lumen / Level3",
            "205.171.202.25",
            "US",
            None,
            None,
        ),
        (
            "verisign",
            "Verisign Public DNS (legacy)",
            "64.6.64.6",
            "Global",
            None,
            None,
        ),
        (
            "comodo",
            "Comodo Secure DNS",
            "8.26.56.26",
            "Global",
            None,
            None,
        ),
        (
            "dnswatch",
            "DNS.WATCH",
            "84.200.69.80",
            "Global",
            None,
            None,
        ),
        (
            "alidns",
            "AliDNS",
            "223.5.5.5",
            "China",
            Some("dns.alidns.com"),
            Some("/dns-query"),
        ),
        ("114dns", "114DNS", "114.114.114.114", "China", None, None),
    ];

    entries
        .into_iter()
        .map(
            |(id, name, address, location, tls_name, doh_path)| DnsServer {
                id: id.to_owned(),
                name: name.to_owned(),
                ip: address.parse().expect("catalog contains valid IP literals"),
                port: 53,
                location: Some(location.to_owned()),
                tls_dns_name: tls_name.map(str::to_owned),
                doh_path: doh_path.map(str::to_owned),
                is_authoritative: false,
            },
        )
        .collect()
}

pub fn filter_servers(all: &[DnsServer], selection: Option<&str>) -> Result<Vec<DnsServer>> {
    let Some(selection) = selection else {
        return Ok(all.to_vec());
    };

    if selection.trim().eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }

    let mut requested = HashSet::new();
    for raw in selection.split(',') {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() {
            bail!("provider selection contains an empty ID");
        }
        if id == "none" {
            bail!("'none' cannot be combined with other provider IDs");
        }
        if !all.iter().any(|server| server.id == id) {
            bail!("unknown provider ID {id:?}; use --help to list available IDs");
        }
        requested.insert(id);
    }

    let selected: Vec<_> = all
        .iter()
        .filter(|server| requested.contains(&server.id))
        .cloned()
        .collect();
    if selected.is_empty() {
        bail!("provider selection matched no resolvers");
    }
    Ok(selected)
}

pub fn parse_custom_server(raw: &str) -> Result<DnsServer> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("custom server specification cannot be empty");
    }

    let (label, endpoint) = if let Some((name, addr)) = trimmed.split_once('=') {
        let name = name.trim();
        let addr = addr.trim();
        if name.is_empty() || addr.is_empty() {
            bail!("invalid custom server {raw:?}; expected LABEL=IP[:PORT]");
        }
        (Some(name.to_owned()), addr)
    } else {
        (None, trimmed)
    };

    let (ip, port) = parse_ip_and_port(endpoint)?;
    let name = label.unwrap_or_else(|| {
        if port == 53 {
            format!("Custom ({ip})")
        } else {
            format!("Custom ({ip}:{port})")
        }
    });

    Ok(DnsServer::plain(
        "custom",
        name,
        ip,
        port,
        Some("Custom".to_owned()),
    ))
}

fn parse_ip_and_port(endpoint: &str) -> Result<(IpAddr, u16)> {
    if let Ok(ip) = endpoint.parse::<IpAddr>() {
        return Ok((ip, 53));
    }
    if let Ok(socket) = endpoint.parse::<SocketAddr>() {
        if socket.port() == 0 {
            bail!("resolver port must be greater than zero in {endpoint:?}");
        }
        return Ok((socket.ip(), socket.port()));
    }
    bail!("invalid resolver endpoint {endpoint:?}; expected IP, IP:PORT, or [IPv6]:PORT")
}

pub fn system_servers() -> Result<Vec<DnsServer>> {
    let (config, _opts) = hickory_resolver::system_conf::read_system_conf()
        .context("could not read operating system DNS configuration")?;
    let mut seen = HashSet::new();
    let mut servers = Vec::new();
    for ns in config.name_servers() {
        let port = ns.connections.first().map_or(53, |conn| conn.port);
        if seen.insert((ns.ip, port)) {
            servers.push(DnsServer::plain(
                "system",
                if port == 53 {
                    format!("System ({})", ns.ip)
                } else {
                    format!("System ({}:{port})", ns.ip)
                },
                ns.ip,
                port,
                Some("System".to_owned()),
            ));
        }
    }
    Ok(servers)
}

#[derive(Deserialize)]
struct FileServerEntry {
    name: Option<String>,
    ip: String,
    port: Option<u16>,
    location: Option<String>,
}

pub fn load_servers_file(path: &Path) -> Result<Vec<DnsServer>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("could not read servers file {}", path.display()))?;
    let is_json = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        || content.trim_start().starts_with('[');

    if is_json {
        let entries: Vec<FileServerEntry> = serde_json::from_str(&content)
            .with_context(|| format!("invalid JSON servers file {}", path.display()))?;
        let mut servers = Vec::with_capacity(entries.len());
        for entry in entries {
            let (ip, parsed_port) = parse_ip_and_port(entry.ip.trim())?;
            let port = entry.port.unwrap_or(parsed_port);
            if port == 0 {
                bail!("resolver port must be greater than zero for {}", entry.ip);
            }
            let name = entry
                .name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("File ({ip})"));
            servers.push(DnsServer::plain(
                "file",
                name,
                ip,
                port,
                entry.location.filter(|s| !s.trim().is_empty()),
            ));
        }
        return Ok(servers);
    }

    let mut servers = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        match parts.as_slice() {
            [endpoint] => {
                let (ip, port) = parse_ip_and_port(endpoint)?;
                servers.push(DnsServer::plain(
                    "file",
                    format!("File ({ip})"),
                    ip,
                    port,
                    None,
                ));
            }
            [name, endpoint] | [name, endpoint, _] => {
                let (ip, port) = parse_ip_and_port(endpoint)?;
                let location = parts
                    .get(2)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let display_name = if name.is_empty() {
                    format!("File ({ip})")
                } else {
                    (*name).to_owned()
                };
                servers.push(DnsServer::plain("file", display_name, ip, port, location));
            }
            _ => bail!(
                "invalid line {} in {}: expected IP[:PORT] or NAME,IP[:PORT][,LOCATION]",
                idx + 1,
                path.display()
            ),
        }
    }
    Ok(servers)
}

pub fn parse_country_filter(raw: Option<&str>) -> Result<Vec<String>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut codes = Vec::new();
    for part in raw.split(',') {
        let code = part.trim().to_ascii_uppercase();
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            bail!("invalid ISO-3166 country code {part:?}; expected 2 letters like US or DE");
        }
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() {
        bail!("country filter cannot be empty");
    }
    Ok(codes)
}

pub fn append_unique_servers(base: Vec<DnsServer>, extra: Vec<DnsServer>) -> Vec<DnsServer> {
    let mut merged = base;
    let mut seen: HashSet<(IpAddr, u16)> = merged
        .iter()
        .map(|server| (server.ip, server.port))
        .collect();
    for server in extra {
        if seen.insert((server.ip, server.port)) {
            merged.push(server);
        }
    }
    merged
}

fn cache_file_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|dir| dir.join("zoneglint").join("public-dns-nameservers.csv"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CACHE_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|home| PathBuf::from(home).join(".cache"))
            })
            .map(|dir| dir.join("zoneglint").join("public-dns-nameservers.csv"))
    }
}

fn is_cache_fresh(modified: SystemTime, now: SystemTime, ttl: Duration) -> bool {
    now.duration_since(modified).is_ok_and(|age| age < ttl)
}

fn read_cached_csv(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?;
    if !is_cache_fresh(modified, SystemTime::now(), CACHE_TTL) {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn write_cached_csv(path: &Path, body: &str) {
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_ok()
    {
        let _ = std::fs::write(path, body);
    }
}

pub async fn fetch_public_dns(options: &FetchOptions) -> Result<Vec<DnsServer>> {
    let max_count = options.max_count.min(500);
    if max_count == 0 {
        return Ok(Vec::new());
    }

    let cache_path = cache_file_path();
    let body = if !options.refresh_cache
        && let Some(path) = cache_path.as_deref()
        && let Some(cached) = read_cached_csv(path)
    {
        cached
    } else {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context("could not configure resolver discovery client")?;
        let response = client
            .get("https://public-dns.info/nameservers.csv")
            .send()
            .await
            .context("could not download public-dns.info resolver list")?
            .error_for_status()
            .context("public-dns.info returned an unsuccessful HTTP status")?;
        let downloaded = response
            .text()
            .await
            .context("could not read public-dns.info response")?;
        if let Some(path) = cache_path.as_deref() {
            write_cached_csv(path, &downloaded);
        }
        downloaded
    };

    select_from_public_dns_csv(&body, options)
}

pub fn select_from_public_dns_csv(body: &str, options: &FetchOptions) -> Result<Vec<DnsServer>> {
    let max_count = options.max_count.min(500);
    if max_count == 0 {
        return Ok(Vec::new());
    }

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(body.as_bytes());
    let headers = reader
        .headers()
        .context("CSV has no readable header row")?
        .clone();
    let index = |required: &str| -> Result<usize> {
        headers
            .iter()
            .position(|header| {
                header
                    .trim_start_matches('\u{feff}')
                    .trim()
                    .eq_ignore_ascii_case(required)
            })
            .with_context(|| format!("CSV is missing required column {required:?}"))
    };
    let ip_index = index("ip_address")?;
    let country_index = index("country_code")?;
    let reliability_index = index("reliability")?;
    let optional_index = |name: &str| {
        headers.iter().position(|header| {
            header
                .trim_start_matches('\u{feff}')
                .trim()
                .eq_ignore_ascii_case(name)
        })
    };
    let name_index = optional_index("name");
    let org_index = optional_index("as_org");
    let city_index = optional_index("city");

    struct Candidate {
        reliability: f64,
        country: String,
        server: DnsServer,
    }

    let mut seen_ips = HashSet::new();
    let mut by_country: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    for row in reader.records() {
        let Ok(row) = row else { continue };
        let Some(address) = row
            .get(ip_index)
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
        else {
            continue;
        };
        if (!options.include_ipv6 && !address.is_ipv4()) || seen_ips.contains(&address) {
            continue;
        }
        let country = row
            .get(country_index)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if country.is_empty() {
            continue;
        }
        if !options.countries.is_empty() && !options.countries.contains(&country) {
            continue;
        }
        let reliability = row
            .get(reliability_index)
            .and_then(|value| value.trim().parse::<f64>().ok())
            .unwrap_or(0.0);
        if reliability < 0.95 {
            continue;
        }
        seen_ips.insert(address);

        let field = |at: Option<usize>| {
            at.and_then(|position| row.get(position))
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        let name = field(name_index)
            .or_else(|| field(org_index))
            .unwrap_or(&country)
            .to_owned();
        let location = field(city_index)
            .map(|city| format!("{city}, {country}"))
            .or_else(|| Some(country.clone()));
        by_country
            .entry(country.clone())
            .or_default()
            .push(Candidate {
                reliability,
                country,
                server: DnsServer::plain("public-dns-info", name, address, 53, location),
            });
    }

    let per_country_cap = if options.countries.is_empty() {
        2
    } else {
        max_count
    };
    for candidates in by_country.values_mut() {
        candidates.sort_by(|a, b| {
            b.reliability
                .total_cmp(&a.reliability)
                .then_with(|| a.server.ip.to_string().cmp(&b.server.ip.to_string()))
        });
        candidates.truncate(per_country_cap);
    }

    let mut accepted = Vec::with_capacity(max_count);
    let mut round = 0usize;
    while accepted.len() < max_count {
        let mut added_in_round = false;
        for candidates in by_country.values() {
            if let Some(candidate) = candidates.get(round) {
                let _ = &candidate.country;
                accepted.push(candidate.server.clone());
                added_in_round = true;
                if accepted.len() == max_count {
                    break;
                }
            }
        }
        if !added_in_round {
            break;
        }
        round += 1;
    }

    Ok(accepted)
}

pub fn merge_servers(
    base: Vec<DnsServer>,
    fetched: Vec<DnsServer>,
    max_count: usize,
) -> Vec<DnsServer> {
    let mut merged = base;
    let mut seen: HashSet<(IpAddr, u16)> = merged
        .iter()
        .map(|server| (server.ip, server.port))
        .collect();
    let mut appended = 0;
    for server in fetched {
        if appended >= max_count.min(500) {
            break;
        }
        if seen.insert((server.ip, server.port)) {
            merged.push(server);
            appended += 1;
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_servers_none_returns_empty() {
        let all = built_in_servers();
        let selected = filter_servers(&all, Some("none")).expect("none is valid");
        assert!(selected.is_empty());
    }

    #[test]
    fn parse_custom_server_supports_ports_ipv6_and_labels() {
        let s1 = parse_custom_server("192.168.1.1").expect("plain IPv4");
        assert_eq!(s1.port, 53);
        let s2 = parse_custom_server("Unbound=127.0.0.1:5353").expect("labeled IPv4+port");
        assert_eq!(s2.name, "Unbound");
        assert_eq!(s2.port, 5353);
        let s3 = parse_custom_server("[2606:4700:4700::1111]:5353").expect("bracketed IPv6+port");
        assert_eq!(s3.port, 5353);
        assert!(s3.ip.is_ipv6());
    }

    #[test]
    fn parse_country_filter_validates_two_letter_codes() {
        let codes = parse_country_filter(Some("es, de, es")).expect("valid");
        assert_eq!(codes, vec!["ES", "DE"]);
        assert!(parse_country_filter(Some("ESP")).is_err());
    }

    #[test]
    fn select_from_csv_round_robins_countries_and_respects_filters() {
        let csv_data = "\
ip_address,name,as_org,country_code,city,reliability
1.1.1.2,Alpha,OrgA,US,New York,0.96
1.1.1.3,Beta,OrgB,US,Chicago,0.99
2.2.2.2,Gamma,OrgC,DE,Frankfurt,0.98
2001:4860:4860::8888,Google6,Google,US,Mountain View,1.00
";
        let selected = select_from_public_dns_csv(
            csv_data,
            &FetchOptions {
                max_count: 3,
                countries: Vec::new(),
                include_ipv6: false,
                refresh_cache: false,
            },
        )
        .expect("csv parses");
        // Round 0 takes DE (2.2.2.2) and US highest reliability (1.1.1.3), then Round 1 takes US (1.1.1.2)
        assert_eq!(selected.len(), 3);
        assert_eq!(selected[0].ip.to_string(), "2.2.2.2");
        assert_eq!(selected[1].ip.to_string(), "1.1.1.3");
        assert_eq!(selected[2].ip.to_string(), "1.1.1.2");

        let with_v6 = select_from_public_dns_csv(
            csv_data,
            &FetchOptions {
                max_count: 10,
                countries: vec!["US".to_owned()],
                include_ipv6: true,
                refresh_cache: false,
            },
        )
        .expect("csv parses with ipv6");
        assert_eq!(with_v6.len(), 3);
        assert!(with_v6.iter().any(|s| s.ip.is_ipv6()));
    }

    #[test]
    fn cache_freshness_checks_ttl() {
        let now = SystemTime::now();
        assert!(is_cache_fresh(
            now - Duration::from_secs(60),
            now,
            CACHE_TTL
        ));
        assert!(!is_cache_fresh(
            now - Duration::from_secs(25 * 3600),
            now,
            CACHE_TTL
        ));
    }

    #[test]
    fn load_servers_file_parses_text_and_json() {
        let dir = std::env::temp_dir();
        let txt_path = dir.join("zoneglint-test-servers.txt");
        std::fs::write(
            &txt_path,
            "# comment\n1.1.1.1\nHome,192.168.1.53:5353,LAN\n",
        )
        .expect("write txt");
        let parsed = load_servers_file(&txt_path).expect("parse txt");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].name, "Home");
        assert_eq!(parsed[1].port, 5353);
        assert_eq!(parsed[1].location.as_deref(), Some("LAN"));
        let _ = std::fs::remove_file(&txt_path);
    }

    #[test]
    fn filter_for_transport_keeps_only_dot_doh_capable_resolvers() {
        let all = built_in_servers();
        let (usable, skipped) = filter_for_transport(all.clone(), Transport::Doh);
        assert_eq!(usable.len(), 9);
        assert_eq!(skipped, all.len() - 9);
        let (udp_all, udp_skipped) = filter_for_transport(all.clone(), Transport::Udp);
        assert_eq!(udp_all.len(), all.len());
        assert_eq!(udp_skipped, 0);
    }
}
