use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, Parser, ValueEnum, ValueHint};
use hickory_resolver::proto::rr::Name;

use crate::query::RecordType;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum SortBy {
    #[default]
    Catalog,
    Latency,
    Server,
    Status,
    Location,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum Transport {
    #[default]
    Udp,
    Tcp,
    Dot,
    Doh,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Dot => "DoT",
            Self::Doh => "DoH",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "zoneglint",
    version,
    about = "Compare DNS answers across public resolvers",
    after_help = "Built-in provider IDs: google, cloudflare, quad9, opendns, level3, verisign, comodo, dnswatch, alidns, 114dns (or 'none')."
)]
pub struct Args {
    #[arg(value_name = "DOMAIN", value_hint = ValueHint::Hostname)]
    pub domain: String,

    #[arg(
        short = 't',
        long = "type",
        action = ArgAction::Append,
        value_name = "TYPES",
        help = "DNS record type(s), comma-separated or repeated (default: A)"
    )]
    pub record_types: Vec<String>,

    #[arg(long, value_enum, default_value_t = Transport::Udp, help = "DNS transport protocol")]
    pub transport: Transport,

    #[arg(
        short = 'a',
        long,
        help = "Query the domain's authoritative nameservers as a pinned baseline"
    )]
    pub authoritative: bool,

    #[arg(
        short = 'i',
        long,
        conflicts_with = "json",
        conflicts_with = "simple",
        help = "Keep full-screen interactive explorer open after queries complete"
    )]
    pub interactive: bool,

    #[arg(long, conflicts_with = "simple")]
    pub json: bool,

    #[arg(long)]
    pub simple: bool,

    #[arg(long, value_parser = parse_timeout, default_value = "5s", value_name = "DURATION")]
    pub timeout: Duration,

    #[arg(
        long,
        value_name = "IDS",
        help = "Comma-separated built-in provider IDs (or 'none')"
    )]
    pub servers: Option<String>,

    #[arg(
        long = "server",
        action = ArgAction::Append,
        value_name = "SPEC",
        help = "Add a custom resolver: IP, IP:PORT, [IPv6]:PORT, or LABEL=IP[:PORT]"
    )]
    pub custom_servers: Vec<String>,

    #[arg(long, help = "Include the operating system's configured DNS resolvers")]
    pub include_system: bool,

    #[arg(
        long,
        value_name = "PATH",
        value_hint = ValueHint::FilePath,
        help = "Load custom resolvers from a JSON or line-based text file"
    )]
    pub servers_file: Option<PathBuf>,

    #[arg(long, help = "Fetch additional resolvers from public-dns.info")]
    pub fetch: bool,

    #[arg(long, value_parser = parse_fetch_count, default_value_t = 30)]
    pub fetch_count: usize,

    #[arg(
        long,
        value_name = "CODES",
        help = "Filter --fetch resolvers by comma-separated ISO-3166 country codes (e.g. US,DE)"
    )]
    pub country: Option<String>,

    #[arg(long, help = "Include IPv6 resolvers when using --fetch")]
    pub ipv6: bool,

    #[arg(
        long,
        help = "Bypass and refresh the cached public-dns.info resolver list"
    )]
    pub refresh_cache: bool,

    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "5s",
        value_parser = parse_timeout,
        value_name = "INTERVAL",
        help = "Re-run queries periodically (default interval: 5s)"
    )]
    pub watch: Option<Duration>,

    #[arg(
        long,
        requires = "watch",
        help = "Exit --watch once all resolvers agree (and match --expect if set)"
    )]
    pub until_propagated: bool,

    #[arg(
        long,
        action = ArgAction::Append,
        value_name = "VALUE",
        help = "Assert expected DNS answer record or response code (exits 1 on mismatch)"
    )]
    pub expect: Vec<String>,

    #[arg(long, value_enum, default_value_t = SortBy::Catalog, help = "Sort results by field")]
    pub sort: SortBy,

    #[arg(long, help = "Disable colored output")]
    pub no_color: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputMode {
    Json,
    Simple,
    Interactive,
}

pub fn output_mode(args: &Args, stdout_is_terminal: bool) -> OutputMode {
    if args.json {
        OutputMode::Json
    } else if args.simple || !stdout_is_terminal {
        OutputMode::Simple
    } else {
        OutputMode::Interactive
    }
}

pub fn parse_record_types(raw: &[String]) -> Result<Vec<RecordType>> {
    if raw.is_empty() {
        return Ok(vec![RecordType::A]);
    }
    let mut types = Vec::new();
    for entry in raw {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                bail!("record type list contains an empty entry");
            }
            let rtype = RecordType::try_from(trimmed)?;
            if !types.contains(&rtype) {
                types.push(rtype);
            }
        }
    }
    if types.is_empty() {
        bail!("at least one DNS record type is required");
    }
    Ok(types)
}

pub fn validate_domain(value: &str, record_types: &[RecordType]) -> Result<(String, Name)> {
    let trimmed = value.trim();
    if record_types == [RecordType::Ptr]
        && let Ok(ip) = trimmed.parse::<IpAddr>()
    {
        let arpa = ip_to_arpa(ip);
        let name = Name::from_ascii(&arpa)
            .with_context(|| format!("invalid reverse DNS name: {arpa:?}"))?;
        return Ok((arpa, name));
    }
    let ascii = if trimmed.is_ascii() {
        trimmed.to_owned()
    } else {
        idna::domain_to_ascii(trimmed).map_err(|error| {
            anyhow::anyhow!("invalid internationalized domain {value:?}: {error}")
        })?
    };
    let name = Name::from_ascii(&ascii).with_context(|| format!("invalid DNS name: {value:?}"))?;
    Ok((trimmed.to_owned(), name))
}

fn ip_to_arpa(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(64 + 9);
            for byte in v6.octets().iter().rev() {
                let low = byte & 0x0f;
                let high = byte >> 4;
                nibbles.push(char::from_digit(u32::from(low), 16).expect("nibble"));
                nibbles.push('.');
                nibbles.push(char::from_digit(u32::from(high), 16).expect("nibble"));
                nibbles.push('.');
            }
            nibbles.push_str("ip6.arpa.");
            nibbles
        }
    }
}

fn parse_timeout(value: &str) -> std::result::Result<Duration, String> {
    let duration = humantime::parse_duration(value).map_err(|error| error.to_string())?;
    if duration.is_zero() {
        return Err("timeout must be greater than zero".to_owned());
    }
    Ok(duration)
}

fn parse_fetch_count(value: &str) -> std::result::Result<usize, String> {
    let count = value
        .parse::<usize>()
        .map_err(|error| format!("invalid fetch count: {error}"))?;
    if !(1..=500).contains(&count) {
        return Err("fetch count must be between 1 and 500".to_owned());
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_record_types_handles_commas_and_dedups() {
        let parsed = parse_record_types(&["A,AAAA".to_owned(), "mx,a".to_owned()]).expect("valid");
        assert_eq!(
            parsed,
            vec![RecordType::A, RecordType::Aaaa, RecordType::Mx]
        );
    }

    #[test]
    fn validate_domain_converts_ptr_ips_and_idn() {
        let (label_v4, name_v4) = validate_domain("1.1.1.1", &[RecordType::Ptr]).expect("v4 ptr");
        assert_eq!(label_v4, "1.1.1.1.in-addr.arpa.");
        assert_eq!(name_v4.to_ascii(), "1.1.1.1.in-addr.arpa.");

        let (label_v6, _) = validate_domain("2001:db8::1", &[RecordType::Ptr]).expect("v6 ptr");
        assert!(label_v6.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa."));

        let (label_idn, name_idn) = validate_domain("españa.es", &[RecordType::A]).expect("idn");
        assert_eq!(label_idn, "españa.es");
        assert_eq!(name_idn.to_ascii(), "xn--espaa-rta.es");
    }
}
