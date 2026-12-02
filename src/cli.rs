use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{ArgAction, Parser, ValueEnum, ValueHint};
use hickory_resolver::proto::rr::Name;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum SortBy {
    #[default]
    Catalog,
    Latency,
    Server,
    Status,
    Location,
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

    #[arg(short = 't', long = "type", default_value = "A", value_name = "TYPE")]
    pub record_type: String,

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

pub fn validate_domain(value: &str) -> Result<Name> {
    Name::from_ascii(value).with_context(|| format!("invalid DNS name: {value:?}"))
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
