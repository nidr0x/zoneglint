mod cli;
mod output;
mod query;
mod servers;
mod tui;

use std::io::IsTerminal;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Parser;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;

use crate::cli::{Args, OutputMode};
use crate::query::RecordType;
use crate::servers::FetchOptions;
use crate::tui::TuiConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

async fn run() -> Result<ExitCode> {
    let args = Args::parse();
    let record_types = cli::parse_record_types(&args.record_types)?;
    let (domain_label, domain) = cli::validate_domain(&args.domain, &record_types)?;

    let mut base_servers =
        servers::filter_servers(&servers::built_in_servers(), args.servers.as_deref())?;

    let mut custom_list = Vec::new();
    for spec in &args.custom_servers {
        custom_list.push(servers::parse_custom_server(spec)?);
    }
    base_servers = servers::append_unique_servers(base_servers, custom_list);

    if args.include_system {
        let sys = servers::system_servers()?;
        base_servers = servers::append_unique_servers(base_servers, sys);
    }

    if let Some(path) = &args.servers_file {
        let file_servers = servers::load_servers_file(path)?;
        base_servers = servers::append_unique_servers(base_servers, file_servers);
    }

    let countries = servers::parse_country_filter(args.country.as_deref())?;
    let fetch_options = if args.fetch {
        Some(FetchOptions {
            max_count: args.fetch_count,
            countries,
            include_ipv6: args.ipv6,
            refresh_cache: args.refresh_cache,
        })
    } else {
        None
    };

    if base_servers.is_empty() && fetch_options.is_none() && !args.authoritative {
        bail!(
            "no DNS resolvers selected; specify --servers, --server, --include-system, --servers-file, --fetch, or --authoritative"
        );
    }

    let color_enabled = !args.no_color && std::env::var_os("NO_COLOR").is_none();
    let mode = cli::output_mode(&args, std::io::stdout().is_terminal());

    let results = match mode {
        OutputMode::Interactive => {
            tui::run(TuiConfig {
                domain_label,
                domain,
                record_types: record_types.clone(),
                base_servers,
                fetch_options,
                transport: args.transport,
                authoritative: args.authoritative,
                include_ipv6: args.ipv6,
                timeout: args.timeout,
                watch: args.watch,
                until_propagated: args.until_propagated,
                expected: args.expect.clone(),
                sort: args.sort,
                interactive: args.interactive,
                color_enabled,
            })
            .await?
        }
        OutputMode::Json | OutputMode::Simple => {
            run_non_interactive(
                &args,
                mode,
                &domain_label,
                domain,
                &record_types,
                base_servers,
                fetch_options,
            )
            .await?
        }
    };

    if results.is_empty() || !results.iter().any(|r| r.error.is_none()) {
        return Ok(ExitCode::FAILURE);
    }
    if !args.expect.is_empty() {
        for &rt in &record_types {
            let section: Vec<_> = results
                .iter()
                .filter(|r| r.record_type == rt)
                .cloned()
                .collect();
            let summary = query::summarize_with_expectation(&section, &args.expect);
            if summary.expected_matches != Some(summary.total) {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_non_interactive(
    args: &Args,
    mode: OutputMode,
    domain_label: &str,
    domain: hickory_resolver::proto::rr::Name,
    record_types: &[RecordType],
    mut servers_to_query: Vec<servers::DnsServer>,
    fetch_options: Option<FetchOptions>,
) -> Result<Vec<query::ServerResult>> {
    if args.authoritative {
        match query::discover_authoritative_servers(&domain, args.ipv6, args.timeout).await {
            Ok(auth_servers) => {
                servers_to_query = servers::append_unique_servers(auth_servers, servers_to_query);
            }
            Err(error) => {
                eprintln!("warning: authoritative discovery failed: {error:#}");
            }
        }
    }
    if let Some(opts) = fetch_options {
        match servers::fetch_public_dns(&opts).await {
            Ok(discovered) => {
                servers_to_query =
                    servers::merge_servers(servers_to_query, discovered, opts.max_count);
            }
            Err(error) => eprintln!("warning: public resolver discovery failed: {error:#}"),
        }
    }

    let (filtered, skipped) = servers::filter_for_transport(servers_to_query, args.transport);
    if skipped > 0 {
        eprintln!(
            "warning: skipped {skipped} resolver(s) without {} metadata",
            args.transport.as_str()
        );
    }
    if filtered.is_empty() {
        bail!("no DNS resolvers support {}", args.transport.as_str());
    }
    let servers_to_query = filtered;

    let mut round = 0usize;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        round += 1;
        let (sender, mut receiver) = mpsc::channel(64);
        let d = domain.clone();
        let rtypes = record_types.to_vec();
        let s = servers_to_query.clone();
        let transport = args.transport;
        let timeout = args.timeout;
        let query_task = tokio::spawn(async move {
            query::run_queries(d, rtypes, s, transport, timeout, sender).await
        });
        let mut all_results = output::collect_results(&mut receiver).await;
        receiver.close();
        query_task.await.context("DNS query task panicked")??;

        let mut sections = Vec::with_capacity(record_types.len());
        let mut sorted_all = Vec::with_capacity(all_results.len());
        let mut all_converged = true;

        for &rt in record_types {
            let mut section: Vec<_> = all_results
                .iter()
                .filter(|r| r.record_type == rt)
                .cloned()
                .collect();
            query::apply_expectations(&mut section, rt, &args.expect);
            let summary = query::summarize_with_expectation(&section, &args.expect);
            query::sort_results(&mut section, args.sort, summary.consensus.as_deref());
            if !tui::query_converged(&section, &summary, !args.expect.is_empty()) {
                all_converged = false;
            }
            sorted_all.extend(section.iter().cloned());
            sections.push((rt, section, summary));
        }
        all_results = sorted_all;

        let now = OffsetDateTime::now_utc();
        match mode {
            OutputMode::Json => {
                let pretty = args.watch.is_none();
                println!(
                    "{}",
                    output::render_json_bundle(
                        domain_label,
                        args.transport,
                        now,
                        &sections,
                        pretty
                    )?
                );
            }
            OutputMode::Simple => {
                if args.watch.is_some() {
                    let ts = now
                        .format(&Rfc3339)
                        .unwrap_or_else(|_| "unknown".to_owned());
                    if round > 1 {
                        println!();
                    }
                    println!("--- Round #{round} · {ts} ---");
                }
                for (idx, (rt, section, summary)) in sections.iter().enumerate() {
                    if idx > 0 {
                        println!();
                    }
                    print!(
                        "{}",
                        output::render_table(domain_label, *rt, args.transport, section, summary)
                    );
                }
            }
            OutputMode::Interactive => {}
        }

        let Some(interval) = args.watch else {
            return Ok(all_results);
        };
        if args.until_propagated && all_converged {
            return Ok(all_results);
        }

        tokio::select! {
            _ = &mut ctrl_c => return Ok(all_results),
            _ = tokio::time::sleep(interval) => {}
        }
    }
}
