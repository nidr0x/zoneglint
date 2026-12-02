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
    let domain = cli::validate_domain(&args.domain)?;
    let record_type = RecordType::try_from(args.record_type.as_str())?;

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

    if base_servers.is_empty() && fetch_options.is_none() {
        bail!(
            "no DNS resolvers selected; specify --servers, --server, --include-system, --servers-file, or --fetch"
        );
    }

    let color_enabled = !args.no_color && std::env::var_os("NO_COLOR").is_none();
    let mode = cli::output_mode(&args, std::io::stdout().is_terminal());

    let results = match mode {
        OutputMode::Interactive => {
            tui::run(TuiConfig {
                domain_label: args.domain.clone(),
                domain,
                record_type,
                base_servers,
                fetch_options,
                timeout: args.timeout,
                watch: args.watch,
                until_propagated: args.until_propagated,
                expected: args.expect.clone(),
                sort: args.sort,
                color_enabled,
            })
            .await?
        }
        OutputMode::Json | OutputMode::Simple => {
            run_non_interactive(
                &args,
                mode,
                domain,
                record_type,
                base_servers,
                fetch_options,
            )
            .await?
        }
    };

    let summary = query::summarize_with_expectation(&results, &args.expect);
    let any_success = results.iter().any(|r| r.error.is_none());
    let expect_ok = args.expect.is_empty() || summary.expected_matches == Some(summary.total);

    if results.is_empty() || !any_success || !expect_ok {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

async fn run_non_interactive(
    args: &Args,
    mode: OutputMode,
    domain: hickory_resolver::proto::rr::Name,
    record_type: RecordType,
    mut servers_to_query: Vec<servers::DnsServer>,
    fetch_options: Option<FetchOptions>,
) -> Result<Vec<query::ServerResult>> {
    if let Some(opts) = fetch_options {
        match servers::fetch_public_dns(&opts).await {
            Ok(discovered) => {
                servers_to_query =
                    servers::merge_servers(servers_to_query, discovered, opts.max_count);
            }
            Err(error) => eprintln!("warning: public resolver discovery failed: {error:#}"),
        }
    }
    if servers_to_query.is_empty() {
        bail!("no DNS resolvers available after discovery");
    }

    let mut round = 0usize;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        round += 1;
        let (sender, mut receiver) = mpsc::channel(32);
        let d = domain.clone();
        let s = servers_to_query.clone();
        let timeout = args.timeout;
        let query_task =
            tokio::spawn(
                async move { query::run_queries(d, record_type, s, timeout, sender).await },
            );
        let mut results = output::collect_results(&mut receiver).await;
        receiver.close();
        query_task.await.context("DNS query task panicked")??;

        query::apply_expectations(&mut results, record_type, &args.expect);
        let summary = query::summarize_with_expectation(&results, &args.expect);
        query::sort_results(&mut results, args.sort, summary.consensus.as_deref());

        let now = OffsetDateTime::now_utc();
        match mode {
            OutputMode::Json => {
                if args.watch.is_some() {
                    println!(
                        "{}",
                        output::render_json_line(
                            &args.domain,
                            record_type,
                            now,
                            &results,
                            &summary
                        )?
                    );
                } else {
                    println!(
                        "{}",
                        output::render_json(&args.domain, record_type, now, &results, &summary)?
                    );
                }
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
                print!(
                    "{}",
                    output::render_table(&args.domain, record_type, &results, &summary)
                );
            }
            OutputMode::Interactive => {}
        }

        let Some(interval) = args.watch else {
            return Ok(results);
        };
        if args.until_propagated
            && tui::query_converged(&results, &summary, !args.expect.is_empty())
        {
            return Ok(results);
        }

        tokio::select! {
            _ = &mut ctrl_c => return Ok(results),
            _ = tokio::time::sleep(interval) => {}
        }
    }
}
