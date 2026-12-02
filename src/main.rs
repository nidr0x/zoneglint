mod cli;
mod output;
mod query;
mod servers;
mod tui;

use std::io::IsTerminal;

use anyhow::{Context, Result};
use clap::Parser;
use time::OffsetDateTime;
use tokio::sync::mpsc;

use crate::cli::{Args, OutputMode};
use crate::query::RecordType;

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let domain = cli::validate_domain(&args.domain)?;
    let record_type = RecordType::try_from(args.record_type.as_str())?;
    let selected = servers::filter_servers(&servers::built_in_servers(), args.servers.as_deref())?;
    let expected_rows = selected.len()
        + if args.fetch {
            args.fetch_count.min(500)
        } else {
            0
        };
    let color_enabled = !args.no_color && std::env::var_os("NO_COLOR").is_none();

    let mode = cli::output_mode(&args, std::io::stdout().is_terminal());
    let (sender, mut receiver) = mpsc::channel(32);
    let timeout = args.timeout;
    let fetch = args.fetch;
    let fetch_count = args.fetch_count;
    let query_task = tokio::spawn(async move {
        let mut servers_to_query = selected;
        if fetch {
            let _ = sender.send(query::QueryEvent::Discovering).await;
            match servers::fetch_public_dns(fetch_count).await {
                Ok(discovered) => {
                    servers_to_query =
                        servers::merge_servers(servers_to_query, discovered, fetch_count);
                }
                Err(error) => {
                    let _ = sender
                        .send(query::QueryEvent::DiscoveryWarning(format!("{error:#}")))
                        .await;
                }
            }
        }
        query::run_queries(domain, record_type, servers_to_query, timeout, sender).await
    });

    let results = match mode {
        OutputMode::Interactive => {
            tui::run(
                &args.domain,
                record_type,
                expected_rows,
                color_enabled,
                &mut receiver,
            )
            .await
        }
        OutputMode::Json | OutputMode::Simple => Ok(output::collect_results(&mut receiver).await),
    };
    receiver.close();
    query_task.await.context("DNS query task panicked")??;
    let results = results?;

    let summary = query::summarize(&results);
    match mode {
        OutputMode::Json => {
            println!(
                "{}",
                output::render_json(
                    &args.domain,
                    record_type,
                    OffsetDateTime::now_utc(),
                    &results,
                    &summary
                )?
            );
        }
        OutputMode::Simple => {
            print!(
                "{}",
                output::render_table(&args.domain, record_type, &results, &summary)
            );
        }
        OutputMode::Interactive => {}
    }
    Ok(())
}
