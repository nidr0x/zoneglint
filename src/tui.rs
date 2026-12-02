use std::io::{self, Stdout, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::force_color_output;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use hickory_resolver::proto::rr::Name;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc;

use crate::cli::SortBy;
use crate::query::{self, PropagationSummary, QueryEvent, RecordType, ServerResult};
use crate::servers::{self, DnsServer, FetchOptions};

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub struct TuiConfig {
    pub domain_label: String,
    pub domain: Name,
    pub record_type: RecordType,
    pub base_servers: Vec<DnsServer>,
    pub fetch_options: Option<FetchOptions>,
    pub timeout: Duration,
    pub watch: Option<Duration>,
    pub until_propagated: bool,
    pub expected: Vec<String>,
    pub sort: SortBy,
    pub color_enabled: bool,
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn new(expected_rows: usize) -> Result<Self> {
        let term_height = crossterm::terminal::size()
            .context("could not read terminal size")?
            .1;
        let height = compute_viewport_height(expected_rows, term_height);
        enable_raw_mode().context("could not enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(stdout, crossterm::cursor::Hide) {
            let _ = disable_raw_mode();
            let _ = execute!(stdout, crossterm::cursor::Show);
            return Err(error).context("could not set up terminal display");
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::with_options(
            backend,
            TerminalOptions {
                viewport: Viewport::Inline(height),
            },
        ) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(error) => {
                let _ = disable_raw_mode();
                let mut stdout = io::stdout();
                let _ = execute!(stdout, crossterm::cursor::Show);
                Err(error).context("could not initialize terminal renderer")
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), crossterm::cursor::Show);
        let _ = self.terminal.show_cursor();
        let _ = self.terminal.backend_mut().write_all(b"\n");
        let _ = self.terminal.backend_mut().flush();
    }
}

pub fn compute_viewport_height(expected_rows: usize, term_height: u16) -> u16 {
    let desired = 3usize + 3 + expected_rows + 5;
    let max_usable = usize::from(term_height.saturating_sub(1)).max(1);
    let min_usable = 12usize.min(max_usable);
    desired.clamp(min_usable, max_usable) as u16
}

#[derive(Clone)]
enum RowEntry {
    Pending(DnsServer),
    Refreshing(ServerResult),
    Completed(ServerResult),
}

impl RowEntry {
    fn as_completed(&self) -> Option<&ServerResult> {
        match self {
            Self::Completed(result) => Some(result),
            Self::Pending(_) | Self::Refreshing(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Theme {
    color_enabled: bool,
}

impl Theme {
    fn fg(self, color: Color) -> Style {
        if self.color_enabled {
            Style::default().fg(color)
        } else {
            Style::default()
        }
    }

    fn fg_bold(self, color: Color) -> Style {
        if self.color_enabled {
            Style::default().fg(color).add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }
}

pub async fn run(config: TuiConfig) -> Result<Vec<ServerResult>> {
    if config.color_enabled {
        force_color_output(true);
    }
    let theme = Theme {
        color_enabled: config.color_enabled,
    };
    let expected_rows = config.base_servers.len()
        + config
            .fetch_options
            .as_ref()
            .map_or(0, |opts| opts.max_count.min(500));

    let mut terminal = TerminalGuard::new(expected_rows)?;
    let mut active_servers = config.base_servers.clone();
    let mut fetch_options = config.fetch_options.clone();
    let mut discovery_warning: Option<String> = None;
    let mut round = 0usize;
    let mut entries: Vec<RowEntry> = Vec::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(50));
    let mut animation_frame = 0u64;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut interrupted = false;
    let mut last_total = 0usize;

    loop {
        round += 1;
        let (sender, mut receiver) = mpsc::channel(32);
        let domain = config.domain.clone();
        let record_type = config.record_type;
        let timeout = config.timeout;
        let servers_for_round = active_servers.clone();
        let round_fetch = fetch_options.take();

        let query_task = tokio::spawn(async move {
            let mut list = servers_for_round;
            if let Some(opts) = round_fetch {
                let _ = sender.send(QueryEvent::Discovering).await;
                match servers::fetch_public_dns(&opts).await {
                    Ok(discovered) => {
                        list = servers::merge_servers(list, discovered, opts.max_count);
                    }
                    Err(error) => {
                        let _ = sender
                            .send(QueryEvent::DiscoveryWarning(format!("{error:#}")))
                            .await;
                    }
                }
            }
            if list.is_empty() {
                anyhow::bail!("no DNS resolvers selected");
            }
            query::run_queries(domain, record_type, list, timeout, sender).await
        });

        let mut total = 0usize;
        let mut completed_count = 0usize;
        let mut discovering = false;
        let started_at = Instant::now();
        let mut progress = 0.0_f64;
        let mut progress_velocity = 0.0_f64;

        loop {
            let mut completed_results: Vec<ServerResult> = entries
                .iter()
                .filter_map(|entry| entry.as_completed().cloned())
                .collect();
            query::apply_expectations(&mut completed_results, config.record_type, &config.expected);
            let summary = query::summarize_with_expectation(&completed_results, &config.expected);

            let display_entries =
                ordered_entries(&entries, config.sort, summary.consensus.as_deref());
            draw_frame(
                &mut terminal,
                DrawState {
                    domain: &config.domain_label,
                    record_type: config.record_type,
                    round: config.watch.map(|_| round),
                    next_refresh_in: None,
                    entries: &display_entries,
                    completed_count,
                    total,
                    discovering,
                    discovery_warning: discovery_warning.as_deref(),
                    summary: &summary,
                    elapsed: started_at.elapsed(),
                    progress,
                    animation_frame,
                    theme,
                },
            )?;

            if total > 0 && completed_count == total {
                break;
            }

            tokio::select! {
                _ = &mut ctrl_c => {
                    interrupted = true;
                    break;
                }
                _ = ticker.tick() => {
                    animation_frame = animation_frame.wrapping_add(1);
                    let target = if total == 0 {
                        0.0
                    } else {
                        completed_count as f64 / total as f64
                    };
                    spring_step(&mut progress, &mut progress_velocity, target);
                    if poll_quit_key()? {
                        interrupted = true;
                        break;
                    }
                }
                event = receiver.recv() => match event {
                    Some(QueryEvent::Discovering) => {
                        discovering = true;
                    }
                    Some(QueryEvent::DiscoveryWarning(warning)) => {
                        discovery_warning = Some(warning);
                    }
                    Some(QueryEvent::Started { servers }) => {
                        discovering = false;
                        total = servers.len();
                        last_total = total;
                        active_servers = servers.clone();
                        if entries.len() == total {
                            entries = entries
                                .into_iter()
                                .zip(servers)
                                .map(|(prev, srv)| match prev {
                                    RowEntry::Completed(res) | RowEntry::Refreshing(res) => {
                                        RowEntry::Refreshing(res)
                                    }
                                    RowEntry::Pending(_) => RowEntry::Pending(srv),
                                })
                                .collect();
                        } else {
                            entries = servers.into_iter().map(RowEntry::Pending).collect();
                        }
                    }
                    Some(QueryEvent::Completed(mut result)) => {
                        if !config.expected.is_empty() {
                            result.matched_expectation = Some(query::evaluate_expectation(
                                &result,
                                config.record_type,
                                &config.expected,
                            ));
                        }
                        let idx = result.catalog_index;
                        if idx < entries.len() {
                            entries[idx] = RowEntry::Completed(result);
                        } else {
                            entries.push(RowEntry::Completed(result));
                        }
                        completed_count += 1;
                        if total > 0 && completed_count == total {
                            progress = 1.0;
                            progress_velocity = 0.0;
                        }
                    }
                    None => break,
                }
            }
        }

        receiver.close();
        if interrupted {
            query_task.abort();
            break;
        }
        query_task.await.context("DNS query task panicked")??;

        let mut round_results: Vec<ServerResult> = entries
            .iter()
            .filter_map(|entry| entry.as_completed().cloned())
            .collect();
        query::apply_expectations(&mut round_results, config.record_type, &config.expected);
        let round_summary = query::summarize_with_expectation(&round_results, &config.expected);
        query::sort_results(
            &mut round_results,
            config.sort,
            round_summary.consensus.as_deref(),
        );

        let Some(interval) = config.watch else {
            break;
        };
        if config.until_propagated
            && query_converged(&round_results, &round_summary, !config.expected.is_empty())
        {
            break;
        }

        let wait_until = Instant::now() + interval;
        let display_entries =
            ordered_entries(&entries, config.sort, round_summary.consensus.as_deref());
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            draw_frame(
                &mut terminal,
                DrawState {
                    domain: &config.domain_label,
                    record_type: config.record_type,
                    round: Some(round),
                    next_refresh_in: Some(remaining),
                    entries: &display_entries,
                    completed_count,
                    total,
                    discovering: false,
                    discovery_warning: discovery_warning.as_deref(),
                    summary: &round_summary,
                    elapsed: started_at.elapsed(),
                    progress: 1.0,
                    animation_frame,
                    theme,
                },
            )?;
            if remaining.is_zero() {
                break;
            }
            tokio::select! {
                _ = &mut ctrl_c => {
                    interrupted = true;
                    break;
                }
                _ = ticker.tick() => {
                    animation_frame = animation_frame.wrapping_add(1);
                    if poll_quit_key()? {
                        interrupted = true;
                        break;
                    }
                }
            }
        }
        if interrupted {
            break;
        }
    }

    let mut results: Vec<ServerResult> = entries
        .into_iter()
        .filter_map(|entry| match entry {
            RowEntry::Completed(result) | RowEntry::Refreshing(result) => Some(result),
            RowEntry::Pending(_) => None,
        })
        .collect();
    query::apply_expectations(&mut results, config.record_type, &config.expected);
    let summary = query::summarize_with_expectation(&results, &config.expected);
    query::sort_results(&mut results, config.sort, summary.consensus.as_deref());

    if interrupted {
        drop(terminal);
        println!(
            "Stopped after {} of {} resolver responses.",
            results.len(),
            last_total
        );
    }
    Ok(results)
}

pub fn query_converged(
    results: &[ServerResult],
    summary: &PropagationSummary,
    has_expect: bool,
) -> bool {
    if summary.total == 0 || results.iter().any(|r| r.error.is_some()) {
        return false;
    }
    if has_expect {
        summary.expected_matches == Some(summary.total)
    } else {
        summary.propagated == summary.total
    }
}

fn poll_quit_key() -> Result<bool> {
    if event::poll(Duration::ZERO).context("could not poll terminal input")?
        && let Event::Key(key) = event::read().context("could not read terminal input")?
    {
        let is_ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        let is_quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc);
        return Ok(is_ctrl_c || is_quit);
    }
    Ok(false)
}

fn ordered_entries(entries: &[RowEntry], sort: SortBy, consensus: Option<&str>) -> Vec<RowEntry> {
    let mut ordered = entries.to_vec();
    if sort == SortBy::Catalog {
        return ordered;
    }
    ordered.sort_by(|a, b| {
        let a_res = match a {
            RowEntry::Completed(r) | RowEntry::Refreshing(r) => Some(r),
            RowEntry::Pending(_) => None,
        };
        let b_res = match b {
            RowEntry::Completed(r) | RowEntry::Refreshing(r) => Some(r),
            RowEntry::Pending(_) => None,
        };
        match (a_res, b_res) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(ra), Some(rb)) => {
                let mut pair = [ra.clone(), rb.clone()];
                query::sort_results(&mut pair, sort, consensus);
                if pair[0].catalog_index == ra.catalog_index {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                }
            }
        }
    });
    ordered
}

struct DrawState<'a> {
    domain: &'a str,
    record_type: RecordType,
    round: Option<usize>,
    next_refresh_in: Option<Duration>,
    entries: &'a [RowEntry],
    completed_count: usize,
    total: usize,
    discovering: bool,
    discovery_warning: Option<&'a str>,
    summary: &'a PropagationSummary,
    elapsed: Duration,
    progress: f64,
    animation_frame: u64,
    theme: Theme,
}

fn draw_frame(terminal: &mut TerminalGuard, state: DrawState<'_>) -> Result<()> {
    let theme = state.theme;
    terminal.terminal.draw(|frame| {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(4),
                Constraint::Length(5),
            ])
            .split(area);

        let mut title_spans = vec![
            Span::styled(state.domain.to_owned(), theme.fg_bold(Color::LightCyan)),
            Span::styled(
                format!("  ·  {}  ·  ", state.record_type.as_str()),
                theme.fg(Color::DarkGray),
            ),
            Span::styled(
                format!("{}/{} responders", state.completed_count, state.total),
                theme.fg(Color::White),
            ),
        ];
        if let Some(round) = state.round {
            title_spans.push(Span::styled(
                format!("  ·  ROUND #{round}"),
                theme.fg_bold(Color::LightMagenta),
            ));
        }
        if let Some(remaining) = state.next_refresh_in {
            title_spans.push(Span::styled(
                format!("  ·  next in {:.1}s", remaining.as_secs_f64()),
                theme.fg(Color::DarkGray),
            ));
        }

        let title = Paragraph::new(Line::from(title_spans)).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme.fg(Color::Cyan))
                .title(" ZONEGLINT "),
        );
        frame.render_widget(title, chunks[0]);

        let detail_width = usize::from(chunks[1].width.saturating_sub(88)).max(20);
        let spinner = SPINNER_FRAMES[state.animation_frame as usize % SPINNER_FRAMES.len()];

        let rows: Vec<Row> = state
            .entries
            .iter()
            .map(|entry| match entry {
                RowEntry::Pending(server) => Row::new(vec![
                    Cell::from(spinner).style(theme.fg(Color::LightCyan)),
                    Cell::from(server.name.clone()).style(theme.fg(Color::Gray)),
                    Cell::from(format_ip(server)).style(theme.fg(Color::DarkGray)),
                    Cell::from(server.location.as_deref().unwrap_or("—"))
                        .style(theme.fg(Color::DarkGray)),
                    Cell::from("querying...").style(theme.fg(Color::DarkGray)),
                    Cell::from(Line::from("—").alignment(Alignment::Right))
                        .style(theme.fg(Color::DarkGray)),
                    Cell::from(Line::from("—").alignment(Alignment::Right))
                        .style(theme.fg(Color::DarkGray)),
                ]),
                RowEntry::Refreshing(result) => {
                    let detail = format_cell_detail(result, detail_width);
                    Row::new(vec![
                        Cell::from(spinner).style(theme.fg(Color::DarkGray)),
                        Cell::from(result.server.name.clone()).style(theme.fg(Color::DarkGray)),
                        Cell::from(format_ip(&result.server)).style(theme.fg(Color::DarkGray)),
                        Cell::from(result.server.location.as_deref().unwrap_or("—"))
                            .style(theme.fg(Color::DarkGray)),
                        Cell::from(detail).style(theme.fg(Color::DarkGray)),
                        Cell::from(
                            Line::from(
                                result
                                    .ttl
                                    .map_or_else(|| "—".to_owned(), |s| format!("{s}s")),
                            )
                            .alignment(Alignment::Right),
                        )
                        .style(theme.fg(Color::DarkGray)),
                        Cell::from(
                            Line::from(format!("{} ms", result.latency_ms))
                                .alignment(Alignment::Right),
                        )
                        .style(theme.fg(Color::DarkGray)),
                    ])
                }
                RowEntry::Completed(result) => {
                    let agreed = if let Some(matched) = result.matched_expectation {
                        matched
                    } else {
                        query::outcome_label(result)
                            .zip(state.summary.consensus.as_deref())
                            .is_some_and(|(label, consensus)| label == consensus)
                    };
                    let (badge, answer_style) = if result.error.is_some() {
                        ("✗", theme.fg(Color::LightRed))
                    } else if agreed {
                        ("✓", theme.fg(Color::LightGreen))
                    } else {
                        ("≠", theme.fg(Color::LightYellow))
                    };
                    let detail = format_cell_detail(result, detail_width);
                    let ttl_text = result
                        .ttl
                        .map_or_else(|| "—".to_owned(), |seconds| format!("{seconds}s"));
                    let latency_style = latency_bucket_style(result.latency_ms, theme);

                    Row::new(vec![
                        Cell::from(badge).style(answer_style),
                        Cell::from(result.server.name.clone()).style(theme.fg(Color::White)),
                        Cell::from(format_ip(&result.server)).style(theme.fg(Color::Gray)),
                        Cell::from(result.server.location.as_deref().unwrap_or("—"))
                            .style(theme.fg(Color::DarkGray)),
                        Cell::from(detail).style(answer_style),
                        Cell::from(Line::from(ttl_text).alignment(Alignment::Right))
                            .style(theme.fg(Color::Gray)),
                        Cell::from(
                            Line::from(format!("{} ms", result.latency_ms))
                                .alignment(Alignment::Right),
                        )
                        .style(latency_style),
                    ])
                }
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(2),
                Constraint::Length(28),
                Constraint::Length(16),
                Constraint::Length(13),
                Constraint::Min(24),
                Constraint::Length(7),
                Constraint::Length(9),
            ],
        )
        .header(
            Row::new([
                Cell::from("ST"),
                Cell::from("RESOLVER"),
                Cell::from("IP ADDRESS"),
                Cell::from("LOCATION"),
                Cell::from("ANSWER / ERROR"),
                Cell::from(Line::from("TTL").alignment(Alignment::Right)),
                Cell::from(Line::from("LATENCY").alignment(Alignment::Right)),
            ])
            .style(theme.fg_bold(Color::LightCyan)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme.fg(Color::DarkGray))
                .title(" RESOLVER RESULTS "),
        );
        frame.render_widget(table, chunks[1]);

        let status = if state.discovering && state.total == 0 {
            "DISCOVERING"
        } else if state.total == 0 {
            "STARTING"
        } else if state.next_refresh_in.is_some() {
            "WATCHING"
        } else if state.completed_count == state.total {
            "COMPLETE"
        } else {
            "QUERYING"
        };

        let summary_line = build_summary_line(
            status,
            state.completed_count,
            state.total,
            state.summary,
            state.discovery_warning,
            theme,
        );
        let stats_line = stats_line(state.entries, state.summary, state.elapsed, theme);

        let footer_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(theme.fg(Color::Cyan));
        let footer_inner = footer_block.inner(chunks[2]);
        frame.render_widget(footer_block, chunks[2]);

        let footer_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(footer_inner);

        frame.render_widget(Paragraph::new(Text::from(summary_line)), footer_rows[0]);
        frame.render_widget(Paragraph::new(Text::from(stats_line)), footer_rows[1]);

        let suffix_text = if state.completed_count == state.total && state.total > 0 {
            format!("  {}/{}  100%  ready", state.completed_count, state.total)
        } else {
            format!(
                "  {}/{}  {:>3.0}%  {spinner}",
                state.completed_count,
                state.total,
                state.progress.clamp(0.0, 1.0) * 100.0
            )
        };
        let suffix_len = suffix_text
            .chars()
            .count()
            .min(usize::from(footer_rows[2].width)) as u16;
        let bar_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Fill(1), Constraint::Length(suffix_len)])
            .split(footer_rows[2]);

        let bar_spans = progress_bar(
            state.progress,
            usize::from(bar_chunks[0].width),
            state.animation_frame,
            theme,
        );
        frame.render_widget(Paragraph::new(Line::from(bar_spans)), bar_chunks[0]);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                suffix_text,
                if state.completed_count == state.total && state.total > 0 {
                    theme.fg(Color::LightGreen)
                } else {
                    theme.fg(Color::White)
                },
            ))),
            bar_chunks[1],
        );
    })?;
    Ok(())
}

fn format_ip(server: &DnsServer) -> String {
    if server.port == 53 {
        server.ip.to_string()
    } else {
        format!("{}:{}", server.ip, server.port)
    }
}

fn latency_bucket_style(latency_ms: u64, theme: Theme) -> Style {
    if latency_ms < 50 {
        theme.fg(Color::LightGreen)
    } else if latency_ms < 150 {
        theme.fg(Color::LightYellow)
    } else {
        theme.fg(Color::LightRed)
    }
}

fn format_cell_detail(result: &ServerResult, max_width: usize) -> String {
    let raw = if let Some(error) = &result.error {
        format!("ERROR: {error}")
    } else if result.records.is_empty() {
        format!(
            "{} (no records)",
            result.response_code.as_deref().unwrap_or("pending")
        )
    } else {
        let mut text = format!(
            "{}: {}",
            result.response_code.as_deref().unwrap_or(""),
            result.records.join(", ")
        );
        if !result.cname_chain.is_empty() {
            text.push_str(&format!(" (via {})", result.cname_chain.join(" -> ")));
        }
        text
    };

    let char_count = raw.chars().count();
    if char_count <= max_width || max_width < 6 {
        return raw;
    }

    let extra = if result.records.len() > 1 {
        format!(" (+{})", result.records.len() - 1)
    } else {
        String::new()
    };
    let reserve = 1 + extra.chars().count();
    let keep = max_width.saturating_sub(reserve);
    let truncated: String = raw.chars().take(keep).collect();
    format!("{truncated}…{extra}")
}

fn build_summary_line(
    status: &str,
    completed: usize,
    total: usize,
    summary: &PropagationSummary,
    warning: Option<&str>,
    theme: Theme,
) -> Line<'static> {
    let mut spans = vec![
        Span::styled(status.to_owned(), theme.fg_bold(Color::LightCyan)),
        Span::styled(
            format!("  {completed}/{total} resolvers"),
            theme.fg(Color::White),
        ),
    ];

    if summary.total == 0 {
        spans.push(Span::styled(
            "  ·  waiting for answers",
            theme.fg(Color::DarkGray),
        ));
    } else if let (Some(expected), Some(matches)) = (&summary.expected, summary.expected_matches) {
        let color = if matches == summary.total {
            Color::LightGreen
        } else {
            Color::LightYellow
        };
        spans.push(Span::styled(
            format!(
                "  ·  expected {}/{} ({})",
                matches,
                summary.total,
                expected.join(", ")
            ),
            theme.fg(color),
        ));
    } else {
        spans.push(Span::styled(
            format!(
                "  ·  agreement {}/{} ({:.1}%)",
                summary.propagated, summary.total, summary.percentage
            ),
            theme.fg(Color::LightYellow),
        ));
        if let Some(consensus) = &summary.consensus {
            spans.push(Span::styled(
                format!("  ·  {consensus}"),
                theme.fg(Color::LightGreen),
            ));
        } else if !summary.groups.is_empty() {
            let preview: Vec<String> = summary
                .groups
                .iter()
                .take(2)
                .map(|g| format!("{}× {}", g.count, g.outcome))
                .collect();
            spans.push(Span::styled(
                format!("  ·  split: {}", preview.join(" | ")),
                theme.fg(Color::LightYellow),
            ));
        }
    }

    if let Some(warn) = warning {
        spans.push(Span::styled(
            format!("  ·  warn: {warn}"),
            theme.fg(Color::LightRed),
        ));
    }
    Line::from(spans)
}

fn stats_line(
    entries: &[RowEntry],
    summary: &PropagationSummary,
    elapsed: Duration,
    theme: Theme,
) -> Line<'static> {
    let errors = entries
        .iter()
        .filter_map(|e| e.as_completed())
        .filter(|r| r.error.is_some())
        .count();
    let latency =
        |value: Option<u64>| value.map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
    Line::from(vec![
        Span::styled("ELAPSED ", theme.fg(Color::DarkGray)),
        Span::styled(
            format!("{:.1}s", elapsed.as_secs_f64()),
            theme.fg(Color::White),
        ),
        Span::styled("  ·  FAST ", theme.fg(Color::DarkGray)),
        Span::styled(latency(summary.latency.min_ms), theme.fg(Color::LightGreen)),
        Span::styled("  ·  P50 ", theme.fg(Color::DarkGray)),
        Span::styled(latency(summary.latency.p50_ms), theme.fg(Color::LightCyan)),
        Span::styled("  ·  AVG ", theme.fg(Color::DarkGray)),
        Span::styled(latency(summary.latency.avg_ms), theme.fg(Color::Cyan)),
        Span::styled("  ·  P95 ", theme.fg(Color::DarkGray)),
        Span::styled(
            latency(summary.latency.p95_ms),
            theme.fg(Color::LightYellow),
        ),
        Span::styled("  ·  SLOW ", theme.fg(Color::DarkGray)),
        Span::styled(
            latency(summary.latency.max_ms),
            theme.fg(Color::LightYellow),
        ),
        Span::styled("  ·  ERRORS ", theme.fg(Color::DarkGray)),
        Span::styled(errors.to_string(), theme.fg(Color::LightRed)),
        Span::styled("  ·  [q/Esc] quit", theme.fg(Color::DarkGray)),
    ])
}

fn spring_step(position: &mut f64, velocity: &mut f64, target: f64) {
    const DELTA_SECONDS: f64 = 0.05;
    const STIFFNESS: f64 = 36.0;
    const DAMPING: f64 = 12.0;
    let acceleration = STIFFNESS * (target - *position) - DAMPING * *velocity;
    *velocity += acceleration * DELTA_SECONDS;
    *position = (*position + *velocity * DELTA_SECONDS).clamp(0.0, 1.0);
}

fn progress_bar(progress: f64, width: usize, frame: u64, theme: Theme) -> Vec<Span<'static>> {
    if width == 0 {
        return Vec::new();
    }
    let filled = (progress.clamp(0.0, 1.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let remaining = width - filled;
    let pulse_width = remaining.min(4);
    let travel = remaining - pulse_width;
    let period = travel.saturating_mul(2);
    let phase = frame as usize % period.saturating_add(1);
    let pulse_start = if phase <= travel {
        phase
    } else {
        period - phase
    };

    vec![
        Span::styled("█".repeat(filled), theme.fg(Color::LightGreen)),
        Span::styled("░".repeat(pulse_start), theme.fg(Color::DarkGray)),
        Span::styled("█".repeat(pulse_width), theme.fg(Color::LightCyan)),
        Span::styled(
            "░".repeat(remaining - pulse_start - pulse_width),
            theme.fg(Color::DarkGray),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn viewport_height_adapts_to_rows_and_terminal() {
        assert_eq!(compute_viewport_height(14, 50), 25);
        assert_eq!(compute_viewport_height(50, 40), 39);
        assert_eq!(compute_viewport_height(1, 30), 12);
        assert_eq!(compute_viewport_height(10, 8), 7);
    }

    #[test]
    fn progress_bar_fills_exact_width() {
        let theme = Theme {
            color_enabled: false,
        };
        let spans = progress_bar(0.5, 20, 3, theme);
        let rendered_chars: usize = spans.iter().map(|s| s.content.chars().count()).sum();
        assert_eq!(rendered_chars, 20);
        assert!(progress_bar(0.5, 0, 0, theme).is_empty());
    }

    #[test]
    fn format_cell_detail_truncates_multi_record_cleanly() {
        let result = ServerResult {
            catalog_index: 0,
            server: DnsServer {
                id: "cf".to_owned(),
                name: "Cloudflare".to_owned(),
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 53,
                location: None,
            },
            records: vec![
                "1.1.1.1".to_owned(),
                "2.2.2.2".to_owned(),
                "3.3.3.3".to_owned(),
            ],
            ttl: Some(300),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            latency_ms: 10,
            error: None,
            matched_expectation: None,
        };
        let formatted = format_cell_detail(&result, 24);
        assert!(formatted.chars().count() <= 24);
        assert!(formatted.ends_with("(+2)"));
    }

    #[test]
    fn query_converged_checks_consensus_and_expectations() {
        let ok = ServerResult {
            catalog_index: 0,
            server: DnsServer {
                id: "cf".to_owned(),
                name: "Cloudflare".to_owned(),
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 53,
                location: None,
            },
            records: vec!["1.1.1.1".to_owned()],
            ttl: Some(60),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            latency_ms: 10,
            error: None,
            matched_expectation: Some(false),
        };
        let summary =
            query::summarize_with_expectation(std::slice::from_ref(&ok), &["2.2.2.2".to_owned()]);
        assert!(!query_converged(&[ok], &summary, true));
    }
}
