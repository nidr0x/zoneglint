use std::io::{self, Stdout, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::force_color_output;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc;

use crate::query::{self, PropagationSummary, QueryEvent, RecordType, ServerResult};
use crate::servers::DnsServer;

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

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
    Completed(ServerResult),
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

pub async fn run(
    domain: &str,
    record_type: RecordType,
    expected_rows: usize,
    color_enabled: bool,
    events: &mut mpsc::Receiver<QueryEvent>,
) -> Result<Vec<ServerResult>> {
    if color_enabled {
        force_color_output(true);
    }
    let theme = Theme { color_enabled };
    let mut terminal = TerminalGuard::new(expected_rows)?;
    let mut entries: Vec<RowEntry> = Vec::new();
    let mut total = 0usize;
    let mut completed_count = 0usize;
    let mut discovering = false;
    let mut discovery_warning: Option<String> = None;
    let mut ticker = tokio::time::interval(Duration::from_millis(50));
    let mut animation_frame = 0u64;
    let started_at = Instant::now();
    let mut stats = QueryStats::default();
    let mut progress = 0.0_f64;
    let mut progress_velocity = 0.0_f64;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut interrupted = false;

    loop {
        let completed_results: Vec<ServerResult> = entries
            .iter()
            .filter_map(|entry| match entry {
                RowEntry::Completed(result) => Some(result.clone()),
                RowEntry::Pending(_) => None,
            })
            .collect();
        let summary = query::summarize(&completed_results);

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

            let title = Paragraph::new(Line::from(vec![
                Span::styled(domain.to_owned(), theme.fg_bold(Color::LightCyan)),
                Span::styled(
                    format!("  ·  {}  ·  ", record_type.as_str()),
                    theme.fg(Color::DarkGray),
                ),
                Span::styled(
                    format!("{completed_count}/{total} responders"),
                    theme.fg(Color::White),
                ),
            ]))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(theme.fg(Color::Cyan))
                    .title(" ZONEGLINT "),
            );
            frame.render_widget(title, chunks[0]);

            // Inner table width minus fixed columns + column spacing
            let detail_width = usize::from(chunks[1].width.saturating_sub(88)).max(20);
            let spinner = SPINNER_FRAMES[animation_frame as usize % SPINNER_FRAMES.len()];

            let rows: Vec<Row> = entries
                .iter()
                .map(|entry| match entry {
                    RowEntry::Pending(server) => Row::new(vec![
                        Cell::from(spinner).style(theme.fg(Color::LightCyan)),
                        Cell::from(server.name.clone()).style(theme.fg(Color::Gray)),
                        Cell::from(server.ip.to_string()).style(theme.fg(Color::DarkGray)),
                        Cell::from(server.location.as_deref().unwrap_or("—"))
                            .style(theme.fg(Color::DarkGray)),
                        Cell::from("querying...").style(theme.fg(Color::DarkGray)),
                        Cell::from(Line::from("—").alignment(Alignment::Right))
                            .style(theme.fg(Color::DarkGray)),
                        Cell::from(Line::from("—").alignment(Alignment::Right))
                            .style(theme.fg(Color::DarkGray)),
                    ]),
                    RowEntry::Completed(result) => {
                        let agreed = query::outcome_label(result)
                            .zip(summary.consensus.as_deref())
                            .is_some_and(|(label, consensus)| label == consensus);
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
                            Cell::from(result.server.ip.to_string()).style(theme.fg(Color::Gray)),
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

            let status = if discovering && total == 0 {
                "DISCOVERING"
            } else if total == 0 {
                "STARTING"
            } else if completed_count == total {
                "COMPLETE"
            } else {
                "QUERYING"
            };

            let summary_line = build_summary_line(
                status,
                completed_count,
                total,
                &summary,
                discovery_warning.as_deref(),
                theme,
            );
            let stats_line = stats.line(started_at.elapsed(), theme);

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

            let suffix_text = if completed_count == total && total > 0 {
                format!("  {completed_count}/{total}  100%  ready")
            } else {
                format!(
                    "  {completed_count}/{total}  {:>3.0}%  {spinner}",
                    progress.clamp(0.0, 1.0) * 100.0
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
                progress,
                usize::from(bar_chunks[0].width),
                animation_frame,
                theme,
            );
            frame.render_widget(Paragraph::new(Line::from(bar_spans)), bar_chunks[0]);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    suffix_text,
                    if completed_count == total && total > 0 {
                        theme.fg(Color::LightGreen)
                    } else {
                        theme.fg(Color::White)
                    },
                ))),
                bar_chunks[1],
            );
        })?;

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
                if event::poll(Duration::ZERO).context("could not poll terminal input")?
                    && let Event::Key(key) = event::read().context("could not read terminal input")?
                {
                    let is_ctrl_c = key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL);
                    let is_quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc);
                    if is_ctrl_c || is_quit {
                        interrupted = true;
                        break;
                    }
                }
            }
            event = events.recv() => match event {
                Some(QueryEvent::Discovering) => {
                    discovering = true;
                }
                Some(QueryEvent::DiscoveryWarning(warning)) => {
                    discovery_warning = Some(warning);
                }
                Some(QueryEvent::Started { servers }) => {
                    discovering = false;
                    total = servers.len();
                    entries = servers.into_iter().map(RowEntry::Pending).collect();
                }
                Some(QueryEvent::Completed(result)) => {
                    stats.observe(&result);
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

    let mut results: Vec<ServerResult> = entries
        .into_iter()
        .filter_map(|entry| match entry {
            RowEntry::Completed(result) => Some(result),
            RowEntry::Pending(_) => None,
        })
        .collect();
    results.sort_by_key(|result| result.catalog_index);

    if interrupted {
        drop(terminal);
        println!(
            "Stopped after {} of {} resolver responses.",
            results.len(),
            total
        );
    }
    Ok(results)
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

#[derive(Default)]
struct QueryStats {
    successful: usize,
    errors: usize,
    total_latency_ms: u128,
    fastest_ms: Option<u64>,
    slowest_ms: Option<u64>,
}

impl QueryStats {
    fn observe(&mut self, result: &ServerResult) {
        if result.error.is_some() {
            self.errors += 1;
            return;
        }

        self.successful += 1;
        self.total_latency_ms += u128::from(result.latency_ms);
        self.fastest_ms = Some(
            self.fastest_ms
                .map_or(result.latency_ms, |fastest| fastest.min(result.latency_ms)),
        );
        self.slowest_ms = Some(
            self.slowest_ms
                .map_or(result.latency_ms, |slowest| slowest.max(result.latency_ms)),
        );
    }

    fn line(&self, elapsed: Duration, theme: Theme) -> Line<'static> {
        let average = if self.successful == 0 {
            "—".to_owned()
        } else {
            format!("{} ms", self.total_latency_ms / self.successful as u128)
        };
        let latency =
            |value: Option<u64>| value.map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
        Line::from(vec![
            Span::styled("ELAPSED ", theme.fg(Color::DarkGray)),
            Span::styled(
                format!("{:.1}s", elapsed.as_secs_f64()),
                theme.fg(Color::White),
            ),
            Span::styled("  ·  FAST ", theme.fg(Color::DarkGray)),
            Span::styled(latency(self.fastest_ms), theme.fg(Color::LightGreen)),
            Span::styled("  ·  AVG ", theme.fg(Color::DarkGray)),
            Span::styled(average, theme.fg(Color::LightCyan)),
            Span::styled("  ·  SLOW ", theme.fg(Color::DarkGray)),
            Span::styled(latency(self.slowest_ms), theme.fg(Color::LightYellow)),
            Span::styled("  ·  ERRORS ", theme.fg(Color::DarkGray)),
            Span::styled(self.errors.to_string(), theme.fg(Color::LightRed)),
            Span::styled("  ·  [q/Esc] quit", theme.fg(Color::DarkGray)),
        ])
    }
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
        };
        let formatted = format_cell_detail(&result, 24);
        assert!(formatted.chars().count() <= 24);
        assert!(formatted.ends_with("(+2)"));
    }

    #[test]
    fn query_stats_tracks_fastest_slowest_and_errors() {
        let mut stats = QueryStats::default();
        let ok = ServerResult {
            catalog_index: 0,
            server: DnsServer {
                id: "cf".to_owned(),
                name: "Cloudflare".to_owned(),
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                location: None,
            },
            records: vec!["1.1.1.1".to_owned()],
            ttl: Some(60),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            latency_ms: 18,
            error: None,
        };
        let err = ServerResult {
            catalog_index: 1,
            error: Some("timeout".to_owned()),
            ..ok.clone()
        };
        stats.observe(&ok);
        stats.observe(&err);
        assert_eq!(stats.successful, 1);
        assert_eq!(stats.errors, 1);
        assert_eq!(stats.fastest_ms, Some(18));
        assert_eq!(stats.slowest_ms, Some(18));
    }
}
