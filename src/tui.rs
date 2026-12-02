use std::io::{self, Stdout, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::force_color_output;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use hickory_resolver::proto::rr::Name;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc;

use crate::cli::{SortBy, Transport};
use crate::query::{self, PropagationSummary, QueryEvent, RecordType, ServerResult};
use crate::servers::{self, DnsServer, FetchOptions};

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub struct TuiConfig {
    pub domain_label: String,
    pub domain: Name,
    pub record_types: Vec<RecordType>,
    pub base_servers: Vec<DnsServer>,
    pub fetch_options: Option<FetchOptions>,
    pub transport: Transport,
    pub authoritative: bool,
    pub include_ipv6: bool,
    pub timeout: Duration,
    pub watch: Option<Duration>,
    pub until_propagated: bool,
    pub expected: Vec<String>,
    pub sort: SortBy,
    pub interactive: bool,
    pub color_enabled: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum FilterMode {
    #[default]
    All,
    Diverging,
    Errors,
}

impl FilterMode {
    fn next(self) -> Self {
        match self {
            Self::All => Self::Diverging,
            Self::Diverging => Self::Errors,
            Self::Errors => Self::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Diverging => "diverging",
            Self::Errors => "errors",
        }
    }
}

fn next_sort(sort: SortBy) -> SortBy {
    match sort {
        SortBy::Catalog => SortBy::Latency,
        SortBy::Latency => SortBy::Status,
        SortBy::Status => SortBy::Location,
        SortBy::Location => SortBy::Server,
        SortBy::Server => SortBy::Catalog,
    }
}

fn sort_label(sort: SortBy) -> &'static str {
    match sort {
        SortBy::Catalog => "catalog",
        SortBy::Latency => "latency",
        SortBy::Status => "status",
        SortBy::Location => "location",
        SortBy::Server => "server",
    }
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    alternate_screen: bool,
}

impl TerminalGuard {
    fn new(expected_rows: usize, alternate_screen: bool) -> Result<Self> {
        let term_height = crossterm::terminal::size()
            .context("could not read terminal size")?
            .1;
        enable_raw_mode().context("could not enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if alternate_screen
            && let Err(error) = execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide)
        {
            let _ = disable_raw_mode();
            let _ = execute!(stdout, LeaveAlternateScreen, crossterm::cursor::Show);
            return Err(error).context("could not enter alternate terminal screen");
        } else if !alternate_screen && let Err(error) = execute!(stdout, crossterm::cursor::Hide) {
            let _ = disable_raw_mode();
            let _ = execute!(stdout, crossterm::cursor::Show);
            return Err(error).context("could not set up terminal display");
        }

        let backend = CrosstermBackend::new(stdout);
        let terminal_result = if alternate_screen {
            Terminal::new(backend)
        } else {
            let height = compute_viewport_height(expected_rows, term_height);
            Terminal::with_options(
                backend,
                TerminalOptions {
                    viewport: Viewport::Inline(height),
                },
            )
        };

        match terminal_result {
            Ok(terminal) => Ok(Self {
                terminal,
                alternate_screen,
            }),
            Err(error) => {
                let _ = disable_raw_mode();
                let mut stdout = io::stdout();
                if alternate_screen {
                    let _ = execute!(stdout, LeaveAlternateScreen, crossterm::cursor::Show);
                } else {
                    let _ = execute!(stdout, crossterm::cursor::Show);
                }
                Err(error).context("could not initialize terminal renderer")
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        if self.alternate_screen {
            let _ = execute!(
                self.terminal.backend_mut(),
                LeaveAlternateScreen,
                crossterm::cursor::Show
            );
        } else {
            let _ = execute!(self.terminal.backend_mut(), crossterm::cursor::Show);
        }
        let _ = self.terminal.show_cursor();
        if !self.alternate_screen {
            let _ = self.terminal.backend_mut().write_all(b"\n");
            let _ = self.terminal.backend_mut().flush();
        }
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

    fn as_result(&self) -> Option<&ServerResult> {
        match self {
            Self::Completed(result) | Self::Refreshing(result) => Some(result),
            Self::Pending(_) => None,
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

enum KeyAction {
    None,
    Quit,
    Rerun,
}

struct ExplorerState {
    table_state: TableState,
    active_tab: usize,
    sort: SortBy,
    filter: FilterMode,
    show_detail: bool,
}

impl ExplorerState {
    fn new(sort: SortBy) -> Self {
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        Self {
            table_state,
            active_tab: 0,
            sort,
            filter: FilterMode::All,
            show_detail: false,
        }
    }

    fn clamp_selection(&mut self, len: usize) {
        if len == 0 {
            self.table_state.select(None);
        } else {
            let current = self.table_state.selected().unwrap_or(0);
            self.table_state.select(Some(current.min(len - 1)));
        }
    }

    fn move_by(&mut self, delta: isize, len: usize) {
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let current = self.table_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, len as isize - 1) as usize;
        self.table_state.select(Some(next));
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
            .map_or(0, |opts| opts.max_count.min(500))
        + if config.authoritative { 2 } else { 0 };

    let mut terminal = TerminalGuard::new(expected_rows, config.interactive)?;
    let mut active_servers = config.base_servers.clone();
    let mut fetch_options = config.fetch_options.clone();
    let mut need_auth = config.authoritative;
    let mut discovery_warning: Option<String> = None;
    let mut round = 0usize;
    let num_tabs = config.record_types.len().max(1);
    let mut tab_entries: Vec<Vec<RowEntry>> = vec![Vec::new(); num_tabs];
    let mut explorer = ExplorerState::new(config.sort);
    let mut ticker = tokio::time::interval(Duration::from_millis(50));
    let mut animation_frame = 0u64;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut interrupted = false;
    let mut last_total = 0usize;

    loop {
        round += 1;
        let (sender, mut receiver) = mpsc::channel(64);
        let domain = config.domain.clone();
        let record_types = config.record_types.clone();
        let timeout = config.timeout;
        let transport = config.transport;
        let include_ipv6 = config.include_ipv6;
        let servers_for_round = active_servers.clone();
        let round_fetch = fetch_options.take();
        let round_auth = need_auth;
        need_auth = false;

        let query_task = tokio::spawn(async move {
            let mut list = servers_for_round;
            if round_auth || round_fetch.is_some() {
                let _ = sender.send(QueryEvent::Discovering).await;
            }
            if round_auth {
                match query::discover_authoritative_servers(&domain, include_ipv6, timeout).await {
                    Ok(auth_servers) => {
                        list = servers::append_unique_servers(auth_servers, list);
                    }
                    Err(error) => {
                        let _ = sender
                            .send(QueryEvent::DiscoveryWarning(format!(
                                "authoritative discovery: {error:#}"
                            )))
                            .await;
                    }
                }
            }
            if let Some(opts) = round_fetch {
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
            let (filtered, skipped) = servers::filter_for_transport(list, transport);
            if skipped > 0 {
                let _ = sender
                    .send(QueryEvent::DiscoveryWarning(format!(
                        "skipped {skipped} resolver(s) without {} metadata",
                        transport.as_str()
                    )))
                    .await;
            }
            if filtered.is_empty() {
                anyhow::bail!("no DNS resolvers support {}", transport.as_str());
            }
            query::run_queries(domain, record_types, filtered, transport, timeout, sender).await
        });

        let mut total_expected = 0usize;
        let mut completed_count = 0usize;
        let mut discovering = false;
        let started_at = Instant::now();
        let mut progress = 0.0_f64;
        let mut progress_velocity = 0.0_f64;

        loop {
            let active_entries = &tab_entries[explorer.active_tab];
            let mut completed_results: Vec<ServerResult> = active_entries
                .iter()
                .filter_map(|entry| entry.as_completed().cloned())
                .collect();
            let active_rtype = config.record_types[explorer.active_tab];
            query::apply_expectations(&mut completed_results, active_rtype, &config.expected);
            let summary = query::summarize_with_expectation(&completed_results, &config.expected);

            let display_entries = visible_entries(
                active_entries,
                explorer.sort,
                explorer.filter,
                summary.consensus.as_deref(),
            );
            explorer.clamp_selection(display_entries.len());

            draw_frame(
                &mut terminal,
                DrawState {
                    domain: &config.domain_label,
                    record_types: &config.record_types,
                    transport: config.transport,
                    authoritative: config.authoritative,
                    round: config.watch.map(|_| round),
                    next_refresh_in: None,
                    entries: &display_entries,
                    completed_count,
                    total: total_expected,
                    discovering,
                    discovery_warning: discovery_warning.as_deref(),
                    summary: &summary,
                    elapsed: started_at.elapsed(),
                    progress,
                    animation_frame,
                    interactive: config.interactive,
                    explorer: &mut explorer,
                    theme,
                },
            )?;

            if total_expected > 0 && completed_count == total_expected {
                break;
            }

            tokio::select! {
                _ = &mut ctrl_c => {
                    interrupted = true;
                    break;
                }
                _ = ticker.tick() => {
                    animation_frame = animation_frame.wrapping_add(1);
                    let target = if total_expected == 0 {
                        0.0
                    } else {
                        completed_count as f64 / total_expected as f64
                    };
                    spring_step(&mut progress, &mut progress_velocity, target);
                    match handle_key_events(config.interactive, &mut explorer, config.record_types.len(), display_entries.len())? {
                        KeyAction::Quit => {
                            interrupted = true;
                            break;
                        }
                        KeyAction::Rerun | KeyAction::None => {}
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
                        let total_per_tab = servers.len();
                        total_expected = total_per_tab * config.record_types.len();
                        last_total = total_expected;
                        active_servers = servers.clone();
                        for tab in &mut tab_entries {
                            if tab.len() == total_per_tab {
                                *tab = tab
                                    .drain(..)
                                    .zip(servers.iter().cloned())
                                    .map(|(prev, srv)| match prev {
                                        RowEntry::Completed(res) | RowEntry::Refreshing(res) => {
                                            RowEntry::Refreshing(res)
                                        }
                                        RowEntry::Pending(_) => RowEntry::Pending(srv),
                                    })
                                    .collect();
                            } else {
                                *tab = servers.iter().cloned().map(RowEntry::Pending).collect();
                            }
                        }
                    }
                    Some(QueryEvent::Completed(boxed_result)) => {
                        let mut result = *boxed_result;
                        if !config.expected.is_empty() {
                            result.matched_expectation = Some(query::evaluate_expectation(
                                &result,
                                result.record_type,
                                &config.expected,
                            ));
                        }
                        let tab_idx = config
                            .record_types
                            .iter()
                            .position(|&rt| rt == result.record_type)
                            .unwrap_or(0);
                        let idx = result.catalog_index;
                        let entries = &mut tab_entries[tab_idx];
                        if idx < entries.len() {
                            entries[idx] = RowEntry::Completed(result);
                        } else {
                            entries.push(RowEntry::Completed(result));
                        }
                        completed_count += 1;
                        if total_expected > 0 && completed_count == total_expected {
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

        let active_rtype = config.record_types[explorer.active_tab];
        let mut round_results: Vec<ServerResult> = tab_entries[explorer.active_tab]
            .iter()
            .filter_map(|entry| entry.as_completed().cloned())
            .collect();
        query::apply_expectations(&mut round_results, active_rtype, &config.expected);
        let round_summary = query::summarize_with_expectation(&round_results, &config.expected);

        let mut rerun_requested = false;
        if config.interactive && config.watch.is_none() {
            loop {
                let active_entries = &tab_entries[explorer.active_tab];
                let active_rt = config.record_types[explorer.active_tab];
                let mut tab_res: Vec<ServerResult> = active_entries
                    .iter()
                    .filter_map(|e| e.as_completed().cloned())
                    .collect();
                query::apply_expectations(&mut tab_res, active_rt, &config.expected);
                let tab_sum = query::summarize_with_expectation(&tab_res, &config.expected);
                let display_entries = visible_entries(
                    active_entries,
                    explorer.sort,
                    explorer.filter,
                    tab_sum.consensus.as_deref(),
                );
                explorer.clamp_selection(display_entries.len());

                draw_frame(
                    &mut terminal,
                    DrawState {
                        domain: &config.domain_label,
                        record_types: &config.record_types,
                        transport: config.transport,
                        authoritative: config.authoritative,
                        round: None,
                        next_refresh_in: None,
                        entries: &display_entries,
                        completed_count,
                        total: total_expected,
                        discovering: false,
                        discovery_warning: discovery_warning.as_deref(),
                        summary: &tab_sum,
                        elapsed: started_at.elapsed(),
                        progress: 1.0,
                        animation_frame,
                        interactive: true,
                        explorer: &mut explorer,
                        theme,
                    },
                )?;

                tokio::select! {
                    _ = &mut ctrl_c => {
                        interrupted = true;
                        break;
                    }
                    _ = ticker.tick() => {
                        animation_frame = animation_frame.wrapping_add(1);
                        match handle_key_events(true, &mut explorer, config.record_types.len(), display_entries.len())? {
                            KeyAction::Quit => break,
                            KeyAction::Rerun => {
                                rerun_requested = true;
                                break;
                            }
                            KeyAction::None => {}
                        }
                    }
                }
            }
        }

        let Some(interval) = config.watch else {
            if rerun_requested && !interrupted {
                continue;
            }
            break;
        };
        if config.until_propagated
            && query_converged(&round_results, &round_summary, !config.expected.is_empty())
        {
            break;
        }

        let wait_until = Instant::now() + interval;
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            let active_entries = &tab_entries[explorer.active_tab];
            let active_rt = config.record_types[explorer.active_tab];
            let mut tab_res: Vec<ServerResult> = active_entries
                .iter()
                .filter_map(|e| e.as_completed().cloned())
                .collect();
            query::apply_expectations(&mut tab_res, active_rt, &config.expected);
            let tab_sum = query::summarize_with_expectation(&tab_res, &config.expected);
            let display_entries = visible_entries(
                active_entries,
                explorer.sort,
                explorer.filter,
                tab_sum.consensus.as_deref(),
            );
            explorer.clamp_selection(display_entries.len());

            draw_frame(
                &mut terminal,
                DrawState {
                    domain: &config.domain_label,
                    record_types: &config.record_types,
                    transport: config.transport,
                    authoritative: config.authoritative,
                    round: Some(round),
                    next_refresh_in: Some(remaining),
                    entries: &display_entries,
                    completed_count,
                    total: total_expected,
                    discovering: false,
                    discovery_warning: discovery_warning.as_deref(),
                    summary: &tab_sum,
                    elapsed: started_at.elapsed(),
                    progress: 1.0,
                    animation_frame,
                    interactive: config.interactive,
                    explorer: &mut explorer,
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
                    match handle_key_events(config.interactive, &mut explorer, config.record_types.len(), display_entries.len())? {
                        KeyAction::Quit => {
                            interrupted = true;
                            break;
                        }
                        KeyAction::Rerun => break,
                        KeyAction::None => {}
                    }
                }
            }
        }
        if interrupted {
            break;
        }
    }

    let mut all_results = Vec::new();
    for (tab_idx, entries) in tab_entries.into_iter().enumerate() {
        let rt = config.record_types[tab_idx];
        let mut tab_res: Vec<ServerResult> = entries
            .into_iter()
            .filter_map(|entry| match entry {
                RowEntry::Completed(result) | RowEntry::Refreshing(result) => Some(result),
                RowEntry::Pending(_) => None,
            })
            .collect();
        query::apply_expectations(&mut tab_res, rt, &config.expected);
        let sum = query::summarize_with_expectation(&tab_res, &config.expected);
        query::sort_results(&mut tab_res, explorer.sort, sum.consensus.as_deref());
        all_results.extend(tab_res);
    }

    if interrupted && !config.interactive {
        drop(terminal);
        println!(
            "Stopped after {} of {} resolver responses.",
            all_results.len(),
            last_total
        );
    }
    Ok(all_results)
}

pub fn query_converged(
    results: &[ServerResult],
    summary: &PropagationSummary,
    has_expect: bool,
) -> bool {
    if summary.total == 0 {
        return false;
    }
    let recursive_has_error = results
        .iter()
        .filter(|r| !r.server.is_authoritative)
        .any(|r| r.error.is_some());
    if recursive_has_error {
        return false;
    }
    if has_expect {
        summary.expected_matches == Some(summary.total)
    } else {
        summary.propagated == summary.total
    }
}

fn handle_key_events(
    interactive: bool,
    explorer: &mut ExplorerState,
    num_tabs: usize,
    row_count: usize,
) -> Result<KeyAction> {
    while event::poll(Duration::ZERO).context("could not poll terminal input")? {
        if let Event::Key(key) = event::read().context("could not read terminal input")? {
            let is_ctrl_c =
                key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
            if is_ctrl_c || matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                return Ok(KeyAction::Quit);
            }
            if !interactive {
                continue;
            }
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => explorer.move_by(-1, row_count),
                KeyCode::Down | KeyCode::Char('j') => explorer.move_by(1, row_count),
                KeyCode::PageUp => explorer.move_by(-10, row_count),
                KeyCode::PageDown => explorer.move_by(10, row_count),
                KeyCode::Home => explorer.move_by(-(row_count as isize), row_count),
                KeyCode::End => explorer.move_by(row_count as isize, row_count),
                KeyCode::Char('s') => explorer.sort = next_sort(explorer.sort),
                KeyCode::Char('f') => explorer.filter = explorer.filter.next(),
                KeyCode::Enter | KeyCode::Char('d') => {
                    explorer.show_detail = !explorer.show_detail;
                }
                KeyCode::Tab | KeyCode::Right => {
                    if num_tabs > 1 {
                        explorer.active_tab = (explorer.active_tab + 1) % num_tabs;
                    }
                }
                KeyCode::BackTab | KeyCode::Left => {
                    if num_tabs > 1 {
                        explorer.active_tab = (explorer.active_tab + num_tabs - 1) % num_tabs;
                    }
                }
                KeyCode::Char('r') => return Ok(KeyAction::Rerun),
                _ => {}
            }
        }
    }
    Ok(KeyAction::None)
}

fn visible_entries(
    entries: &[RowEntry],
    sort: SortBy,
    filter: FilterMode,
    consensus: Option<&str>,
) -> Vec<RowEntry> {
    let mut list: Vec<RowEntry> = entries
        .iter()
        .filter(|entry| match filter {
            FilterMode::All => true,
            FilterMode::Errors => entry.as_result().is_some_and(|r| r.error.is_some()),
            FilterMode::Diverging => entry.as_result().is_some_and(|r| {
                if r.error.is_some() {
                    return true;
                }
                if r.server.is_authoritative {
                    return false;
                }
                if let Some(matched) = r.matched_expectation {
                    return !matched;
                }
                query::outcome_label(r).as_deref() != consensus
            }),
        })
        .cloned()
        .collect();

    list.sort_by(|a, b| {
        let a_res = a.as_result();
        let b_res = b.as_result();
        match (a_res, b_res) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(ra), Some(rb)) => {
                let mut pair = [ra.clone(), rb.clone()];
                query::sort_results(&mut pair, sort, consensus);
                if pair[0].catalog_index == ra.catalog_index
                    && pair[0].server.is_authoritative == ra.server.is_authoritative
                {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                }
            }
        }
    });
    list
}

struct DrawState<'a> {
    domain: &'a str,
    record_types: &'a [RecordType],
    transport: Transport,
    authoritative: bool,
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
    interactive: bool,
    explorer: &'a mut ExplorerState,
    theme: Theme,
}

fn draw_frame(terminal: &mut TerminalGuard, state: DrawState<'_>) -> Result<()> {
    let theme = state.theme;
    terminal.terminal.draw(|frame| {
        let area = frame.area();
        let detail_height = if state.interactive && state.explorer.show_detail {
            7
        } else {
            0
        };
        let footer_height = if state.interactive { 6 } else { 5 };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(4),
                Constraint::Length(detail_height),
                Constraint::Length(footer_height),
            ])
            .split(area);

        let mut title_spans = vec![
            Span::styled(state.domain.to_owned(), theme.fg_bold(Color::LightCyan)),
            Span::styled("  ·  ", theme.fg(Color::DarkGray)),
        ];
        for (idx, rt) in state.record_types.iter().enumerate() {
            if idx > 0 {
                title_spans.push(Span::styled(" ", theme.fg(Color::DarkGray)));
            }
            if state.record_types.len() > 1 && idx == state.explorer.active_tab {
                title_spans.push(Span::styled(
                    format!("[{}]", rt.as_str()),
                    theme.fg_bold(Color::LightYellow),
                ));
            } else {
                title_spans.push(Span::styled(rt.as_str(), theme.fg(Color::Gray)));
            }
        }
        title_spans.push(Span::styled(
            format!("  ·  {}  ·  ", state.transport.as_str()),
            theme.fg(Color::DarkGray),
        ));
        if state.authoritative {
            title_spans.push(Span::styled("AUTH  ·  ", theme.fg_bold(Color::LightMagenta)));
        }
        title_spans.push(Span::styled(
            format!("{}/{} replies", state.completed_count, state.total),
            theme.fg(Color::White),
        ));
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
                    } else if result.server.is_authoritative {
                        ("★", theme.fg(Color::LightMagenta))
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

        let mut table = Table::new(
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
                .title(format!(
                    " RESOLVER RESULTS (sort: {} · filter: {}) ",
                    sort_label(state.explorer.sort),
                    state.explorer.filter.label()
                )),
        );
        if state.interactive {
            let highlight = if theme.color_enabled {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().add_modifier(Modifier::REVERSED)
            };
            table = table.row_highlight_style(highlight);
            frame.render_stateful_widget(table, chunks[1], &mut state.explorer.table_state);
        } else {
            frame.render_widget(table, chunks[1]);
        }

        if detail_height > 0 {
            let detail_text = selected_detail_text(
                state.entries,
                state.explorer.table_state.selected(),
                state.transport,
            );
            let detail_widget = Paragraph::new(detail_text)
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(theme.fg(Color::DarkGray))
                        .title(" RECORD DETAIL "),
                );
            frame.render_widget(detail_widget, chunks[2]);
        }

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
        let footer_inner = footer_block.inner(chunks[3]);
        frame.render_widget(footer_block, chunks[3]);

        let mut footer_constraints = vec![
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ];
        if state.interactive {
            footer_constraints.push(Constraint::Length(1));
        }
        let footer_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints(footer_constraints)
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

        if state.interactive {
            let help = Line::from(vec![
                Span::styled(
                    "[↑/↓/j/k] scroll  [Enter/d] detail  [s] sort  [f] filter  [Tab] type  [r] rerun  [q/Esc] quit",
                    theme.fg(Color::DarkGray),
                ),
            ]);
            frame.render_widget(Paragraph::new(help), footer_rows[3]);
        }
    })?;
    Ok(())
}

fn selected_detail_text(
    entries: &[RowEntry],
    selected: Option<usize>,
    transport: Transport,
) -> String {
    let Some(idx) = selected else {
        return "No row selected.".to_owned();
    };
    let Some(entry) = entries.get(idx) else {
        return "No row selected.".to_owned();
    };
    match entry {
        RowEntry::Pending(server) => {
            format!("{} ({}) — querying...", server.name, format_ip(server))
        }
        RowEntry::Completed(result) | RowEntry::Refreshing(result) => {
            let mut lines = vec![format!(
                "{} ({}) · {} {} · DNSSEC AD={} · TTL={} · {} ms",
                result.server.name,
                format_ip(&result.server),
                result.record_type.as_str(),
                if result.server.is_authoritative {
                    "AUTH"
                } else {
                    transport.as_str()
                },
                result.authentic_data,
                result
                    .ttl
                    .map_or_else(|| "—".to_owned(), |s| format!("{s}s")),
                result.latency_ms
            )];
            if let Some(error) = &result.error {
                lines.push(format!("ERROR: {error}"));
            } else if result.records.is_empty() {
                lines.push(format!(
                    "{} (no records)",
                    result.response_code.as_deref().unwrap_or("—")
                ));
            } else {
                lines.push(format!(
                    "Records ({}): {}",
                    result.response_code.as_deref().unwrap_or("NOERROR"),
                    result.records.join(" | ")
                ));
            }
            if !result.cname_chain.is_empty() {
                lines.push(format!("CNAME chain: {}", result.cname_chain.join(" -> ")));
            }
            lines.join("\n")
        }
    }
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
    let ad_badge = if result.authentic_data { " [AD]" } else { "" };
    let raw = if let Some(error) = &result.error {
        format!("ERROR: {error}")
    } else if result.records.is_empty() {
        format!(
            "{}{ad_badge} (no records)",
            result.response_code.as_deref().unwrap_or("pending")
        )
    } else {
        let mut text = format!(
            "{}{ad_badge}: {}",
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
            format!("  {completed}/{total} replies"),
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

    if let Some(matches_auth) = summary.matches_authoritative {
        let (label, color) = if matches_auth {
            ("  ·  AUTH match", Color::LightGreen)
        } else {
            ("  ·  AUTH differs", Color::LightRed)
        };
        spans.push(Span::styled(label, theme.fg(color)));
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
            record_type: RecordType::A,
            server: DnsServer::plain(
                "cf",
                "Cloudflare",
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
                None,
            ),
            records: vec![
                "1.1.1.1".to_owned(),
                "2.2.2.2".to_owned(),
                "3.3.3.3".to_owned(),
            ],
            ttl: Some(300),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            authentic_data: false,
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
            record_type: RecordType::A,
            server: DnsServer::plain(
                "cf",
                "Cloudflare",
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
                None,
            ),
            records: vec!["1.1.1.1".to_owned()],
            ttl: Some(60),
            cname_chain: Vec::new(),
            response_code: Some("NOERROR".to_owned()),
            authentic_data: false,
            latency_ms: 10,
            error: None,
            matched_expectation: Some(false),
        };
        let summary =
            query::summarize_with_expectation(std::slice::from_ref(&ok), &["2.2.2.2".to_owned()]);
        assert!(!query_converged(&[ok], &summary, true));
    }
}
