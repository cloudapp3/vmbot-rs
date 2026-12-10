//! Full-screen `ratatui` daily operations & monitoring console (`vmbot-rs tui`)
//! with live 8-language switching (`[l]`: EN / ZH / RU / ES / JA / KO / PT / DE).

use std::collections::BTreeMap;
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use unicode_width::UnicodeWidthStr;

use crate::config::{Config, PunishAction, VERSION};
use crate::envfile::{discover_env_file, load_dotenv_map, upsert_env_keys};
use crate::i18n::Lang;
use crate::ops::{
    SYSTEMD_UNIT_NAME, ServiceState, SystemdAction, control_systemd_service, fetch_recent_logs,
    query_service_state,
};
use crate::store::{DashboardSnapshot, Store};

/// Return action requested when exiting the `ratatui` dashboard loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiExitAction {
    Quit,
    LaunchWizard(Lang),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScope {
    Global,
    SelectedGroup,
}

/// Complete UI state rendered by [`draw_dashboard`] (pure & testable with `TestBackend`).
pub struct DashboardApp {
    pub lang: Lang,
    pub env_file: Option<PathBuf>,
    pub state_file: PathBuf,
    pub global_punish: PunishAction,
    pub public_mode: bool,
    pub trust_threshold: usize,
    pub webhook_addr: Option<String>,
    pub webhook_url: Option<String>,
    pub default_audit_chat_id: i64,
    pub secrets_to_redact: Vec<String>,
    pub store: Store,
    pub snapshot: DashboardSnapshot,
    pub service: ServiceState,
    pub logs: Vec<String>,
    pub selected_group_idx: usize,
    pub rule_scope: RuleScope,
    pub show_help: bool,
    pub toast: String,
    pub toast_is_err: bool,
}

impl DashboardApp {
    pub fn new(
        env_file: Option<PathBuf>,
        cfg: Option<Config>,
        explicit_lang: Option<Lang>,
    ) -> Result<Self, String> {
        let resolved_env = discover_env_file(env_file.as_deref()).or(env_file);
        let env_lang = resolved_env
            .as_deref()
            .and_then(|p| load_dotenv_map(p).ok())
            .and_then(|m| {
                m.get("DEFAULT_LANG")
                    .or_else(|| m.get("VMBOT_LANG"))
                    .and_then(|v| Lang::parse_tag(v))
            });
        let lang = explicit_lang
            .or_else(|| cfg.as_ref().map(|c| c.default_lang))
            .or(env_lang)
            .unwrap_or_else(|| Lang::detect_from_env(|k| std::env::var(k).ok()));

        let state_file = cfg
            .as_ref()
            .map(|c| c.state_file.clone())
            .unwrap_or_else(|| Config::fallback_state_path(resolved_env.as_deref()));
        let threshold = cfg.as_ref().map(|c| c.trust_threshold).unwrap_or(5);
        let store = Store::open(Some(state_file.clone()), threshold)?;
        let snapshot = store.snapshot_dashboard();

        let mut secrets = Vec::new();
        if let Some(ref c) = cfg {
            if !c.bot_token.trim().is_empty() {
                secrets.push(c.bot_token.clone());
            }
            if !c.webhook_secret.trim().is_empty() {
                secrets.push(c.webhook_secret.clone());
            }
        }

        let initial_toast = lang.tui().toast_ready.to_owned();

        Ok(Self {
            lang,
            env_file: resolved_env,
            state_file,
            global_punish: cfg
                .as_ref()
                .map(|c| c.punish_action)
                .unwrap_or(PunishAction::Ban),
            public_mode: cfg.as_ref().map(|c| c.public_mode).unwrap_or(false),
            trust_threshold: threshold,
            webhook_addr: cfg.as_ref().and_then(|c| c.webhook_addr.clone()),
            webhook_url: cfg.as_ref().and_then(|c| c.webhook_url.clone()),
            default_audit_chat_id: cfg.as_ref().map(|c| c.audit_chat_id).unwrap_or(0),
            secrets_to_redact: secrets,
            store,
            snapshot,
            service: ServiceState::default(),
            logs: vec!["Loading service state & logs...".to_owned()],
            selected_group_idx: 0,
            rule_scope: RuleScope::Global,
            show_help: false,
            toast: initial_toast,
            toast_is_err: false,
        })
    }

    pub async fn refresh_live(&mut self) {
        let _ = self.store.reload_from_disk();
        self.snapshot = self.store.snapshot_dashboard();
        if !self.snapshot.groups.is_empty() && self.selected_group_idx >= self.snapshot.groups.len()
        {
            self.selected_group_idx = self.snapshot.groups.len() - 1;
        }
        self.service = query_service_state(SYSTEMD_UNIT_NAME, self.webhook_addr.as_deref()).await;
        self.logs = fetch_recent_logs(SYSTEMD_UNIT_NAME, 20, &self.secrets_to_redact).await;
    }

    pub fn select_next_group(&mut self) {
        if !self.snapshot.groups.is_empty() {
            self.selected_group_idx = (self.selected_group_idx + 1) % self.snapshot.groups.len();
        }
    }

    pub fn select_prev_group(&mut self) {
        if !self.snapshot.groups.is_empty() {
            self.selected_group_idx = if self.selected_group_idx == 0 {
                self.snapshot.groups.len() - 1
            } else {
                self.selected_group_idx - 1
            };
        }
    }

    pub fn toggle_rule_scope(&mut self) {
        self.rule_scope = match self.rule_scope {
            RuleScope::Global => RuleScope::SelectedGroup,
            RuleScope::SelectedGroup => RuleScope::Global,
        };
    }

    /// Cycle UI & default fallback language across all 8 languages and persist to `.env`.
    pub fn cycle_language(&mut self) {
        self.lang = self.lang.next_cycle();
        if let Some(ref env_path) = self.env_file
            && env_path.exists()
        {
            let _ = upsert_env_keys(env_path, &[("DEFAULT_LANG", self.lang.code())]);
        }
        self.set_toast(
            &format!("Language / 语言: {}", self.lang.native_name()),
            false,
        );
    }

    /// Cycle selected group's override (`None -> Delete -> Mute -> Ban -> None`),
    /// flush `state.json`, and send `SIGHUP` to hot-reload the running daemon.
    pub async fn cycle_selected_group_mode(&mut self) {
        let Some(group) = self.snapshot.groups.get(self.selected_group_idx).cloned() else {
            self.set_toast(self.lang.tui().empty_groups_headline.trim(), true);
            return;
        };

        let next_override = match group.policy.punish_action {
            None => Some(PunishAction::Delete),
            Some(PunishAction::Delete) => Some(PunishAction::Mute),
            Some(PunishAction::Mute) => Some(PunishAction::Ban),
            Some(PunishAction::Ban) => None,
        };

        match self
            .store
            .update_chat_policy(group.chat_id, |p| p.punish_action = next_override)
            .await
        {
            Ok(_) => {
                self.snapshot = self.store.snapshot_dashboard();
                if self.service.is_running() {
                    let _ =
                        control_systemd_service(SYSTEMD_UNIT_NAME, SystemdAction::ReloadHup).await;
                }
                let label = match next_override {
                    Some(act) => format!("{act}*"),
                    None => format!("default ({})", self.global_punish),
                };
                let title = if group.chat_title.is_empty() {
                    group.chat_id.to_string()
                } else {
                    group.chat_title
                };
                self.set_toast(&format!("[{title}] mode -> {label}"), false);
            }
            Err(e) => self.set_toast(&format!("state.json write error: {e}"), true),
        }
    }

    /// Cycle global `PUNISH_ACTION` in `.env` and restart `vmbot-rs.service` if active.
    pub async fn cycle_global_mode(&mut self) {
        let Some(ref env_path) = self.env_file else {
            self.set_toast("No .env found — press [w] to run setup wizard", true);
            return;
        };
        let next = self.global_punish.next_cycle();
        match upsert_env_keys(env_path, &[("PUNISH_ACTION", next.as_str())]) {
            Ok(()) => {
                self.global_punish = next;
                if self.service.is_running() {
                    match control_systemd_service(SYSTEMD_UNIT_NAME, SystemdAction::Restart).await {
                        Ok(()) => {
                            self.refresh_live().await;
                            self.set_toast(
                                &format!("PUNISH_ACTION={next} applied & service restarted"),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(
                            &format!("Saved PUNISH_ACTION={next}, restart failed: {e}"),
                            true,
                        ),
                    }
                } else {
                    self.set_toast(
                        &format!("Saved PUNISH_ACTION={next} in {}", env_path.display()),
                        false,
                    );
                }
            }
            Err(e) => self.set_toast(&format!(".env write error: {e}"), true),
        }
    }

    /// Toggle `PUBLIC_MODE` in `.env` and restart `vmbot-rs.service` if active.
    pub async fn toggle_public_mode(&mut self) {
        let Some(ref env_path) = self.env_file else {
            self.set_toast("No .env found — press [w] to run setup wizard", true);
            return;
        };
        let next = !self.public_mode;
        let val_str = if next { "true" } else { "false" };
        match upsert_env_keys(env_path, &[("PUBLIC_MODE", val_str)]) {
            Ok(()) => {
                self.public_mode = next;
                if self.service.is_running() {
                    let _ =
                        control_systemd_service(SYSTEMD_UNIT_NAME, SystemdAction::Restart).await;
                    self.refresh_live().await;
                }
                self.set_toast(&format!("PUBLIC_MODE={val_str}"), false);
            }
            Err(e) => self.set_toast(&format!("PUBLIC_MODE write error: {e}"), true),
        }
    }

    pub async fn restart_service(&mut self) {
        match control_systemd_service(SYSTEMD_UNIT_NAME, SystemdAction::Restart).await {
            Ok(()) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                self.refresh_live().await;
                self.set_toast("vmbot-rs.service restarted", false);
            }
            Err(e) => self.set_toast(&format!("restart error: {e}"), true),
        }
    }

    pub async fn toggle_start_stop_service(&mut self) {
        let act = if self.service.is_running() {
            SystemdAction::Stop
        } else {
            SystemdAction::Start
        };
        match control_systemd_service(SYSTEMD_UNIT_NAME, act).await {
            Ok(()) => {
                tokio::time::sleep(Duration::from_millis(400)).await;
                self.refresh_live().await;
                self.set_toast(
                    if act == SystemdAction::Stop {
                        "vmbot-rs.service stopped"
                    } else {
                        "vmbot-rs.service started"
                    },
                    false,
                );
            }
            Err(e) => self.set_toast(&format!("systemctl error: {e}"), true),
        }
    }

    fn set_toast(&mut self, msg: &str, is_err: bool) {
        self.toast = msg.to_owned();
        self.toast_is_err = is_err;
    }
}

struct AltScreenGuard;

impl AltScreenGuard {
    fn enter() -> io::Result<(Self, Terminal<CrosstermBackend<Stdout>>)> {
        enable_raw_mode()?;
        let guard = Self;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let term = Terminal::new(CrosstermBackend::new(stdout))?;
        Ok((guard, term))
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Run the interactive `ratatui` dashboard until the user quits or jumps to the wizard.
pub async fn run_tui_dashboard(
    env_file: Option<PathBuf>,
    cfg: Option<Config>,
    explicit_lang: Option<Lang>,
) -> Result<TuiExitAction, String> {
    let mut app = DashboardApp::new(env_file, cfg, explicit_lang)?;
    app.refresh_live().await;

    let (_guard, mut terminal) =
        AltScreenGuard::enter().map_err(|e| format!("terminal init failed: {e}"))?;

    let refresh_every = Duration::from_secs(2);
    let mut last_refresh = Instant::now();

    loop {
        terminal
            .draw(|f| draw_dashboard(f, &app))
            .map_err(|e| format!("render failed: {e}"))?;

        let maybe_key = tokio::task::spawn_blocking(|| -> io::Result<Option<KeyEvent>> {
            if event::poll(Duration::from_millis(100))?
                && let Event::Key(k) = event::read()?
                && k.kind == KeyEventKind::Press
            {
                return Ok(Some(k));
            }
            Ok(None)
        })
        .await
        .map_err(|e| format!("key task join failed: {e}"))?
        .map_err(|e| format!("terminal event error: {e}"))?;

        if let Some(k) = maybe_key {
            if app.show_help {
                match k.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?' | 'h' | 'q') => {
                        app.show_help = false;
                    }
                    _ => {}
                }
                continue;
            }

            match k.code {
                KeyCode::Char('q' | 'Q') | KeyCode::Esc => return Ok(TuiExitAction::Quit),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(TuiExitAction::Quit);
                }
                KeyCode::Char('w' | 'W') => return Ok(TuiExitAction::LaunchWizard(app.lang)),
                KeyCode::Char('?' | 'h') => app.show_help = true,
                KeyCode::Down | KeyCode::Char('j') => app.select_next_group(),
                KeyCode::Up | KeyCode::Char('k') => app.select_prev_group(),
                KeyCode::Tab => app.toggle_rule_scope(),
                KeyCode::Char('l' | 'L') => app.cycle_language(),
                KeyCode::Char('m' | 'M') => app.cycle_selected_group_mode().await,
                KeyCode::Char('g' | 'G') => app.cycle_global_mode().await,
                KeyCode::Char('p' | 'P') => app.toggle_public_mode().await,
                KeyCode::Char('r' | 'R') => app.restart_service().await,
                KeyCode::Char('s' | 'S') => app.toggle_start_stop_service().await,
                _ => {}
            }
        }

        if last_refresh.elapsed() >= refresh_every {
            app.refresh_live().await;
            last_refresh = Instant::now();
        }
    }
}

/// Pure rendering entrypoint (used both by real terminal and `TestBackend` unit tests).
pub fn draw_dashboard(frame: &mut Frame, app: &DashboardApp) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    draw_kpi_cards(frame, chunks[1], app);

    let main_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(chunks[2]);

    draw_groups_table(frame, main_cols[0], app);

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(main_cols[1]);

    draw_rule_breakdown(frame, right_rows[0], app);
    draw_logs_pane(frame, right_rows[1], app);
    draw_footer(frame, chunks[3], app);

    if app.show_help {
        draw_help_modal(frame, area, app.lang);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let t = app.lang.tui();
    let (svc_badge, svc_color) = if app.service.is_running() {
        let mem = app
            .service
            .memory_bytes
            .map(|b| format!(" · {:.1}M", b as f64 / (1024.0 * 1024.0)))
            .unwrap_or_default();
        (
            format!(" ● RUNNING (PID {}{mem}) ", app.service.main_pid),
            Color::Green,
        )
    } else if app.service.unit_installed {
        (
            format!(" ○ {} ", app.service.active_state.to_ascii_uppercase()),
            Color::Red,
        )
    } else {
        (" ◆ STANDALONE ".to_owned(), Color::Cyan)
    };

    let transport_text = match app.webhook_addr.as_deref() {
        Some(addr) if !addr.is_empty() => {
            let health = match app.service.local_health_ok {
                Some(true) => " [200]",
                Some(false) => " [DOWN]",
                None => "",
            };
            format!(" WEBHOOK {addr}{health} ")
        }
        _ => " POLLING ".to_owned(),
    };

    let (punish_label, punish_color) = punish_badge(app.global_punish);
    let scope_badge = if app.public_mode {
        Span::styled(
            t.scope_public,
            Style::default().fg(Color::Black).bg(Color::Magenta).bold(),
        )
    } else {
        Span::styled(
            t.scope_private,
            Style::default().fg(Color::Black).bg(Color::Blue).bold(),
        )
    };

    let env_disp = app
        .env_file
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| t.unbound_env.to_owned());

    let line = Line::from(vec![
        Span::styled(
            format!(" vmbot-rs v{VERSION} "),
            Style::default().fg(Color::Cyan).bold(),
        ),
        Span::styled(
            svc_badge,
            Style::default().fg(Color::Black).bg(svc_color).bold(),
        ),
        Span::raw(" "),
        Span::styled(
            transport_text,
            Style::default().fg(Color::White).bg(Color::DarkGray),
        ),
        Span::raw(" "),
        scope_badge,
        Span::raw(" "),
        Span::styled(
            format!(" {}: {punish_label} ", t.default_mode_prefix),
            Style::default().fg(Color::Black).bg(punish_color).bold(),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" 🌐 {} ", app.lang.short_label()),
            Style::default().fg(Color::Black).bg(Color::White).bold(),
        ),
        Span::raw(" "),
        Span::styled(
            format!("{}: {env_disp}", t.config_prefix),
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn draw_kpi_cards(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let t = app.lang.tui();
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(area);

    let pending_members = app
        .snapshot
        .total_tracked_members
        .saturating_sub(app.snapshot.total_trusted_members);

    let items = [
        (
            t.kpi_blocked_title,
            app.snapshot.total_blocked.to_string(),
            format!("{}: {}", t.kpi_unbanned_prefix, app.snapshot.total_unbanned),
            Color::LightRed,
        ),
        (
            t.kpi_trusted_title,
            app.snapshot.total_trusted_members.to_string(),
            format!(
                "{}: {pending_members} · {}: {}",
                t.kpi_pending_prefix, t.kpi_threshold_prefix, app.trust_threshold
            ),
            Color::LightGreen,
        ),
        (
            t.kpi_groups_title,
            app.snapshot.groups.len().to_string(),
            format!("{}: {}", t.kpi_state_prefix, app.state_file.display()),
            Color::LightCyan,
        ),
        (
            t.kpi_last_title,
            format_relative_time(app.lang, app.snapshot.last_blocked),
            match app.webhook_url.as_deref() {
                Some(u) if !u.is_empty() => u.to_owned(),
                _ => t.polling_direct.to_owned(),
            },
            Color::Yellow,
        ),
    ];

    for (idx, (title, primary, sub, accent)) in items.into_iter().enumerate() {
        let lines = vec![
            Line::from(Span::styled(
                format!(" {primary}"),
                Style::default().fg(accent).bold(),
            )),
            Line::from(Span::styled(
                format!(" {sub}"),
                Style::default().fg(Color::DarkGray),
            )),
        ];
        let block = Block::default()
            .title(Span::styled(title, Style::default().fg(Color::Gray).bold()))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray));
        frame.render_widget(Paragraph::new(lines).block(block), cards[idx]);
    }
}

fn draw_groups_table(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let t = app.lang.tui();
    let block = Block::default()
        .title(Span::styled(
            t.groups_pane_title,
            Style::default().fg(Color::Cyan).bold(),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    if app.snapshot.groups.is_empty() {
        let hint = vec![
            Line::from(""),
            Line::from(Span::styled(
                t.empty_groups_headline,
                Style::default().fg(Color::Yellow).bold(),
            )),
            Line::from(t.empty_groups_step1),
            Line::from(t.empty_groups_step2),
            Line::from(t.empty_groups_step3),
        ];
        frame.render_widget(Paragraph::new(hint).block(block), area);
        return;
    }

    let header = Row::new(vec![
        Cell::from(t.col_group),
        Cell::from(t.col_blocked),
        Cell::from(t.col_trusted),
        Cell::from(t.col_mode),
        Cell::from(t.col_audit),
    ])
    .style(Style::default().fg(Color::Gray).bold())
    .bottom_margin(0);

    let rows: Vec<Row> = app
        .snapshot
        .groups
        .iter()
        .map(|g| {
            let title = if g.chat_title.is_empty() {
                format!("{}", g.chat_id)
            } else {
                format!("{} ({})", g.chat_title, g.chat_id)
            };
            let (eff_mode, mode_color) = match g.policy.punish_action {
                Some(act) => (format!("{act} *"), punish_badge(act).1),
                None => (format!("{}", app.global_punish), Color::Gray),
            };
            let audit_route = match g.policy.audit_chat_id {
                Some(id) if id != 0 => format!("{}({id})", t.audit_custom_prefix),
                _ if app.public_mode => t.audit_silent.to_owned(),
                _ if app.default_audit_chat_id != 0 => t.audit_global.to_owned(),
                _ => t.audit_silent.to_owned(),
            };
            Row::new(vec![
                Cell::from(title),
                Cell::from(g.blocked_total.to_string()),
                Cell::from(format!("{}/{}", g.trusted_members, g.tracked_members)),
                Cell::from(Span::styled(
                    eff_mode,
                    Style::default().fg(mode_color).bold(),
                )),
                Cell::from(audit_route),
            ])
        })
        .collect();

    let widths = [
        Constraint::Min(26),
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(10),
        Constraint::Length(12),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(
            Style::default()
                .bg(Color::Rgb(35, 48, 68))
                .fg(Color::White)
                .bold(),
        )
        .highlight_symbol("▸ ");

    let mut state = TableState::default();
    state.select(Some(app.selected_group_idx));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_rule_breakdown(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let t = app.lang.tui();
    let (scope_title, rule_map, total): (String, &BTreeMap<String, u64>, u64) = match app.rule_scope
    {
        RuleScope::SelectedGroup => {
            if let Some(g) = app.snapshot.groups.get(app.selected_group_idx) {
                let name = if g.chat_title.is_empty() {
                    g.chat_id.to_string()
                } else {
                    g.chat_title.clone()
                };
                (
                    format!("{}: {name}", t.rules_scope_group),
                    &g.by_rule,
                    g.blocked_total,
                )
            } else {
                (
                    t.rules_scope_global.to_owned(),
                    &app.snapshot.by_rule,
                    app.snapshot.total_blocked,
                )
            }
        }
        RuleScope::Global => (
            t.rules_scope_global.to_owned(),
            &app.snapshot.by_rule,
            app.snapshot.total_blocked,
        ),
    };

    let block = Block::default()
        .title(Span::styled(
            format!(
                " {} · {scope_title} ({}) ",
                t.rules_pane_prefix, t.rules_tab_hint
            ),
            Style::default().fg(Color::Cyan).bold(),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    if rule_map.is_empty() || total == 0 {
        let empty = Paragraph::new(t.rules_empty).block(block);
        frame.render_widget(empty, area);
        return;
    }

    let mut pairs: Vec<(&String, &u64)> = rule_map.iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));

    let bar_max_width = area.width.saturating_sub(36).clamp(6, 28) as usize;
    let mut lines = Vec::with_capacity(pairs.len());

    for (rule, count) in pairs
        .into_iter()
        .take(area.height.saturating_sub(2) as usize)
    {
        let ratio = (*count as f64 / total as f64).clamp(0.0, 1.0);
        let filled = ((ratio * bar_max_width as f64).round() as usize).max(1);
        let bar = "█".repeat(filled);
        let pct = (ratio * 100.0).round() as u64;
        let label = pad_display_cols(app.lang.rule_label(rule), 18);
        lines.push(Line::from(vec![
            Span::styled(format!(" {label} "), Style::default().fg(Color::White)),
            Span::styled(bar, Style::default().fg(Color::LightCyan)),
            Span::styled(
                format!(" {count} ({pct}%)"),
                Style::default().fg(Color::Gray),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_logs_pane(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let block = Block::default()
        .title(Span::styled(
            app.lang.tui().logs_pane_title,
            Style::default().fg(Color::Cyan).bold(),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let max_visible = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(max_visible);
    let lines: Vec<Line> = app.logs[start..]
        .iter()
        .map(|l| {
            let color = if l.contains("ERROR") || l.contains("error") || l.contains("failed") {
                Color::LightRed
            } else if l.contains("WARN") || l.contains("warn") {
                Color::Yellow
            } else {
                Color::Gray
            };
            Line::from(Span::styled(format!(" {l}"), Style::default().fg(color)))
        })
        .collect();

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &DashboardApp) {
    let t = app.lang.tui();
    let toast_style = if app.toast_is_err {
        Style::default().fg(Color::LightRed).bold()
    } else {
        Style::default().fg(Color::LightGreen)
    };

    let key_style = Style::default().fg(Color::Black).bg(Color::Cyan).bold();
    let desc_style = Style::default().fg(Color::Gray);

    let lines = vec![
        Line::from(Span::styled(
            format!(" {}: {}", t.toast_prefix, app.toast),
            toast_style,
        )),
        Line::from(vec![
            Span::raw(" "),
            Span::styled(" ↑/↓ ", key_style),
            Span::styled(format!(" {} ", t.key_select), desc_style),
            Span::styled(" Tab ", key_style),
            Span::styled(format!(" {} ", t.key_scope), desc_style),
            Span::styled(" m ", key_style),
            Span::styled(format!(" {} ", t.key_group_mode), desc_style),
            Span::styled(" g ", key_style),
            Span::styled(format!(" {} ", t.key_global_mode), desc_style),
            Span::styled(" p ", key_style),
            Span::styled(format!(" {} ", t.key_public), desc_style),
            Span::styled(" l ", key_style),
            Span::styled(format!(" {} ", t.key_lang), desc_style),
            Span::styled(" r ", key_style),
            Span::styled(format!(" {} ", t.key_restart), desc_style),
            Span::styled(" s ", key_style),
            Span::styled(format!(" {} ", t.key_start_stop), desc_style),
            Span::styled(" w ", key_style),
            Span::styled(format!(" {} ", t.key_wizard), desc_style),
            Span::styled(" ? ", key_style),
            Span::styled(format!(" {} ", t.key_help), desc_style),
            Span::styled(" q ", key_style),
            Span::styled(format!(" {}", t.key_quit), desc_style),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_help_modal(frame: &mut Frame, area: Rect, lang: Lang) {
    let t = lang.tui();
    let popup_w = 74.min(area.width.saturating_sub(4));
    let popup_h = 16.min(area.height.saturating_sub(4));
    let popup_area = Rect {
        x: area.x + (area.width.saturating_sub(popup_w)) / 2,
        y: area.y + (area.height.saturating_sub(popup_h)) / 2,
        width: popup_w,
        height: popup_h,
    };

    frame.render_widget(Clear, popup_area);
    let mut help_lines = vec![Line::from("")];
    for l in t.help_lines {
        help_lines.push(Line::from(*l));
    }
    help_lines.push(Line::from(""));
    help_lines.push(Line::from(Span::styled(
        t.help_close_hint,
        Style::default().fg(Color::Yellow),
    )));

    let block = Block::default()
        .title(Span::styled(
            t.help_title,
            Style::default().fg(Color::Cyan).bold(),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    frame.render_widget(Paragraph::new(help_lines).block(block), popup_area);
}

fn punish_badge(act: PunishAction) -> (&'static str, Color) {
    match act {
        PunishAction::Delete => ("DELETE", Color::Yellow),
        PunishAction::Mute => ("MUTE", Color::Cyan),
        PunishAction::Ban => ("BAN", Color::LightRed),
    }
}

fn pad_display_cols(s: &str, target_cols: usize) -> String {
    let used = UnicodeWidthStr::width(s);
    if used >= target_cols {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(target_cols - used))
    }
}

fn format_relative_time(lang: Lang, ts: i64) -> String {
    if ts <= 0 {
        return lang.tui().no_record.to_owned();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(ts);
    lang.format_ago((now - ts).max(0))
}

#[cfg(test)]
mod tests {
    use ratatui::backend::TestBackend;
    use unicode_width::UnicodeWidthChar;

    use crate::envfile::{EnvDraft, load_dotenv_map, write_text_atomic};

    use super::*;

    fn extract_screen_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            let mut x = 0;
            while x < buf.area.width {
                let sym = buf[(x, y)].symbol();
                rendered.push_str(sym);
                let step = sym
                    .chars()
                    .next()
                    .and_then(UnicodeWidthChar::width)
                    .unwrap_or(1)
                    .max(1);
                x += step as u16;
            }
            rendered.push('\n');
        }
        rendered
    }

    #[tokio::test]
    async fn ratatui_dashboard_renders_and_switches_across_all_8_languages_live() {
        let dir = std::env::temp_dir().join(format!("vmbot-rs-tuitest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let state_path = dir.join("state.json");
        let env_path = dir.join("vmbot.env");

        let draft = EnvDraft {
            default_lang: Lang::Zh,
            bot_token: "123456:REAL_TEST_TOKEN_ABCDEF".to_owned(),
            audit_chat_id: 591953276,
            owner_ids: vec![591953276],
            state_file: state_path.display().to_string(),
            punish_action: PunishAction::Delete,
            ..EnvDraft::default()
        };
        write_text_atomic(&env_path, &draft.render(), 0o600).unwrap();

        let store = Store::open(Some(state_path), 5).unwrap();
        store.record_block(-1001001, Some("VPS 实测交流群"), "external_reply");
        store.record_block(-1001001, Some("VPS 实测交流群"), "external_reply");
        store.record_block(-1001002, Some("Rust 技术社区"), "unauthorized_sender_chat");
        store.set_whitelisted(-1001001, 42, true).await.unwrap();
        store.flush().await.unwrap();

        let cfg = draft.to_runtime_config().unwrap();
        let mut app = DashboardApp::new(Some(env_path.clone()), Some(cfg), Some(Lang::Zh)).unwrap();
        app.service = ServiceState {
            systemd_available: true,
            unit_installed: true,
            active_state: "inactive".to_owned(),
            sub_state: "dead".to_owned(),
            enabled: true,
            main_pid: 4321,
            memory_bytes: Some(6 * 1024 * 1024),
            local_health_ok: None,
        };
        app.logs = vec!["2026-12-09T14:00:00Z INFO starting vmbot-rs".to_owned()];

        app.cycle_selected_group_mode().await;
        assert_eq!(
            app.snapshot.groups[0].policy.punish_action,
            Some(PunishAction::Delete)
        );
        app.cycle_global_mode().await;
        assert_eq!(app.global_punish, PunishAction::Mute);
        app.service.active_state = "active".to_owned();

        let backend = TestBackend::new(124, 32);
        let mut terminal = Terminal::new(backend).unwrap();

        // 1) Verify Chinese rendering
        terminal.draw(|f| draw_dashboard(f, &app)).unwrap();
        let zh_screen = extract_screen_text(&terminal);
        assert!(zh_screen.contains(&format!("vmbot-rs v{VERSION}")));
        assert!(zh_screen.contains("RUNNING"));
        assert!(zh_screen.contains("VPS 实测交流群"));
        assert!(zh_screen.contains("外部频道引用挂件"));

        // 2) Cycle through RU -> ES -> JA -> KO -> PT -> DE -> EN and verify every language renders cleanly!
        for expected_snippet in [
            "Внешняя цитата",     // RU
            "Cita externa",       // ES
            "外部チャンネル引用", // JA
            "외부 채널 인용",     // KO
            "Citação externa",    // PT
            "Externes Zitat",     // DE
            "External Reply",     // EN
        ] {
            app.cycle_language();
            terminal.draw(|f| draw_dashboard(f, &app)).unwrap();
            let screen = extract_screen_text(&terminal);
            assert!(
                screen.contains(expected_snippet),
                "missing {expected_snippet} in {:?} screen:\n{screen}",
                app.lang
            );
        }

        let persisted = load_dotenv_map(&env_path).unwrap();
        assert_eq!(
            persisted.get("DEFAULT_LANG").map(String::as_str),
            Some("en")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
