//! TUI application state and event loop

use std::{
    future::Future,
    io,
    time::Duration,
};

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

use crate::{
    messaging::{self, SendKind, DEFAULT_SINCE_SECS},
    store::{Contact, Message, Store},
    transport::nostr::{now_unix, RelayClient},
};

/// Run an async operation from the TUI's synchronous key handler. The UI
/// pauses while it runs (it is bounded by the relay timeout).
fn block_on<F: Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

// ─────────────────────────────────────────────────────────────
// Application state
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    Normal,
    Insert,
}

pub struct App {
    pub store:         Store,
    pub contact:       Contact,
    pub messages:      Vec<Message>,
    pub input:         String,
    pub mode:          Mode,
    pub scroll_offset: usize,
    pub should_quit:   bool,
    pub status_msg:    String,
    pub relay_url:     String,
    pub ns:            u32,   // current ratchet step (display only)
    pub spk_id:        u32,   // current SPK id (display only)
}

impl App {
    pub fn new(store: Store, contact: Contact, relay_url: String) -> Result<Self> {
        let messages = store.load_messages(&contact)?;
        let id_store = store.load_identity()?;
        let ns = store
            .load_session(&contact)?
            .map(|s| s.ns)
            .unwrap_or(0);

        Ok(App {
            messages,
            input: String::new(),
            mode: Mode::Insert,
            scroll_offset: 0,
            should_quit: false,
            status_msg: format!("Chat with {} — i:insert  Esc:normal  r:refresh  q:quit", contact.name),
            relay_url,
            ns,
            spk_id: id_store.spk.id,
            store,
            contact,
        })
    }

    // ── Event loop ────────────────────────────────────────────

    pub async fn run(&mut self) -> Result<()> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let tick = Duration::from_millis(100);

        loop {
            terminal.draw(|f| super::ui::render(f, self))?;

            if event::poll(tick)? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    self.handle_key(key.code, key.modifiers);
                }
            }

            if self.should_quit {
                break;
            }
        }

        disable_raw_mode()?;
        execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
        Ok(())
    }

    // ── Key handling ──────────────────────────────────────────

    fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        match self.mode {
            Mode::Normal => match code {
                KeyCode::Char('i') => self.mode = Mode::Insert,
                KeyCode::Char('q') => self.should_quit = true,
                KeyCode::Char('r') => self.refresh(),
                KeyCode::Up   | KeyCode::Char('k') => self.scroll_up(),
                KeyCode::Down | KeyCode::Char('j') => self.scroll_down(),
                _ => {}
            },
            Mode::Insert => match code {
                KeyCode::Esc => self.mode = Mode::Normal,
                KeyCode::Enter => self.send_message(),
                KeyCode::Backspace => { self.input.pop(); }
                KeyCode::Char(c) => {
                    if modifiers.contains(KeyModifiers::CONTROL) && c == 'c' {
                        self.should_quit = true;
                    } else {
                        self.input.push(c);
                    }
                }
                _ => {}
            },
        }
    }

    fn scroll_up(&mut self) {
        self.scroll_offset = self.scroll_offset.saturating_sub(1);
    }

    fn scroll_down(&mut self) {
        let max = self.messages.len().saturating_sub(1);
        if self.scroll_offset < max {
            self.scroll_offset += 1;
        }
    }

    /// Reload messages, session counter and (possibly pinned) contact from disk.
    fn reload(&mut self) {
        if let Ok(m) = self.store.load_messages(&self.contact) {
            self.messages = m;
        }
        if let Ok(Some(c)) = self.store.get_contact(&self.contact.name) {
            self.contact = c;
        }
        self.ns = self
            .store
            .load_session(&self.contact)
            .ok()
            .flatten()
            .map(|s| s.ns)
            .unwrap_or(0);
        self.scroll_offset = self.messages.len().saturating_sub(1);
    }

    fn send_message(&mut self) {
        let text = self.input.trim().to_string();
        if text.is_empty() {
            return;
        }
        let relay = RelayClient::new(&self.relay_url);
        let result = block_on(messaging::send_text(&self.store, &relay, &self.contact, &text));
        match result {
            Ok(kind) => {
                self.input.clear();
                self.reload();
                self.status_msg = match kind {
                    SendKind::Handshake => "Secure session established; message sent".into(),
                    SendKind::Message   => "Sent".into(),
                };
            }
            // Keep the typed text so the user can retry.
            Err(e) => self.status_msg = format!("Not sent: {e:#}"),
        }
    }

    /// Fetch and decrypt new messages from the relay.
    fn refresh(&mut self) {
        let relay = RelayClient::new(&self.relay_url);
        let since = now_unix().saturating_sub(DEFAULT_SINCE_SECS);
        match block_on(messaging::receive(&self.store, &relay, since)) {
            Ok(report) => {
                if report.bundle_dirty {
                    let _ = block_on(messaging::refresh_bundle(&self.store, &relay));
                }
                self.reload();
                self.status_msg = match (report.messages.len(), report.warnings.first()) {
                    (0, None)    => "No new messages".into(),
                    (n, None)    => format!("{n} new message(s)"),
                    (n, Some(w)) => format!("{n} new message(s); {w}"),
                };
            }
            Err(e) => self.status_msg = format!("Refresh failed: {e:#}"),
        }
    }
}
