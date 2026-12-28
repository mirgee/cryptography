//! Interactive ratatui/crossterm interface.
//!
//! The terminal layer owns no cryptographic algorithms. It builds validated core
//! components, polls nonblocking experiment snapshots, and renders those actual
//! values alongside separately labelled exhaustive analysis.

mod app;
mod config;
mod preview;
mod render;
mod security;

pub use app::{App, ExactPair, ExactView, RunStatus, SecurityView, Tab};
pub use config::{AdversaryChoice, CipherChoice, ExperimentForm, Field};
pub use render::draw;

use std::io;
use std::time::Duration;

use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

/// Runs the interactive terminal until the user quits.
///
/// Raw mode and the alternate screen are restored on both normal and error exits.
pub fn run() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let result = event_loop(&mut terminal);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn event_loop(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    let mut app = App::new();
    while !app.should_quit {
        app.poll_worker();
        terminal.draw(|frame| draw(frame, &app))?;
        if event::poll(Duration::from_millis(40))? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key);
            }
        }
    }
    Ok(())
}
