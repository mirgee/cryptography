use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use crate::analysis::{
    check_perfect_secrecy, conditional_distribution, PairAnalysis, RunningStats,
    SecrecyCounterexample,
};
use crate::core::{Ciphertext, Result};
use crate::experiment::{ExperimentConfig, ExperimentHandle, WorkerEvent};
use crate::games::SemanticSecurityGame;

use super::config::ExperimentForm;

const FULL_MESSAGE_LIMIT: usize = 256;

/// Top-level terminal pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    /// Configuration and empirical charts.
    Experiment,
    /// Exhaustive distributions and secrecy checks.
    ExactAnalysis,
    /// Keybindings and mathematical interpretation.
    Help,
}

/// User-visible experiment lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// No run has started.
    Idle,
    /// Trials are being executed.
    Running,
    /// Execution is suspended between trials.
    Paused,
    /// All requested trials finished.
    Completed,
    /// Execution stopped early.
    Cancelled,
    /// A component or worker error occurred.
    Failed,
}

impl RunStatus {
    /// Fixed label shown in the title bar.
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    /// Whether configuration changes should be locked.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }
}

/// Full-space perfect-secrecy result, or a documented enumeration limitation.
#[derive(Clone, Debug)]
pub enum SecrecyView {
    /// Every distribution matched the reference distribution.
    Perfect {
        /// Number of messages checked.
        messages: usize,
    },
    /// A concrete full-space counterexample.
    NotPerfect {
        /// Number of messages in the finite space.
        messages: usize,
        /// Probability witness.
        counterexample: SecrecyCounterexample,
    },
    /// The full space exceeded its limit or could not be analyzed.
    Unavailable(String),
}

/// All data required by the exact-analysis terminal page.
#[derive(Clone, Debug)]
pub struct ExactView {
    /// Public challenge messages.
    pub pair: crate::core::ChallengePair,
    /// Exhaustive pair comparison.
    pub analysis: PairAnalysis,
    /// Full finite-space secrecy result.
    pub secrecy: SecrecyView,
}

/// Nonblocking terminal application state.
pub struct App {
    /// Mutable configuration form.
    pub form: ExperimentForm,
    /// Current page.
    pub tab: Tab,
    /// Current worker lifecycle state.
    pub status: RunStatus,
    /// Latest actual completed-trial statistics.
    pub stats: RunningStats,
    /// Progress points used directly by the charts.
    pub history: Vec<RunningStats>,
    /// Exact optimal advantage for the configured challenge pair.
    pub theoretical_advantage: Option<f64>,
    /// Lazily computed exhaustive view.
    pub exact: Option<ExactView>,
    /// Most recent validation or runtime error.
    pub last_error: Option<String>,
    /// First displayed ciphertext in distribution tables.
    pub distribution_offset: usize,
    /// Configured total for chart x-axes.
    pub total_trials: u64,
    /// Actual seed, including a generated one, for reproducibility.
    pub active_seed: Option<u64>,
    /// Set when the user requests terminal exit.
    pub should_quit: bool,
    worker: Option<ExperimentHandle>,
    last_launch: Option<(ExperimentForm, u64)>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    /// Creates an idle application with safe one-byte OTP defaults.
    pub fn new() -> Self {
        Self {
            form: ExperimentForm::default(),
            tab: Tab::Experiment,
            status: RunStatus::Idle,
            stats: RunningStats::default(),
            history: Vec::new(),
            theoretical_advantage: None,
            exact: None,
            last_error: None,
            distribution_offset: 0,
            total_trials: 1_000,
            active_seed: None,
            should_quit: false,
            worker: None,
            last_launch: None,
        }
    }

    /// Starts the current form. A blank seed uses fresh OS randomness.
    pub fn start_current(&mut self) {
        if self.status.is_active() {
            self.last_error =
                Some("an experiment is already active; press r to restart".to_owned());
            return;
        }
        let form = self.form.clone();
        let seed = match form.build() {
            Ok(configuration) => configuration.seed.unwrap_or_else(random_seed),
            Err(error) => {
                self.last_error = Some(error.to_string());
                return;
            }
        };
        self.start_form(form, seed);
    }

    /// Repeats the last validated form and actual seed, even after cancellation.
    pub fn restart(&mut self) {
        if let Some((form, seed)) = self.last_launch.clone() {
            self.form = form.clone();
            self.start_form(form, seed);
        } else {
            self.last_error = Some("there is no previous experiment to repeat".to_owned());
        }
    }

    fn start_form(&mut self, form: ExperimentForm, seed: u64) {
        let result = (|| -> Result<(SemanticSecurityGame, ExperimentConfig, Option<f64>)> {
            let configuration = form.build()?;
            let theoretical = configuration.cipher.enumerable().and_then(|cipher| {
                let d0 = conditional_distribution(cipher.as_ref(), &configuration.pair.m0).ok()?;
                let d1 = conditional_distribution(cipher.as_ref(), &configuration.pair.m1).ok()?;
                Some(
                    PairAnalysis::new(
                        configuration.pair.m0.clone(),
                        configuration.pair.m1.clone(),
                        d0,
                        d1,
                    )
                    .optimal_advantage,
                )
            });
            let game = SemanticSecurityGame::new(configuration.cipher, configuration.adversary)?;
            Ok((
                game,
                ExperimentConfig {
                    trials: configuration.trials,
                    seed,
                },
                theoretical,
            ))
        })();

        match result {
            Ok((game, config, theoretical)) => {
                // Cancellation and join happen only after the replacement config
                // has validated, so an invalid edit cannot destroy a valid old run.
                self.worker.take();
                match ExperimentHandle::spawn(Box::new(game), config) {
                    Ok(worker) => {
                        self.worker = Some(worker);
                        self.form = form.clone();
                        self.last_launch = Some((form, seed));
                        self.status = RunStatus::Running;
                        self.stats = RunningStats::default();
                        self.history.clear();
                        self.total_trials = config.trials;
                        self.active_seed = Some(seed);
                        self.theoretical_advantage = theoretical;
                        self.exact = None;
                        self.last_error = None;
                        self.distribution_offset = 0;
                    }
                    Err(error) => self.last_error = Some(error.to_string()),
                }
            }
            Err(error) => self.last_error = Some(error.to_string()),
        }
    }

    /// Requests pause for a running experiment.
    pub fn pause(&mut self) {
        if self.status == RunStatus::Running {
            if let Some(worker) = &self.worker {
                if let Err(error) = worker.pause() {
                    self.last_error = Some(error);
                }
            }
        }
    }

    /// Requests resume without changing deterministic streams or statistics.
    pub fn resume(&mut self) {
        if self.status == RunStatus::Paused {
            if let Some(worker) = &self.worker {
                if let Err(error) = worker.resume() {
                    self.last_error = Some(error);
                }
            }
        }
    }

    /// Requests cancellation and preserves partial results.
    pub fn cancel(&mut self) {
        if self.status.is_active() {
            if let Some(worker) = &self.worker {
                if let Err(error) = worker.cancel() {
                    self.last_error = Some(error);
                }
            }
        }
    }

    /// Drains all available worker events without blocking terminal redraws.
    pub fn poll_worker(&mut self) {
        loop {
            let event = self.worker.as_ref().and_then(ExperimentHandle::try_event);
            let Some(event) = event else {
                break;
            };
            match event {
                WorkerEvent::Progress(stats) => self.record_stats(stats),
                WorkerEvent::Paused(stats) => {
                    self.record_stats(stats);
                    self.status = RunStatus::Paused;
                }
                WorkerEvent::Resumed(stats) => {
                    self.record_stats(stats);
                    self.status = RunStatus::Running;
                }
                WorkerEvent::Completed(stats) => {
                    self.record_stats(stats);
                    self.status = RunStatus::Completed;
                }
                WorkerEvent::Cancelled(stats) => {
                    self.record_stats(stats);
                    self.status = RunStatus::Cancelled;
                }
                WorkerEvent::Failed(error) => {
                    self.status = RunStatus::Failed;
                    self.last_error = Some(error);
                }
            }
        }
    }

    fn record_stats(&mut self, stats: RunningStats) {
        self.stats = stats;
        if stats.trials() == 0 {
            return;
        }
        if self
            .history
            .last()
            .is_some_and(|previous| previous.trials() == stats.trials())
        {
            *self.history.last_mut().expect("last element exists") = stats;
        } else {
            self.history.push(stats);
        }
    }

    /// Recomputes exhaustive pair distributions and the full-space secrecy check.
    pub fn refresh_exact(&mut self) {
        let result = (|| -> Result<ExactView> {
            let configuration = self.form.build()?;
            let cipher = configuration.cipher.enumerable().ok_or_else(|| {
                crate::core::Error::Incompatible(
                    "this cipher has no enumerable exact-analysis capability".to_owned(),
                )
            })?;
            let d0 = conditional_distribution(cipher.as_ref(), &configuration.pair.m0)?;
            let d1 = conditional_distribution(cipher.as_ref(), &configuration.pair.m1)?;
            let analysis = PairAnalysis::new(
                configuration.pair.m0.clone(),
                configuration.pair.m1.clone(),
                d0,
                d1,
            );
            let secrecy = match check_perfect_secrecy(cipher.as_ref(), FULL_MESSAGE_LIMIT) {
                Ok(report) => match report.counterexample {
                    Some(counterexample) => SecrecyView::NotPerfect {
                        messages: report.messages_checked,
                        counterexample,
                    },
                    None => SecrecyView::Perfect {
                        messages: report.messages_checked,
                    },
                },
                Err(error) => SecrecyView::Unavailable(error.to_string()),
            };
            self.theoretical_advantage = Some(analysis.optimal_advantage);
            Ok(ExactView {
                pair: configuration.pair,
                analysis,
                secrecy,
            })
        })();
        match result {
            Ok(exact) => {
                self.exact = Some(exact);
                self.last_error = None;
            }
            Err(error) => {
                self.exact = None;
                self.last_error = Some(error.to_string());
            }
        }
    }

    /// Handles one terminal key event. Global commands never interrupt text edits.
    pub fn handle_key(&mut self, key: crossterm::event::KeyEvent) {
        use crossterm::event::KeyCode;

        if self.form.editing {
            match key.code {
                KeyCode::Enter => {
                    self.form.commit_edit();
                    self.exact = None;
                    self.theoretical_advantage = None;
                }
                KeyCode::Esc => self.form.cancel_edit(),
                KeyCode::Backspace => self.form.backspace(),
                KeyCode::Char(character) => self.form.push_char(character),
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Tab => self.select_tab(match self.tab {
                Tab::Experiment => Tab::ExactAnalysis,
                Tab::ExactAnalysis => Tab::Help,
                Tab::Help => Tab::Experiment,
            }),
            KeyCode::Char('1') => self.select_tab(Tab::Experiment),
            KeyCode::Char('2') => self.select_tab(Tab::ExactAnalysis),
            KeyCode::Char('3') => self.select_tab(Tab::Help),
            KeyCode::Char('s') => self.start_current(),
            KeyCode::Char('p') => {
                if self.status == RunStatus::Paused {
                    self.resume();
                } else {
                    self.pause();
                }
            }
            KeyCode::Char('c') => self.cancel(),
            KeyCode::Char('r') => self.restart(),
            KeyCode::Char('x') => self.refresh_exact(),
            KeyCode::Up if self.tab == Tab::Experiment => self.form.select_previous(),
            KeyCode::Down if self.tab == Tab::Experiment => self.form.select_next(),
            KeyCode::Left | KeyCode::Right if self.tab == Tab::ExactAnalysis => {
                if key.code == KeyCode::Left {
                    self.distribution_offset = self.distribution_offset.saturating_sub(1);
                } else {
                    self.distribution_offset = self.distribution_offset.saturating_add(1);
                }
            }
            KeyCode::Left | KeyCode::Right
                if self.tab == Tab::Experiment && !self.status.is_active() =>
            {
                if self.form.cycle_selected(key.code == KeyCode::Right) {
                    self.exact = None;
                    self.theoretical_advantage = None;
                }
            }
            KeyCode::Enter if self.tab == Tab::Experiment && !self.status.is_active() => {
                self.form.begin_edit();
            }
            _ => {}
        }
    }

    fn select_tab(&mut self, tab: Tab) {
        self.tab = tab;
        if tab == Tab::ExactAnalysis && self.exact.is_none() {
            self.refresh_exact();
        }
    }

    /// Ciphertext ordering shared by both exact visualizations.
    pub fn visible_ciphertexts(&self) -> Vec<Ciphertext> {
        let Some(exact) = &self.exact else {
            return Vec::new();
        };
        let mut ciphertexts = exact
            .analysis
            .distribution0
            .probabilities()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        ciphertexts.extend(exact.analysis.distribution1.probabilities().keys().cloned());
        ciphertexts.sort();
        ciphertexts.dedup();
        ciphertexts
    }
}

fn random_seed() -> u64 {
    // Seed generation is outside the deterministic experiment. Once chosen, the
    // actual value is displayed and retained for exact repetition.
    ChaCha20Rng::from_entropy().next_u64()
}

#[cfg(test)]
mod tests {
    use crossterm::event::{KeyCode, KeyEvent};

    use super::{App, RunStatus, Tab};

    #[test]
    fn text_editing_does_not_trigger_global_commands() {
        let mut app = App::new();
        app.form.selected = crate::tui::Field::Seed;
        app.form.begin_edit();
        app.handle_key(KeyEvent::from(KeyCode::Char('1')));
        app.handle_key(KeyEvent::from(KeyCode::Char('2')));
        app.handle_key(KeyEvent::from(KeyCode::Char('q')));
        assert_eq!(app.form.seed, "12");
        assert!(!app.should_quit);
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        app.handle_key(KeyEvent::from(KeyCode::Char('2')));
        assert_eq!(app.tab, Tab::ExactAnalysis);
    }

    #[test]
    fn deterministic_run_completes_and_can_be_repeated() {
        let mut app = App::new();
        app.form.seed = "91".to_owned();
        app.form.trials = "32".to_owned();
        app.start_current();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.status != RunStatus::Completed {
            app.poll_worker();
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        let first = app.history.clone();
        assert_eq!(first.last().unwrap().trials(), 32);
        app.restart();
        while app.status != RunStatus::Completed {
            app.poll_worker();
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(app.history, first);
    }
}
