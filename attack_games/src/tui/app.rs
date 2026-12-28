use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use crate::analysis::{
    check_perfect_security, conditional_distribution, pair_report, security_certificate,
    AnalyticPairReport, PairAnalysis, RunningStats, SecurityCertificate, SecurityCounterexample,
};
use crate::core::{Ciphertext, DistributionModel, Result};
use crate::experiment::{ExperimentConfig, ExperimentHandle, WorkerEvent};
use crate::games::SemanticSecurityGame;

use super::config::ExperimentForm;
use super::preview::ExampleView;

const FULL_MESSAGE_LIMIT: usize = 256;

/// Top-level terminal pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    /// Component selection and a deterministic example.
    Configuration,
    /// Empirical charts for the current or previous run.
    Experiment,
    /// Security summary, exhaustive distributions, and exact checks.
    ExactAnalysis,
}

impl Tab {
    /// Short screen name shown in the header.
    pub fn label(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Experiment => "experiment",
            Self::ExactAnalysis => "security",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Configuration => Self::Experiment,
            Self::Experiment => Self::ExactAnalysis,
            Self::ExactAnalysis => Self::Configuration,
        }
    }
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

/// Full-space perfect-security result, or a documented enumeration limitation.
#[derive(Clone, Debug)]
pub enum SecurityView {
    /// Every enumerated distribution matched the reference distribution.
    Perfect {
        /// Number of messages checked.
        messages: usize,
    },
    /// A concrete full-space counterexample from enumeration.
    NotPerfect {
        /// Number of messages in the finite space.
        messages: usize,
        /// Probability witness.
        counterexample: SecurityCounterexample,
    },
    /// The full space exceeded its limit or could not be analyzed.
    Unavailable(String),
    /// Analytic proof covering the entire message space, without enumeration.
    ProvenPerfect {
        /// The structural argument.
        reason: String,
    },
    /// Analytic counterexample over the entire message space.
    ProvenInsecure {
        /// Probability witness.
        counterexample: SecurityCounterexample,
        /// Why the construction cannot hide its messages.
        reason: String,
    },
}

/// Exact pair analysis in either representation.
#[derive(Clone, Debug)]
pub enum ExactPair {
    /// Exhaustively enumerated conditional distributions.
    Enumerated(PairAnalysis),
    /// A compact analytic model evaluated in closed form.
    Analytic {
        /// Structural description of the conditional distributions.
        model: DistributionModel,
        /// Pairwise total variation, advantage, and witness.
        report: AnalyticPairReport,
    },
}

impl ExactPair {
    /// Optimal bit-guessing advantage for the selected challenge pair.
    fn optimal_advantage(&self) -> f64 {
        match self {
            Self::Enumerated(analysis) => analysis.optimal_advantage,
            Self::Analytic { report, .. } => report.optimal_advantage,
        }
    }
}

/// All data required by the exact-analysis terminal page.
#[derive(Clone, Debug)]
pub struct ExactView {
    /// Public challenge messages.
    pub pair: crate::core::ChallengePair,
    /// Exact pair comparison.
    pub analysis: ExactPair,
    /// Full finite-space security result.
    pub security: SecurityView,
}

/// Nonblocking terminal application state.
pub struct App {
    /// Mutable configuration form.
    pub form: ExperimentForm,
    /// Deterministic illustration built from the last committed configuration.
    pub example: Option<ExampleView>,
    /// Persistent reason the current form cannot start, or `None` when valid.
    pub config_error: Option<String>,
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
        let mut app = Self {
            form: ExperimentForm::default(),
            example: None,
            config_error: None,
            tab: Tab::Configuration,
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
        };
        app.refresh_preview();
        app.refresh_config_status();
        app
    }

    /// Starts the current form. A blank seed uses fresh OS randomness.
    pub fn start_current(&mut self) {
        if self.status.is_active() {
            self.last_error =
                Some("an experiment is already active; press r to restart".to_owned());
            return;
        }
        let form = self.form.clone();
        self.refresh_config_status();
        let seed = match form.build() {
            Ok(configuration) => configuration.seed.unwrap_or_else(random_seed),
            Err(_) => return, // the reason is already shown as `config_error`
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
                let enumerated = (|| -> Option<f64> {
                    let d0 =
                        conditional_distribution(cipher.as_ref(), &configuration.pair.m0).ok()?;
                    let d1 =
                        conditional_distribution(cipher.as_ref(), &configuration.pair.m1).ok()?;
                    Some(
                        PairAnalysis::new(
                            configuration.pair.m0.clone(),
                            configuration.pair.m1.clone(),
                            d0,
                            d1,
                        )
                        .optimal_advantage,
                    )
                })();
                enumerated.or_else(|| {
                    cipher.analytic_model().map(|model| {
                        pair_report(&model, &configuration.pair.m0, &configuration.pair.m1)
                            .optimal_advantage
                    })
                })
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
                        self.tab = Tab::Experiment;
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

    /// Rebuilds the fixed-seed configuration illustration after a committed edit.
    pub fn refresh_preview(&mut self) {
        self.example = ExampleView::build_with_fallback(&self.form).ok();
    }

    /// Recomputes whether the current form can start.
    ///
    /// This runs the full validation including game-level checks such as the
    /// leaked-bit pair constraint, so the reason is visible before `s` is
    /// pressed and starting is effectively disabled while it remains set.
    pub fn refresh_config_status(&mut self) {
        self.config_error = match self.form.build() {
            Ok(configuration) => {
                match SemanticSecurityGame::new(configuration.cipher, configuration.adversary) {
                    Ok(_) => None,
                    Err(error) => Some(error.to_string()),
                }
            }
            Err(error) => Some(error.to_string()),
        };
    }

    /// Configuration associated with the latest run, or the current form before one.
    pub fn run_form(&self) -> &ExperimentForm {
        self.last_launch
            .as_ref()
            .map(|(form, _)| form)
            .unwrap_or(&self.form)
    }

    /// Recomputes exact pair distributions and the full-space security check.
    ///
    /// Pair analysis prefers exhaustive enumeration while the key space fits
    /// the configured limit, and falls back to the cipher's analytic model for
    /// larger spaces. The whole-space security verdict uses the analytic
    /// certificate whenever a model exists, since it covers the entire
    /// `256^n` message space instead of a small enumerated prefix.
    pub fn refresh_exact(&mut self) {
        let result = (|| -> Result<ExactView> {
            let configuration = self.form.build()?;
            let cipher = configuration.cipher.enumerable().ok_or_else(|| {
                crate::core::Error::Incompatible(
                    "this cipher has no enumerable exact-analysis capability".to_owned(),
                )
            })?;
            let model = cipher.analytic_model();
            let pair = configuration.pair.clone();
            let analysis = match (|| -> Result<PairAnalysis> {
                let d0 = conditional_distribution(cipher.as_ref(), &pair.m0)?;
                let d1 = conditional_distribution(cipher.as_ref(), &pair.m1)?;
                Ok(PairAnalysis::new(pair.m0.clone(), pair.m1.clone(), d0, d1))
            })() {
                Ok(pair_analysis) => ExactPair::Enumerated(pair_analysis),
                Err(error) => match &model {
                    Some(model) => ExactPair::Analytic {
                        report: pair_report(model, &pair.m0, &pair.m1),
                        model: model.clone(),
                    },
                    None => return Err(error),
                },
            };
            let security = match &model {
                Some(model) => match security_certificate(model) {
                    SecurityCertificate::Perfect { reason } => {
                        SecurityView::ProvenPerfect { reason }
                    }
                    SecurityCertificate::Insecure {
                        counterexample,
                        reason,
                    } => SecurityView::ProvenInsecure {
                        counterexample,
                        reason,
                    },
                },
                None => match check_perfect_security(cipher.as_ref(), FULL_MESSAGE_LIMIT) {
                    Ok(report) => match report.counterexample {
                        Some(counterexample) => SecurityView::NotPerfect {
                            messages: report.messages_checked,
                            counterexample,
                        },
                        None => SecurityView::Perfect {
                            messages: report.messages_checked,
                        },
                    },
                    Err(error) => SecurityView::Unavailable(error.to_string()),
                },
            };
            self.theoretical_advantage = Some(analysis.optimal_advantage());
            Ok(ExactView {
                pair: configuration.pair,
                analysis,
                security,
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
                    self.refresh_preview();
                    self.refresh_config_status();
                }
                KeyCode::Esc => {
                    self.form.cancel_edit();
                    self.refresh_preview();
                    self.refresh_config_status();
                }
                KeyCode::Backspace => self.form.backspace(),
                KeyCode::Char(character) => self.form.push_char(character),
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Tab => {
                let mut next = self.tab.next();
                if next == Tab::Configuration && self.status.is_active() {
                    next = Tab::Experiment;
                }
                self.select_tab(next);
            }
            KeyCode::Char('1') => self.select_tab(Tab::Configuration),
            KeyCode::Char('2') => self.select_tab(Tab::Experiment),
            KeyCode::Char('3') => self.select_tab(Tab::ExactAnalysis),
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
            KeyCode::Up if self.tab == Tab::Configuration => self.form.select_previous(),
            KeyCode::Down if self.tab == Tab::Configuration => self.form.select_next(),
            KeyCode::Left | KeyCode::Right
                if self.tab == Tab::ExactAnalysis
                    && self.exact.as_ref().is_some_and(|exact| {
                        matches!(exact.analysis, ExactPair::Enumerated(_))
                    }) =>
            {
                if key.code == KeyCode::Left {
                    self.distribution_offset = self.distribution_offset.saturating_sub(1);
                } else {
                    self.distribution_offset = self.distribution_offset.saturating_add(1);
                }
            }
            KeyCode::Left | KeyCode::Right
                if self.tab == Tab::Configuration && !self.status.is_active() =>
            {
                if self.form.cycle_selected(key.code == KeyCode::Right) {
                    self.exact = None;
                    self.theoretical_advantage = None;
                    self.refresh_preview();
                    self.refresh_config_status();
                }
            }
            KeyCode::Enter if self.tab == Tab::Configuration && !self.status.is_active() => {
                self.form.begin_edit();
                if self.form.editing {
                    self.example = None;
                }
            }
            _ => {}
        }
    }

    fn select_tab(&mut self, tab: Tab) {
        if tab == Tab::Configuration && self.status.is_active() {
            self.last_error =
                Some("configuration is locked while a run is active; cancel it first".to_owned());
            return;
        }
        self.tab = tab;
        match tab {
            Tab::Configuration => {
                self.refresh_preview();
                self.refresh_config_status();
            }
            Tab::ExactAnalysis if self.exact.is_none() => self.refresh_exact(),
            _ => {}
        }
    }

    /// Ciphertext ordering shared by the enumerated exact visualizations.
    ///
    /// Analytic views have no enumerable support, so this is empty for them.
    pub fn visible_ciphertexts(&self) -> Vec<Ciphertext> {
        let Some(exact) = &self.exact else {
            return Vec::new();
        };
        let ExactPair::Enumerated(analysis) = &exact.analysis else {
            return Vec::new();
        };
        let mut ciphertexts = analysis
            .distribution0
            .probabilities()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        ciphertexts.extend(analysis.distribution1.probabilities().keys().cloned());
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
    fn invalid_commit_disables_start_until_fixed() {
        let mut app = App::new();
        app.form.selected = crate::tui::Field::Trials;
        app.form.begin_edit();
        app.form.backspace();
        app.form.backspace();
        app.form.backspace();
        app.form.backspace();
        app.form.push_char('0');
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(app
            .config_error
            .as_deref()
            .unwrap()
            .contains("trial count must be positive"));
        app.start_current();
        assert_eq!(app.status, RunStatus::Idle);
        assert_eq!(app.tab, Tab::Configuration);
        assert!(app.last_error.is_none());

        app.form.selected = crate::tui::Field::Trials;
        app.form.begin_edit();
        app.form.backspace();
        app.form.push_char('5');
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(app.config_error.is_none());
    }

    #[test]
    fn leaked_bit_pair_constraint_is_reported_without_running() {
        let mut app = App::new();
        app.form.cipher = crate::tui::CipherChoice::LeakedBitOtp;
        app.form.adversary = crate::tui::AdversaryChoice::LeakedBit;
        app.form.parameter = "0".to_owned();
        app.form.m0 = "00".to_owned();
        app.form.m1 = "02".to_owned();
        app.refresh_config_status();
        assert!(app
            .config_error
            .as_deref()
            .unwrap()
            .contains("differ at the leaked bit"));
        app.start_current();
        assert_eq!(app.status, RunStatus::Idle);
    }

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
        app.handle_key(KeyEvent::from(KeyCode::Char('3')));
        assert_eq!(app.tab, Tab::ExactAnalysis);
    }

    #[test]
    fn arrow_keys_nudge_message_length_without_entering_edit_mode() {
        let mut app = App::new();
        app.form.selected = crate::tui::Field::MessageLength;
        app.handle_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(app.form.message_len, "2");
        assert!(app.config_error.is_none());
        app.handle_key(KeyEvent::from(KeyCode::Left));
        assert_eq!(app.form.message_len, "1");

        // Arrows leave the typing buffer alone while a field is being edited.
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(app.form.editing);
        app.handle_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(app.form.message_len, "1");
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert!(!app.form.editing);
    }

    #[test]
    fn arrow_keys_nudge_bias_probability_by_a_tenth() {
        let mut app = App::new();
        app.form.cipher = crate::tui::CipherChoice::BiasedOneTimePad;
        app.form.parameter = "0.5".to_owned();
        app.form.selected = crate::tui::Field::CipherParameter;
        app.handle_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(app.form.parameter, "0.6");
        assert!(app.config_error.is_none());
        app.handle_key(KeyEvent::from(KeyCode::Left));
        assert_eq!(app.form.parameter, "0.5");
    }

    #[test]
    fn active_run_locks_the_configuration_screen() {
        let mut app = App::new();
        app.tab = Tab::Experiment;
        app.status = RunStatus::Running;
        app.handle_key(KeyEvent::from(KeyCode::Char('1')));
        assert_eq!(app.tab, Tab::Experiment);
        assert!(app.last_error.unwrap().contains("configuration is locked"));
    }

    #[test]
    fn deterministic_run_completes_and_can_be_repeated() {
        let mut app = App::new();
        app.form.seed = "91".to_owned();
        app.form.trials = "32".to_owned();
        assert_eq!(app.tab, Tab::Configuration);
        app.start_current();
        assert_eq!(app.tab, Tab::Experiment);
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
