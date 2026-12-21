use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::{self, JoinHandle};

use crate::analysis::RunningStats;
use crate::core::{Result, SecurityGame};

use super::{Experiment, ExperimentConfig};

/// Commands accepted by an experiment worker between independent trials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerCommand {
    /// Stop before the next trial until resumed or cancelled.
    Pause,
    /// Continue a paused run with its original deterministic trial schedule.
    Resume,
    /// Permanently stop this run.
    Cancel,
}

/// State updates emitted by the worker; all contain actual completed statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerEvent {
    /// A new throttled progress point.
    Progress(RunningStats),
    /// The worker has paused.
    Paused(RunningStats),
    /// The worker has resumed the same run.
    Resumed(RunningStats),
    /// Every requested trial completed.
    Completed(RunningStats),
    /// The run stopped early after cancellation.
    Cancelled(RunningStats),
    /// A runtime component error ended the run.
    Failed(String),
}

/// Owning handle for a nonblocking experiment worker.
///
/// Dropping the handle cancels and joins the worker, so restarting cannot leave
/// an old experiment running in the background.
pub struct ExperimentHandle {
    commands: Sender<WorkerCommand>,
    events: Receiver<WorkerEvent>,
    join: Option<JoinHandle<()>>,
}

impl ExperimentHandle {
    /// Spawns a worker and returns immediately.
    pub fn spawn(game: Box<dyn SecurityGame>, config: ExperimentConfig) -> Result<Self> {
        let experiment = Experiment::new(game, config)?;
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let join = thread::Builder::new()
            .name("attack-game-experiment".to_owned())
            .spawn(move || run_worker(experiment, command_rx, event_tx))
            .map_err(|error| {
                crate::core::Error::InvalidParameter(format!(
                    "could not spawn experiment worker: {error}"
                ))
            })?;
        Ok(Self {
            commands: command_tx,
            events: event_rx,
            join: Some(join),
        })
    }

    /// Requests pause; the event confirms when the current trial has finished.
    pub fn pause(&self) -> std::result::Result<(), String> {
        self.commands
            .send(WorkerCommand::Pause)
            .map_err(|error| error.to_string())
    }

    /// Requests resume without resetting the trial index or statistics.
    pub fn resume(&self) -> std::result::Result<(), String> {
        self.commands
            .send(WorkerCommand::Resume)
            .map_err(|error| error.to_string())
    }

    /// Requests cancellation; partial statistics remain available.
    pub fn cancel(&self) -> std::result::Result<(), String> {
        self.commands
            .send(WorkerCommand::Cancel)
            .map_err(|error| error.to_string())
    }

    /// Nonblocking event receive used during terminal redraws.
    pub fn try_event(&self) -> Option<WorkerEvent> {
        self.events.try_recv().ok()
    }
}

impl Drop for ExperimentHandle {
    fn drop(&mut self) {
        let _ = self.commands.send(WorkerCommand::Cancel);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn run_worker(
    mut experiment: Experiment,
    commands: Receiver<WorkerCommand>,
    events: Sender<WorkerEvent>,
) {
    let total = experiment.config().trials;
    let progress_stride = total.div_ceil(1_000).max(1);
    let mut paused = false;

    loop {
        if paused {
            match commands.recv() {
                Ok(WorkerCommand::Resume) => {
                    paused = false;
                    if events
                        .send(WorkerEvent::Resumed(experiment.stats()))
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(WorkerCommand::Cancel) | Err(_) => {
                    let _ = events.send(WorkerEvent::Cancelled(experiment.stats()));
                    return;
                }
                Ok(WorkerCommand::Pause) => {}
            }
            continue;
        }

        let mut cancel = false;
        loop {
            match commands.try_recv() {
                Ok(WorkerCommand::Pause) => {
                    paused = true;
                    if events
                        .send(WorkerEvent::Paused(experiment.stats()))
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(WorkerCommand::Resume) => {}
                Ok(WorkerCommand::Cancel) => {
                    cancel = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        if cancel {
            let _ = events.send(WorkerEvent::Cancelled(experiment.stats()));
            return;
        }
        if paused {
            continue;
        }

        match experiment.run_next() {
            Ok(Some(_)) => {
                let stats = experiment.stats();
                let should_report =
                    stats.trials() % progress_stride == 0 || stats.trials() == total;
                if should_report && events.send(WorkerEvent::Progress(stats)).is_err() {
                    return;
                }
            }
            Ok(None) => {
                let _ = events.send(WorkerEvent::Completed(experiment.stats()));
                return;
            }
            Err(error) => {
                let _ = events.send(WorkerEvent::Failed(error.to_string()));
                return;
            }
        }
    }
}
