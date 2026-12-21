//! Reproducible trial execution and nonblocking worker lifecycle.

mod controller;
mod engine;

pub use controller::{ExperimentHandle, WorkerCommand, WorkerEvent};
pub use engine::{Experiment, ExperimentConfig, ExperimentReport, TrialRecord};
