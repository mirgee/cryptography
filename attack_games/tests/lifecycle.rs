use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use attack_games::adversaries::RandomAdversary;
use attack_games::ciphers::OneTimePad;
use attack_games::core::{ChallengePair, CipherBundle, Result, SecurityGame, TrialOutcome};
use attack_games::experiment::{ExperimentConfig, ExperimentHandle, WorkerEvent};
use attack_games::games::SemanticSecurityGame;
use rand::RngCore;

struct FirstTrialGate {
    started: Option<Sender<()>>,
    release: Option<Receiver<()>>,
}

impl SecurityGame for FirstTrialGate {
    fn name(&self) -> &str {
        "gated test game"
    }

    fn play_trial(
        &mut self,
        _challenger_rng: &mut dyn RngCore,
        _adversary_rng: &mut dyn RngCore,
    ) -> Result<TrialOutcome> {
        if let (Some(started), Some(release)) = (self.started.take(), self.release.take()) {
            started.send(()).unwrap();
            release.recv().unwrap();
        }
        Ok(TrialOutcome {
            won: true,
            challenge: ChallengePair::new(vec![0], vec![1]).unwrap(),
            ciphertext: attack_games::core::Ciphertext::new(vec![0]),
        })
    }
}

fn receive_until(
    handle: &ExperimentHandle,
    predicate: impl Fn(&WorkerEvent) -> bool,
) -> WorkerEvent {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(event) = handle.try_event() {
            if predicate(&event) {
                return event;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for worker event"
        );
        std::thread::yield_now();
    }
}

#[test]
fn pause_resume_cancel_and_restart_do_not_reset_or_block() {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let game = FirstTrialGate {
        started: Some(started_tx),
        release: Some(release_rx),
    };
    let handle =
        ExperimentHandle::spawn(Box::new(game), ExperimentConfig { trials: 3, seed: 7 }).unwrap();

    started_rx.recv().unwrap();
    handle.pause().unwrap();
    release_tx.send(()).unwrap();
    let paused = receive_until(&handle, |event| matches!(event, WorkerEvent::Paused(_)));
    assert_eq!(paused, WorkerEvent::Paused(stats_with(1)));

    handle.resume().unwrap();
    let completed = receive_until(&handle, |event| matches!(event, WorkerEvent::Completed(_)));
    assert_eq!(completed, WorkerEvent::Completed(stats_with(3)));
}

fn stats_with(trials: u64) -> attack_games::analysis::RunningStats {
    let mut stats = attack_games::analysis::RunningStats::default();
    for _ in 0..trials {
        stats.record(true);
    }
    stats
}

#[test]
fn cancellation_preserves_partial_results_and_real_game_can_restart() {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let game = FirstTrialGate {
        started: Some(started_tx),
        release: Some(release_rx),
    };
    let handle = ExperimentHandle::spawn(
        Box::new(game),
        ExperimentConfig {
            trials: 100,
            seed: 8,
        },
    )
    .unwrap();
    started_rx.recv().unwrap();
    handle.cancel().unwrap();
    release_tx.send(()).unwrap();
    let cancelled = receive_until(&handle, |event| matches!(event, WorkerEvent::Cancelled(_)));
    assert_eq!(cancelled, WorkerEvent::Cancelled(stats_with(1)));
    drop(handle);

    let make_game = || {
        let pair = ChallengePair::new(vec![0], vec![1]).unwrap();
        SemanticSecurityGame::new(
            CipherBundle::with_enumeration(OneTimePad::new(1)),
            Arc::new(RandomAdversary::new(pair)),
        )
        .unwrap()
    };
    let first = ExperimentHandle::spawn(
        Box::new(make_game()),
        ExperimentConfig {
            trials: 8,
            seed: 123,
        },
    )
    .unwrap();
    let first_result = receive_until(&first, |event| matches!(event, WorkerEvent::Completed(_)));
    drop(first);

    let second = ExperimentHandle::spawn(
        Box::new(make_game()),
        ExperimentConfig {
            trials: 8,
            seed: 123,
        },
    )
    .unwrap();
    let second_result = receive_until(&second, |event| matches!(event, WorkerEvent::Completed(_)));
    assert_eq!(first_result, second_result);
}
