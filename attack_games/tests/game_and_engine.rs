use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attack_games::adversaries::{
    BiasedKeyAdversary, LeakedBitAdversary, OptimalLikelihoodAdversary, RandomAdversary,
    RepeatingXorAdversary,
};
use attack_games::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use attack_games::core::{
    Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Result,
};
use attack_games::experiment::{Experiment, ExperimentConfig};
use attack_games::games::SemanticSecurityGame;
use rand::RngCore;

fn pair(m0: &[u8], m1: &[u8]) -> ChallengePair {
    ChallengePair::new(m0.to_vec(), m1.to_vec()).unwrap()
}

fn run(
    cipher: CipherBundle,
    adversary: Arc<dyn Adversary>,
    trials: u64,
    seed: u64,
) -> attack_games::experiment::ExperimentReport {
    let game = SemanticSecurityGame::new(cipher, adversary).unwrap();
    Experiment::new(Box::new(game), ExperimentConfig { trials, seed })
        .unwrap()
        .run_all()
        .unwrap()
}

#[test]
fn fixed_seeds_reproduce_every_public_trial() {
    let make = || {
        let cipher = CipherBundle::with_enumeration(OneTimePad::new(1));
        let adversary = Arc::new(RandomAdversary::new(pair(&[0], &[1])));
        run(cipher, adversary, 64, 0xdead_beef)
    };
    let first = make();
    let second = make();
    assert_eq!(first.stats, second.stats);
    assert_eq!(first.records.len(), 64);
    for (left, right) in first.records.iter().zip(&second.records) {
        assert_eq!(left.trial_index, right.trial_index);
        assert_eq!(left.outcome.won, right.outcome.won);
        assert_eq!(left.outcome.challenge, right.outcome.challenge);
        assert_eq!(left.outcome.ciphertext, right.outcome.ciphertext);
    }
}

#[test]
fn leaking_and_repeating_attacks_have_exact_unit_success() {
    let leaking = CipherBundle::with_enumeration(LeakedBitOneTimePad::new(1, 0).unwrap());
    let report = run(
        leaking,
        Arc::new(LeakedBitAdversary::new(pair(&[0], &[1]), 0)),
        64,
        11,
    );
    assert_eq!(report.stats.wins(), 64);
    assert_eq!(report.stats.advantage(), Some(0.5));

    let repeating = CipherBundle::with_enumeration(RepeatingByteXor::new(1, 2).unwrap());
    let report = run(
        repeating,
        Arc::new(RepeatingXorAdversary::new(pair(&[0, 0], &[0, 1]), 1).unwrap()),
        64,
        12,
    );
    assert_eq!(report.stats.wins(), 64);
    assert_eq!(report.stats.advantage(), Some(0.5));
}

#[test]
fn deterministic_bias_and_identity_attacks_have_exact_unit_success() {
    for probability in [0.0, 1.0] {
        let cipher = CipherBundle::with_enumeration(BiasedOneTimePad::new(1, probability).unwrap());
        let report = run(
            cipher.clone(),
            Arc::new(BiasedKeyAdversary::new(pair(&[0], &[1]), probability).unwrap()),
            32,
            20,
        );
        assert_eq!(report.stats.wins(), 32);
    }

    let identity = CipherBundle::with_enumeration(IdentityCipher::new(1));
    let optimal = Arc::new(OptimalLikelihoodAdversary::new(&identity, pair(&[0], &[1])).unwrap());
    let report = run(identity, optimal, 32, 21);
    assert_eq!(report.stats.wins(), 32);
}

#[test]
fn biased_one_bit_analysis_matches_closed_form() {
    for probability in [0.01, 0.25, 0.75, 0.99] {
        let cipher = BiasedOneTimePad::new(1, probability).unwrap();
        let d0 = attack_games::analysis::conditional_distribution(&cipher, &[0]).unwrap();
        let d1 = attack_games::analysis::conditional_distribution(&cipher, &[1]).unwrap();
        let analysis = attack_games::analysis::PairAnalysis::new(vec![0], vec![1], d0, d1);
        assert!((analysis.optimal_success - probability.max(1.0 - probability)).abs() < 1e-10);
        assert!((analysis.optimal_advantage - (probability - 0.5).abs()).abs() < 1e-10);
    }
}

struct CountingAdversary {
    fresh_trials: Arc<AtomicUsize>,
}

struct CountingTrial;

impl AdversaryTrial for CountingTrial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(pair(&[0], &[1]))
    }

    fn guess(&mut self, _view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool> {
        Ok(rng.next_u32() & 1 == 1)
    }
}

impl Adversary for CountingAdversary {
    fn name(&self) -> &str {
        "counting test adversary"
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        self.fresh_trials.fetch_add(1, Ordering::SeqCst);
        Box::new(CountingTrial)
    }

    fn validate(&self, _cipher: &CipherBundle) -> Result<()> {
        Ok(())
    }
}

#[test]
fn every_trial_gets_fresh_adversary_state() {
    let count = Arc::new(AtomicUsize::new(0));
    let adversary = Arc::new(CountingAdversary {
        fresh_trials: count.clone(),
    });
    let cipher = CipherBundle::with_enumeration(OneTimePad::new(1));
    let _ = run(cipher, adversary, 17, 99);
    assert_eq!(count.load(Ordering::SeqCst), 17);
}

#[test]
fn empirical_games_do_not_require_finite_enumeration() {
    let cipher = CipherBundle::new(IdentityCipher::new(1));
    assert!(cipher.enumerable().is_none());
    assert!(OptimalLikelihoodAdversary::new(&cipher, pair(&[0], &[1])).is_err());
    let report = run(
        cipher,
        Arc::new(RandomAdversary::new(pair(&[0], &[1]))),
        8,
        123,
    );
    assert_eq!(report.stats.trials(), 8);

    // Three bytes exceed the default exhaustive OTP key limit, but sampling
    // and encryption remain fully supported when no exact analysis is
    // requested.
    let large = CipherBundle::with_enumeration(OneTimePad::new(3));
    let report = run(
        large,
        Arc::new(RandomAdversary::new(pair(&[0, 0, 0], &[0, 0, 1]))),
        8,
        124,
    );
    assert_eq!(report.stats.trials(), 8);
}

#[test]
fn invalid_pairs_and_incompatible_adversaries_are_rejected() {
    assert!(ChallengePair::new(vec![0], vec![0, 1]).is_err());
    assert!(ChallengePair::new(vec![0], vec![0]).is_err());
    let otp = CipherBundle::with_enumeration(OneTimePad::new(1));
    let wrong = Arc::new(LeakedBitAdversary::new(pair(&[0], &[1]), 0));
    assert!(SemanticSecurityGame::new(otp, wrong).is_err());

    let otp = CipherBundle::with_enumeration(OneTimePad::new(1));
    assert!(Experiment::new(
        Box::new(
            SemanticSecurityGame::new(
                otp.clone(),
                Arc::new(RandomAdversary::new(pair(&[0], &[1])))
            )
            .unwrap()
        ),
        ExperimentConfig { trials: 0, seed: 0 },
    )
    .is_err());
}
