//! MAP message recovery for the biased one-time pad must agree empirically
//! with its closed form. Each trial samples a uniform message and an
//! independent biased key, applies [`map_recovery`], and compares the
//! empirical recovery rates with `max(p, 1-p)^(8n)` — the full-message rate
//! to five standard errors and the per-bit rate to three — and confirms at
//! `p = 1/2` that recovery is no better than uniform guessing.

use attack_games::analysis::{map_recovery, recovery_probability, RunningStats};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

const SIMULATION_SEED: u64 = 0x6d61_705f_7265_636f;
const TRIALS: usize = 100_000;

/// Samples a key byte with each bit one independently with probability `p`.
fn biased_key(rng: &mut ChaCha20Rng, p: f64, message_len: usize) -> Vec<u8> {
    (0..message_len)
        .map(|_| {
            (0..8)
                .map(|bit| u8::from(rng.gen_bool(p)) << bit)
                .fold(0u8, |byte, set| byte | set)
        })
        .collect()
}

/// Plays `trials` biased-OTP recoveries, returning the full-message
/// recovery statistics and the total number of bits and correct bits.
fn simulate(p: f64, message_len: usize, trials: usize) -> (RunningStats, u64, u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(SIMULATION_SEED);
    let mut full_recoveries = RunningStats::default();
    let mut correct_bits = 0u64;
    let mut total_bits = 0u64;
    for _ in 0..trials {
        let mut message = vec![0u8; message_len];
        rng.fill_bytes(&mut message);
        let key = biased_key(&mut rng, p, message_len);
        let ciphertext: Vec<u8> = message.iter().zip(&key).map(|(m, k)| m ^ k).collect();
        let recovered = map_recovery(p, &ciphertext)
            .expect("valid bias")
            .expect("unique MAP");
        full_recoveries.record(recovered == message);
        total_bits += (message_len * 8) as u64;
        correct_bits += message
            .iter()
            .zip(&recovered)
            .map(|(m, r)| u64::from((!(m ^ r)).count_ones()))
            .sum::<u64>();
    }
    (full_recoveries, correct_bits, total_bits)
}

#[test]
fn empirical_full_recovery_agrees_with_the_closed_form() {
    for (p, message_len) in [(0.25, 1usize), (0.9, 1), (0.75, 2)] {
        let (recoveries, _, _) = simulate(p, message_len, TRIALS);
        let rate = recoveries.winning_probability().unwrap();
        let expected = recovery_probability(p, message_len * 8).unwrap();
        // A five-standard-error normal bound: a 95% interval rejects roughly
        // one fixed seed in twenty per configuration by construction, while a
        // wrong exponent (for example bits vs bytes, or the wrong bias side)
        // lands dozens of standard errors away and is still caught at once.
        let sigma = (expected * (1.0 - expected) / TRIALS as f64).sqrt();
        assert!(
            (rate - expected).abs() <= 5.0 * sigma,
            "full recovery at p = {p}, {message_len} byte(s): rate {rate} is more than \
             five standard errors from {expected}"
        );
    }
}

#[test]
fn empirical_per_bit_recovery_agrees_with_max_bias() {
    for (p, message_len) in [(0.25, 1usize), (0.9, 1), (0.75, 2)] {
        let (_, correct_bits, total_bits) = simulate(p, message_len, TRIALS);
        let rate = correct_bits as f64 / total_bits as f64;
        let expected = f64::max(p, 1.0 - p);
        let sigma = (expected * (1.0 - expected) / total_bits as f64).sqrt();
        assert!(
            (rate - expected).abs() <= 3.0 * sigma,
            "per-bit recovery rate {rate} at p = {p} is more than three standard errors \
             from {expected}"
        );
    }
}

#[test]
fn unbiased_recovery_is_no_better_than_uniform_guessing() {
    let mut rng = ChaCha20Rng::seed_from_u64(SIMULATION_SEED);
    const MESSAGE_LEN: usize = 1;
    let mut guesses = RunningStats::default();
    for _ in 0..TRIALS {
        let mut message = vec![0u8; MESSAGE_LEN];
        rng.fill_bytes(&mut message);
        let key = biased_key(&mut rng, 0.5, MESSAGE_LEN);
        let ciphertext: Vec<u8> = message.iter().zip(&key).map(|(m, k)| m ^ k).collect();
        assert_eq!(map_recovery(0.5, &ciphertext).unwrap(), None);
        let mut guess = vec![0u8; MESSAGE_LEN];
        rng.fill_bytes(&mut guess);
        guesses.record(guess == message);
    }
    let expected = 0.5f64.powi((MESSAGE_LEN * 8) as i32);
    let interval = guesses.probability_confidence_interval().unwrap();
    assert!(
        interval.low <= expected && expected <= interval.high,
        "guessing at p = 0.5: expected {expected} outside the 95% Wilson interval [{}, {}]",
        interval.low,
        interval.high
    );
}
