use std::any::Any;

use rand::RngCore;

use crate::ciphers::BiasedOneTimePad;
use crate::core::{
    validate_probability, Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle,
    Error, Result,
};

/// Likelihood attack specialized to the independent-bit biased key model.
///
/// For one-bit messages and `p = Pr[K=1]`, its success is `max(p, 1-p)` and
/// its advantage is `|p - 1/2|`. The implementation also handles byte strings
/// by comparing product-distribution log likelihoods.
pub struct BiasedKeyAdversary {
    pair: ChallengePair,
    probability_one: f64,
}

impl BiasedKeyAdversary {
    /// Constructs an attack using only the public bias parameter.
    pub fn new(pair: ChallengePair, probability_one: f64) -> Result<Self> {
        validate_probability(probability_one, "adversary key-bit bias")?;
        Ok(Self {
            pair,
            probability_one,
        })
    }

    /// Log probability of a candidate key under the biased independent-bit model.
    ///
    /// The weight is `p^ones (1-p)^zeros`; the degenerate bounds return
    /// negative infinity for impossible keys. Public so the terminal preview
    /// can display the same decision evidence a trial computes.
    pub fn log_key_probability(&self, key: &[u8]) -> f64 {
        let ones = key
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum::<usize>();
        let zeros = key.len() * 8 - ones;
        if self.probability_one == 0.0 {
            return if ones == 0 { 0.0 } else { f64::NEG_INFINITY };
        }
        if self.probability_one == 1.0 {
            return if zeros == 0 { 0.0 } else { f64::NEG_INFINITY };
        }
        ones as f64 * self.probability_one.ln() + zeros as f64 * (1.0 - self.probability_one).ln()
    }

    /// Log probabilities of the two keys implied by a challenge view.
    ///
    /// Derives `k0 = c XOR m0` and `k1 = c XOR m1` and returns
    /// `(log P[k0], log P[k1])`. This is the exact decision evidence each
    /// trial compares; the terminal preview displays the same values.
    pub fn key_log_likelihoods(&self, view: &ChallengeView<'_>) -> Result<(f64, f64)> {
        if view.ciphertext.body.len() != view.m0.len() || view.m0.len() != view.m1.len() {
            return Err(Error::InvalidCiphertext(
                "biased-OTP ciphertext and messages must have equal lengths".to_owned(),
            ));
        }
        let key0 = view
            .ciphertext
            .body
            .iter()
            .zip(view.m0)
            .map(|(ciphertext, message)| ciphertext ^ message)
            .collect::<Vec<_>>();
        let key1 = view
            .ciphertext
            .body
            .iter()
            .zip(view.m1)
            .map(|(ciphertext, message)| ciphertext ^ message)
            .collect::<Vec<_>>();
        Ok((
            self.log_key_probability(&key0),
            self.log_key_probability(&key1),
        ))
    }
}

struct Trial {
    pair: ChallengePair,
    probability_one: f64,
}

impl AdversaryTrial for Trial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool> {
        let adversary = BiasedKeyAdversary {
            pair: self.pair.clone(),
            probability_one: self.probability_one,
        };
        let (log0, log1) = adversary.key_log_likelihoods(view)?;
        if log0 == log1 {
            Ok(rng.next_u32() & 1 == 1)
        } else {
            Ok(log1 > log0)
        }
    }
}

impl Adversary for BiasedKeyAdversary {
    fn name(&self) -> &str {
        "Biased-key likelihood"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(Trial {
            pair: self.pair.clone(),
            probability_one: self.probability_one,
        })
    }

    fn validate(&self, cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()?;
        validate_probability(self.probability_one, "adversary key-bit bias")?;
        let actual = cipher
            .cipher()
            .as_any()
            .downcast_ref::<BiasedOneTimePad>()
            .ok_or_else(|| {
                Error::Incompatible(
                    "the biased-key adversary requires a biased one-time pad".to_owned(),
                )
            })?;
        if actual.probability_one() == self.probability_one {
            Ok(())
        } else {
            Err(Error::Incompatible(
                "adversary and cipher disagree about the key-bit bias".to_owned(),
            ))
        }
    }
}
