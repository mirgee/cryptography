use std::any::Any;

use rand::RngCore;

use crate::ciphers::RepeatingByteXor;
use crate::core::{
    Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Error, Result,
};

/// Tests whether each message can explain the ciphertext with one repeated key.
///
/// If only one message is consistent with all key-repetition constraints, its
/// bit is returned. If both or neither likelihood ordering is possible, ties
/// are random; an actually inconsistent challenge is reported as an error.
pub struct RepeatingXorAdversary {
    pair: ChallengePair,
    key_len: usize,
}

impl RepeatingXorAdversary {
    /// Uses the public repeated-key length and a fixed challenge pair.
    pub fn new(pair: ChallengePair, key_len: usize) -> Result<Self> {
        if key_len == 0 {
            return Err(Error::InvalidParameter(
                "adversary key length must be positive".to_owned(),
            ));
        }
        Ok(Self { pair, key_len })
    }

    /// Whether a message satisfies every repeated-key slot in the view.
    ///
    /// Public so the terminal preview can display the same per-candidate
    /// decision evidence a trial computes.
    pub fn is_possible(&self, view: &ChallengeView<'_>, message: &[u8]) -> bool {
        if view.ciphertext.body.len() != message.len() {
            return false;
        }
        let mut candidate_key = vec![None; self.key_len];
        for (index, (ciphertext, plaintext)) in view.ciphertext.body.iter().zip(message).enumerate()
        {
            let key_byte = ciphertext ^ plaintext;
            let slot = &mut candidate_key[index % self.key_len];
            if let Some(previous) = slot {
                if *previous != key_byte {
                    return false;
                }
            } else {
                *slot = Some(key_byte);
            }
        }
        true
    }

    /// Consistency of both candidate messages with the repeated-key structure.
    pub fn consistency(&self, view: &ChallengeView<'_>) -> (bool, bool) {
        (
            self.is_possible(view, view.m0),
            self.is_possible(view, view.m1),
        )
    }
}

struct Trial {
    pair: ChallengePair,
    key_len: usize,
}

impl AdversaryTrial for Trial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool> {
        let adversary = RepeatingXorAdversary {
            pair: self.pair.clone(),
            key_len: self.key_len,
        };
        let (possible0, possible1) = adversary.consistency(view);
        match (possible0, possible1) {
            (true, false) => Ok(false),
            (false, true) => Ok(true),
            (true, true) => Ok(rng.next_u32() & 1 == 1),
            (false, false) => Err(Error::InvalidCiphertext(
                "ciphertext is inconsistent with both messages under repeating XOR".to_owned(),
            )),
        }
    }
}

impl Adversary for RepeatingXorAdversary {
    fn name(&self) -> &str {
        "Repeating-XOR consistency"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(Trial {
            pair: self.pair.clone(),
            key_len: self.key_len,
        })
    }

    fn validate(&self, cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()?;
        let actual = cipher
            .cipher()
            .as_any()
            .downcast_ref::<RepeatingByteXor>()
            .ok_or_else(|| {
                Error::Incompatible(
                    "the repeating-XOR adversary requires repeating-byte XOR".to_owned(),
                )
            })?;
        if actual.key_len() == self.key_len {
            Ok(())
        } else {
            Err(Error::Incompatible(
                "adversary and cipher disagree about the repeated-key length".to_owned(),
            ))
        }
    }
}
