use std::any::Any;

use rand::RngCore;

use crate::core::{Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Result};

/// An adversary that ignores the ciphertext and outputs a uniform guess.
pub struct RandomAdversary {
    pair: ChallengePair,
}

impl RandomAdversary {
    /// Uses the supplied public pair; the guess remains independent of it.
    pub fn new(pair: ChallengePair) -> Self {
        Self { pair }
    }
}

struct Trial {
    pair: ChallengePair,
}

impl AdversaryTrial for Trial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, _view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool> {
        Ok(rng.next_u32() & 1 == 1)
    }
}

impl Adversary for RandomAdversary {
    fn name(&self) -> &str {
        "Random guessing"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(Trial {
            pair: self.pair.clone(),
        })
    }

    fn validate(&self, _cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()
    }
}
