use std::sync::Arc;

use rand::RngCore;

use crate::core::{Adversary, ChallengeView, CipherBundle, Result, SecurityGame, TrialOutcome};

/// Attack Game 2.1: bit-guessing semantic security for a fixed message pair.
///
/// The secret bit and key remain local to [`Self::play_trial`]. The adversary's
/// guess method receives a [`ChallengeView`] containing neither value.
pub struct SemanticSecurityGame {
    cipher: CipherBundle,
    adversary: Arc<dyn Adversary>,
}

impl SemanticSecurityGame {
    /// Validates the configuration and constructs the game.
    pub fn new(cipher: CipherBundle, adversary: Arc<dyn Adversary>) -> Result<Self> {
        cipher.cipher().validate()?;
        adversary.validate(&cipher)?;
        Ok(Self { cipher, adversary })
    }

    /// The cipher used by this game, including its optional exact capability.
    pub fn cipher(&self) -> &CipherBundle {
        &self.cipher
    }
}

impl SecurityGame for SemanticSecurityGame {
    fn name(&self) -> &str {
        "Bit-guessing semantic security"
    }

    fn play_trial(
        &mut self,
        challenger_rng: &mut dyn RngCore,
        adversary_rng: &mut dyn RngCore,
    ) -> Result<TrialOutcome> {
        // A fresh adversary object prevents state from surviving this trial.
        let mut trial = self.adversary.fresh_trial();
        let challenge = trial.choose_messages(adversary_rng)?;
        challenge.validate()?;

        // The challenger samples b and a fresh key only after receiving m0,m1.
        let bit = challenger_rng.next_u32() & 1 == 1;
        let key = self
            .cipher
            .cipher()
            .sample_key(challenge.m0.len(), challenger_rng)?;
        let ciphertext = self.cipher.cipher().encrypt(&key, challenge.message(bit))?;

        let view = ChallengeView {
            m0: &challenge.m0,
            m1: &challenge.m1,
            ciphertext: &ciphertext,
        };
        let guess = trial.guess(&view, adversary_rng)?;
        Ok(TrialOutcome {
            won: guess == bit,
            challenge,
            ciphertext,
        })
    }
}
