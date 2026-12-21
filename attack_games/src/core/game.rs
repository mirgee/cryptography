use rand::RngCore;

use super::{ChallengePair, Ciphertext, Result};

/// The observable result of one independent game trial.
#[derive(Clone, Debug)]
pub struct TrialOutcome {
    /// Whether the adversary's guess equalled the secret bit.
    pub won: bool,
    /// Public challenge messages, retained for inspection and visualization.
    pub challenge: ChallengePair,
    /// Public challenge ciphertext, retained for inspection and visualization.
    pub ciphertext: Ciphertext,
}

/// Minimal abstraction needed by the experiment engine.
///
/// Future games (message recovery, parity prediction, PRG distinguishing) can
/// implement this trait without changing trial scheduling or statistics.
pub trait SecurityGame: Send {
    /// A human-readable game name.
    fn name(&self) -> &str;

    /// Plays one trial with independent, injected challenger/adversary RNGs.
    fn play_trial(
        &mut self,
        challenger_rng: &mut dyn RngCore,
        adversary_rng: &mut dyn RngCore,
    ) -> Result<TrialOutcome>;
}
