use std::any::Any;

use rand::RngCore;

use super::{CipherBundle, Ciphertext, Error, Message, Result};

/// Two distinct equal-length messages selected by a semantic-security adversary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengePair {
    /// Message encrypted when the secret bit is zero.
    pub m0: Message,
    /// Message encrypted when the secret bit is one.
    pub m1: Message,
}

impl ChallengePair {
    /// Validates and constructs a challenge pair.
    pub fn new(m0: Message, m1: Message) -> Result<Self> {
        let pair = Self { m0, m1 };
        pair.validate()?;
        Ok(pair)
    }

    /// Enforces Attack Game 2.1's equal-length and nondegeneracy conditions.
    pub fn validate(&self) -> Result<()> {
        if self.m0.len() != self.m1.len() {
            return Err(Error::InvalidMessage(format!(
                "challenge messages must have equal length ({} != {})",
                self.m0.len(),
                self.m1.len()
            )));
        }
        if self.m0 == self.m1 {
            return Err(Error::InvalidMessage(
                "challenge messages must be distinct".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the message selected by a challenge bit.
    pub fn message(&self, bit: bool) -> &[u8] {
        if bit {
            &self.m1
        } else {
            &self.m0
        }
    }
}

/// All information visible to an adversary when it makes its guess.
///
/// In particular, this type intentionally has no key or challenge-bit fields.
pub struct ChallengeView<'a> {
    /// First public challenge message.
    pub m0: &'a [u8],
    /// Second public challenge message.
    pub m1: &'a [u8],
    /// Challenge ciphertext.
    pub ciphertext: &'a Ciphertext,
}

/// Fresh state used for one independent run of a security game.
pub trait AdversaryTrial: Send {
    /// Chooses the two messages before the challenger samples its bit or key.
    fn choose_messages(&mut self, rng: &mut dyn RngCore) -> Result<ChallengePair>;

    /// Outputs a guess for the secret bit using only the public challenge view.
    fn guess(&mut self, view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool>;
}

/// Immutable adversary configuration and per-trial state factory.
pub trait Adversary: Any + Send + Sync {
    /// A human-readable strategy name.
    fn name(&self) -> &str;

    /// Supports checked downcasting so the terminal preview can display the
    /// same decision evidence a trial computes.
    fn as_any(&self) -> &dyn Any;

    /// Creates fresh state so no information is accidentally carried across trials.
    fn fresh_trial(&self) -> Box<dyn AdversaryTrial>;

    /// Rejects strategies whose public model does not match the selected cipher.
    fn validate(&self, cipher: &CipherBundle) -> Result<()>;
}
