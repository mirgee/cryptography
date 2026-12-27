use std::any::Any;

use rand::RngCore;

use crate::ciphers::LeakedBitOneTimePad;
use crate::core::{
    Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Error, Result,
};

/// Reads the explicitly leaked bit and maps it directly to the challenge bit.
///
/// The configured messages must differ at that position. With that condition,
/// this adversary wins with probability exactly one.
pub struct LeakedBitAdversary {
    pair: ChallengePair,
    bit_index: usize,
}

impl LeakedBitAdversary {
    /// Constructs an attack for a public leak position.
    pub fn new(pair: ChallengePair, bit_index: usize) -> Self {
        Self { pair, bit_index }
    }

    /// Reads one bit of a message, least-significant bit of each byte first.
    ///
    /// Public so the terminal preview can display the same decision evidence
    /// a trial computes.
    pub fn bit(message: &[u8], index: usize) -> Result<bool> {
        if index >= message.len().saturating_mul(8) {
            return Err(Error::InvalidMessage(format!(
                "leaked bit {index} is outside a message of {} bytes",
                message.len()
            )));
        }
        Ok((message[index / 8] >> (index % 8)) & 1 == 1)
    }

    /// The two challenge messages' values at the leaked bit position.
    pub fn message_bits(&self, view: &ChallengeView<'_>) -> Result<(bool, bool)> {
        Ok((
            Self::bit(view.m0, self.bit_index)?,
            Self::bit(view.m1, self.bit_index)?,
        ))
    }
}

struct Trial {
    pair: ChallengePair,
    bit_index: usize,
}

impl AdversaryTrial for Trial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, view: &ChallengeView<'_>, _rng: &mut dyn RngCore) -> Result<bool> {
        let leaked = view
            .ciphertext
            .leaked_bit
            .ok_or_else(|| Error::InvalidCiphertext("no plaintext bit was leaked".to_owned()))?;
        let adversary = LeakedBitAdversary {
            pair: self.pair.clone(),
            bit_index: self.bit_index,
        };
        let (bit0, bit1) = adversary.message_bits(view)?;
        if bit0 == bit1 {
            return Err(Error::Incompatible(
                "the two messages do not differ at the leaked bit".to_owned(),
            ));
        }
        Ok(leaked == bit1)
    }
}

impl Adversary for LeakedBitAdversary {
    fn name(&self) -> &str {
        "Leaked-bit lookup"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(Trial {
            pair: self.pair.clone(),
            bit_index: self.bit_index,
        })
    }

    fn validate(&self, cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()?;
        let actual = cipher
            .cipher()
            .as_any()
            .downcast_ref::<LeakedBitOneTimePad>()
            .ok_or_else(|| {
                Error::Incompatible("the leaked-bit attack requires the leaking OTP".to_owned())
            })?;
        if actual.bit_index() != self.bit_index {
            return Err(Error::Incompatible(
                "adversary and cipher disagree about the leaked bit".to_owned(),
            ));
        }
        if Self::bit(&self.pair.m0, self.bit_index)? == Self::bit(&self.pair.m1, self.bit_index)? {
            return Err(Error::Incompatible(
                "leaked-bit attack messages must differ at the leaked bit".to_owned(),
            ));
        }
        Ok(())
    }
}
