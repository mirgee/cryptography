//! Cryptographic traits and data types shared by games and analysis.

mod adversary;
mod cipher;
mod game;
mod model;
mod types;

pub use adversary::{Adversary, AdversaryTrial, ChallengePair, ChallengeView};
pub use cipher::{Cipher, CipherBundle, EnumerableCipher, WeightedKey};
pub use game::{SecurityGame, TrialOutcome};
pub use model::DistributionModel;
pub(crate) use types::{checked_space_size, validate_probability};
pub use types::{enumerate_byte_strings, Ciphertext, Error, Key, Message, Result};
