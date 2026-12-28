use std::any::Any;
use std::sync::Arc;

use rand::RngCore;

use super::types::{enumerate_byte_strings, Ciphertext, Key, Message, Result};
use super::DistributionModel;

/// A deterministic encryption scheme with a possibly randomized key generator.
///
/// Encryption takes no RNG: for a fixed key and message it is deterministic.
/// Randomized encryption can be introduced later through a separate capability
/// rather than weakening the exact-analysis assumptions made here.
pub trait Cipher: Any + Send + Sync {
    /// A human-readable cipher name.
    fn name(&self) -> &str;

    /// Validates structural parameters independently of a particular message.
    fn validate(&self) -> Result<()>;

    /// Samples `K` from this cipher's actual key distribution.
    fn sample_key(&self, message_len: usize, rng: &mut dyn RngCore) -> Result<Key>;

    /// Computes `E(k, m)`.
    fn encrypt(&self, key: &[u8], message: &[u8]) -> Result<Ciphertext>;

    /// Computes `D(k, c)`. Correct implementations return the original message.
    fn decrypt(&self, key: &[u8], ciphertext: &Ciphertext) -> Result<Message>;

    /// Supports checked downcasting by specialized educational adversaries.
    fn as_any(&self) -> &dyn Any;
}

/// A key together with its probability under the real key distribution.
#[derive(Clone, Debug, PartialEq)]
pub struct WeightedKey {
    /// The enumerated key.
    pub key: Key,
    /// `Pr[K = key]`; zero-probability entries may be omitted.
    pub probability: f64,
}

/// Optional finite-space capability used by exhaustive analysis.
///
/// This is deliberately separate from [`Cipher`]: future ciphers with enormous
/// or infinite spaces need not implement enumeration.
pub trait EnumerableCipher: Cipher {
    /// Length of the fixed-length message space used for exhaustive analysis.
    fn enumerable_message_len(&self) -> usize;

    /// Enumerates the actual weighted key distribution for a message length.
    fn key_distribution(&self, message_len: usize, limit: usize) -> Result<Vec<WeightedKey>>;

    /// Enumerates `{0,1}^{8n}`, where `n` is [`Self::enumerable_message_len`].
    fn message_space(&self, limit: usize) -> Result<Vec<Message>> {
        enumerate_byte_strings(self.enumerable_message_len(), limit)
    }

    /// Compact exact model of the conditional ciphertext distributions, if
    /// one exists.
    ///
    /// Structured ciphers return a [`DistributionModel`] supporting exact
    /// point evaluation, pairwise comparison, and whole-space security
    /// certificates for message spaces far beyond enumeration. The default
    /// is `None`; then exhaustive enumeration is the only exact path.
    fn analytic_model(&self) -> Option<DistributionModel> {
        None
    }
}

/// A dynamically dispatched cipher and its optional enumeration capability.
#[derive(Clone)]
pub struct CipherBundle {
    cipher: Arc<dyn Cipher>,
    enumerable: Option<Arc<dyn EnumerableCipher>>,
}

impl CipherBundle {
    /// Wraps a cipher that has no finite-space analysis capability.
    pub fn new<C>(cipher: C) -> Self
    where
        C: Cipher + 'static,
    {
        Self {
            cipher: Arc::new(cipher),
            enumerable: None,
        }
    }

    /// Wraps a cipher that supports exhaustive finite-space analysis.
    pub fn with_enumeration<C>(cipher: C) -> Self
    where
        C: EnumerableCipher + 'static,
    {
        let enumerable: Arc<dyn EnumerableCipher> = Arc::new(cipher);
        let cipher: Arc<dyn Cipher> = enumerable.clone();
        Self {
            cipher,
            enumerable: Some(enumerable),
        }
    }

    /// The basic encryption interface.
    pub fn cipher(&self) -> &Arc<dyn Cipher> {
        &self.cipher
    }

    /// The optional exact-analysis interface.
    pub fn enumerable(&self) -> Option<&Arc<dyn EnumerableCipher>> {
        self.enumerable.as_ref()
    }
}
