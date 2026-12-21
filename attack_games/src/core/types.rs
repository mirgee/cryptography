use std::fmt;

/// A byte-string key. The five Chapter 2 constructions all use this type.
pub type Key = Vec<u8>;
/// A byte-string plaintext.
pub type Message = Vec<u8>;

/// A ciphertext, with an optional explicitly leaked plaintext bit.
///
/// The leaked-bit one-time pad produces the mathematical pair `(body, bit)`.
/// Keeping the bit separate avoids an ambiguous byte encoding and ensures that
/// exact ciphertext distributions distinguish both components.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ciphertext {
    /// The ordinary byte-string component of the ciphertext.
    pub body: Vec<u8>,
    /// Additional plaintext information available to every adversary.
    pub leaked_bit: Option<bool>,
}

impl Ciphertext {
    /// Constructs an ordinary ciphertext without additional leakage.
    pub fn new(body: Vec<u8>) -> Self {
        Self {
            body,
            leaked_bit: None,
        }
    }

    /// Constructs a ciphertext with an explicitly leaked plaintext bit.
    pub fn with_leaked_bit(body: Vec<u8>, leaked_bit: bool) -> Self {
        Self {
            body,
            leaked_bit: Some(leaked_bit),
        }
    }

    /// A short unambiguous label suitable for terminal tables.
    pub fn label(&self) -> String {
        let bytes = self
            .body
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        match self.leaked_bit {
            Some(bit) => format!("{bytes}|{}", u8::from(bit)),
            None => bytes,
        }
    }
}

impl fmt::Display for Ciphertext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label())
    }
}

/// Errors produced by invalid configurations or incompatible game components.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum Error {
    /// A scalar or structural parameter is invalid.
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),
    /// A key has the wrong length or form for a cipher.
    #[error("invalid key: {0}")]
    InvalidKey(String),
    /// A message or challenge pair is not supported.
    #[error("invalid message: {0}")]
    InvalidMessage(String),
    /// A cipher/adversary combination cannot provide the requested strategy.
    #[error("incompatible components: {0}")]
    Incompatible(String),
    /// Exhaustive enumeration would exceed its configured finite-space bound.
    #[error("enumeration limit exceeded: {0}")]
    EnumerationLimit(String),
    /// An adversary received a ciphertext outside its supported format.
    #[error("invalid ciphertext: {0}")]
    InvalidCiphertext(String),
}

/// The result type used throughout the cryptographic core.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn checked_space_size(radix: usize, len: usize, limit: usize) -> Result<usize> {
    let mut size = 1usize;
    for _ in 0..len {
        size = size.checked_mul(radix).ok_or_else(|| {
            Error::EnumerationLimit(format!("{radix}^{len} elements are too many to enumerate"))
        })?;
        if size > limit {
            return Err(Error::EnumerationLimit(format!(
                "space has more than {limit} elements ({radix}^{len})"
            )));
        }
    }
    Ok(size)
}

/// Enumerates all byte strings of a fixed length in lexicographic order.
pub fn enumerate_byte_strings(len: usize, limit: usize) -> Result<Vec<Vec<u8>>> {
    let size = checked_space_size(256, len, limit)?;
    if len == 0 {
        return Ok(vec![Vec::new()]);
    }

    let mut values = Vec::with_capacity(size);
    let mut current = vec![0u8; len];
    for index in 0..size {
        values.push(current.clone());
        if index + 1 == size {
            break;
        }
        for position in (0..len).rev() {
            if current[position] == u8::MAX {
                current[position] = 0;
            } else {
                current[position] += 1;
                break;
            }
        }
    }
    Ok(values)
}

pub(crate) fn validate_probability(probability: f64, name: &str) -> Result<()> {
    if probability.is_finite() && (0.0..=1.0).contains(&probability) {
        Ok(())
    } else {
        Err(Error::InvalidParameter(format!(
            "{name} must be a finite probability in [0, 1], got {probability}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::enumerate_byte_strings;

    #[test]
    fn byte_string_enumeration_is_lexicographic_and_complete() {
        assert_eq!(
            enumerate_byte_strings(0, 10).unwrap(),
            vec![Vec::<u8>::new()]
        );
        let values = enumerate_byte_strings(1, 256).unwrap();
        assert_eq!(values.len(), 256);
        assert_eq!(values[0], vec![0]);
        assert_eq!(values[255], vec![255]);
        assert!(enumerate_byte_strings(2, 255).is_err());
    }
}
