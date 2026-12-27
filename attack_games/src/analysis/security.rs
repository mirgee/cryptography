use crate::core::{EnumerableCipher, Message, Result};

use super::exact::{
    conditional_distribution_with_limit, largest_counterexample, SecurityCounterexample,
    DEFAULT_KEY_LIMIT,
};

/// Result of checking every pair in a finite fixed-length message space.
#[derive(Clone, Debug)]
pub struct PerfectSecurityReport {
    /// Number of messages whose distributions were enumerated.
    pub messages_checked: usize,
    /// `None` means all pairwise distributions were equal within numerical tolerance.
    pub counterexample: Option<SecurityCounterexample>,
}

impl PerfectSecurityReport {
    /// Whether every pair passed the perfect-security condition.
    pub fn is_perfect(&self) -> bool {
        self.counterexample.is_none()
    }
}

/// Verifies perfect security over the cipher's complete finite message space.
///
/// Passing this exhaustive check proves the condition for the configured finite
/// space (up to floating-point tolerance). An empirical game experiment does not.
pub fn check_perfect_security(
    cipher: &dyn EnumerableCipher,
    message_limit: usize,
) -> Result<PerfectSecurityReport> {
    let messages = cipher.message_space(message_limit)?;
    check_perfect_security_for_messages(cipher, &messages)
}

/// Checks every pair in an explicit finite message set.
///
/// This is useful for small chosen-message experiments when the full byte-string
/// space is too large to enumerate. A pass applies only to the supplied set.
pub fn check_perfect_security_for_messages(
    cipher: &dyn EnumerableCipher,
    messages: &[Message],
) -> Result<PerfectSecurityReport> {
    let distributions = messages
        .iter()
        .map(|message| conditional_distribution_with_limit(cipher, message, DEFAULT_KEY_LIMIT))
        .collect::<Result<Vec<_>>>()?;

    // Equality is transitive: comparing every distribution with the first is
    // equivalent to checking all O(n^2) pairs, while needing only O(n) comparisons.
    if let (Some(first_message), Some(first_distribution)) =
        (messages.first(), distributions.first())
    {
        for (message, distribution) in messages.iter().zip(&distributions).skip(1) {
            if let Some(counterexample) = largest_counterexample(
                first_message.clone(),
                message.clone(),
                first_distribution,
                distribution,
            ) {
                return Ok(PerfectSecurityReport {
                    messages_checked: messages.len(),
                    counterexample: Some(counterexample),
                });
            }
        }
    }

    Ok(PerfectSecurityReport {
        messages_checked: messages.len(),
        counterexample: None,
    })
}
