use std::sync::Arc;

use crate::adversaries::{
    BiasedKeyAdversary, LeakedBitAdversary, OptimalLikelihoodAdversary, RandomAdversary,
    RepeatingXorAdversary,
};
use crate::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use crate::core::{Adversary, ChallengePair, CipherBundle, Error, Result};

/// Available Chapter 2 cipher configurations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherChoice {
    /// Identity encryption.
    Identity,
    /// Uniform one-time pad.
    OneTimePad,
    /// Independent nonuniform key bits.
    BiasedOneTimePad,
    /// A repeated finite key.
    RepeatingXor,
    /// Uniform OTP plus a plaintext bit.
    LeakedBitOtp,
}

impl CipherChoice {
    /// Display name used in the form.
    pub fn name(self) -> &'static str {
        match self {
            Self::Identity => "Identity",
            Self::OneTimePad => "One-time pad",
            Self::BiasedOneTimePad => "Biased OTP",
            Self::RepeatingXor => "Repeating-byte XOR",
            Self::LeakedBitOtp => "OTP + leaked bit",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Identity => Self::OneTimePad,
            Self::OneTimePad => Self::BiasedOneTimePad,
            Self::BiasedOneTimePad => Self::RepeatingXor,
            Self::RepeatingXor => Self::LeakedBitOtp,
            Self::LeakedBitOtp => Self::Identity,
        }
    }

    fn previous(self) -> Self {
        self.next().next().next().next()
    }

    fn default_parameter(self) -> &'static str {
        match self {
            Self::Identity | Self::OneTimePad => "",
            Self::BiasedOneTimePad => "0.5",
            Self::RepeatingXor => "1",
            Self::LeakedBitOtp => "0",
        }
    }

    /// Meaning of the cipher-specific parameter field.
    pub fn parameter_label(self) -> &'static str {
        match self {
            Self::Identity | Self::OneTimePad => "Parameter (none)",
            Self::BiasedOneTimePad => "Pr[key bit = 1]",
            Self::RepeatingXor => "Repeated key bytes",
            Self::LeakedBitOtp => "Leaked bit index",
        }
    }
}

/// Available adversary strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdversaryChoice {
    /// Uniform independent guesses.
    Random,
    /// Exact finite-space Bayes decision.
    Optimal,
    /// Biased-key log likelihood.
    BiasedKey,
    /// Repeated-key consistency.
    RepeatingXor,
    /// Direct leak lookup.
    LeakedBit,
}

impl AdversaryChoice {
    /// Display name used in the form.
    pub fn name(self) -> &'static str {
        match self {
            Self::Random => "Random guessing",
            Self::Optimal => "Optimal likelihood",
            Self::BiasedKey => "Biased-key attack",
            Self::RepeatingXor => "Repeating-XOR attack",
            Self::LeakedBit => "Leaked-bit attack",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Random => Self::Optimal,
            Self::Optimal => Self::BiasedKey,
            Self::BiasedKey => Self::RepeatingXor,
            Self::RepeatingXor => Self::LeakedBit,
            Self::LeakedBit => Self::Random,
        }
    }

    fn previous(self) -> Self {
        self.next().next().next().next()
    }

    fn required_cipher(self) -> Option<CipherChoice> {
        match self {
            Self::Random | Self::Optimal => None,
            Self::BiasedKey => Some(CipherChoice::BiasedOneTimePad),
            Self::RepeatingXor => Some(CipherChoice::RepeatingXor),
            Self::LeakedBit => Some(CipherChoice::LeakedBitOtp),
        }
    }

    fn compatible_with(self, cipher: CipherChoice) -> bool {
        self.required_cipher()
            .is_none_or(|required| required == cipher)
    }

    /// Next choice that is compatible with the fixed cipher.
    ///
    /// `Random` and `Optimal` are compatible with every cipher, so the cycle
    /// always terminates within one full loop.
    fn next_compatible(self, cipher: CipherChoice) -> Self {
        let mut candidate = self.next();
        for _ in 0..5 {
            if candidate.compatible_with(cipher) {
                return candidate;
            }
            candidate = candidate.next();
        }
        self
    }

    /// Previous choice that is compatible with the fixed cipher.
    fn previous_compatible(self, cipher: CipherChoice) -> Self {
        let mut candidate = self.previous();
        for _ in 0..5 {
            if candidate.compatible_with(cipher) {
                return candidate;
            }
            candidate = candidate.previous();
        }
        self
    }

    fn validate_compatibility(self, cipher: CipherChoice) -> Result<()> {
        if let Some(required) = self.required_cipher() {
            if cipher != required {
                return Err(Error::Incompatible(format!(
                    "{} requires {}",
                    self.name(),
                    required.name()
                )));
            }
        }
        Ok(())
    }
}

/// Configurable fields, in keyboard-navigation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// Security game selector (currently one game).
    Game,
    /// Cipher selector.
    Cipher,
    /// Adversary selector.
    Adversary,
    /// Fixed challenge-message length.
    MessageLength,
    /// First hexadecimal message.
    Message0,
    /// Second hexadecimal message.
    Message1,
    /// Bias, repeated-key length, or leak index.
    CipherParameter,
    /// Number of trials.
    Trials,
    /// Optional decimal seed.
    Seed,
}

impl Field {
    fn next(self) -> Self {
        match self {
            Self::Game => Self::Cipher,
            Self::Cipher => Self::Adversary,
            Self::Adversary => Self::MessageLength,
            Self::MessageLength => Self::Message0,
            Self::Message0 => Self::Message1,
            Self::Message1 => Self::Trials,
            Self::Trials => Self::CipherParameter,
            Self::CipherParameter => Self::Seed,
            Self::Seed => Self::Game,
        }
    }

    fn previous(self) -> Self {
        match self {
            Self::Game => Self::Seed,
            Self::Cipher => Self::Game,
            Self::Adversary => Self::Cipher,
            Self::MessageLength => Self::Adversary,
            Self::Message0 => Self::MessageLength,
            Self::Message1 => Self::Message0,
            Self::Trials => Self::Message1,
            Self::CipherParameter => Self::Trials,
            Self::Seed => Self::CipherParameter,
        }
    }

    fn is_text(self, cipher: CipherChoice) -> bool {
        !(matches!(self, Self::Game | Self::Cipher | Self::Adversary)
            || (self == Self::CipherParameter
                && matches!(cipher, CipherChoice::Identity | CipherChoice::OneTimePad)))
    }
}

/// Largest permitted message length in bytes.
///
/// Analytic models handle any length, but very long messages make terminal
/// displays unwieldy and push exact probabilities below the `f64` range.
/// This ceiling applies to typed values and to arrow-key nudging, so nudged
/// lengths always leave a consistent default pair.
const MAX_MESSAGE_LEN: usize = 128;

/// Mutable terminal form. Parsing is deliberately deferred until validation.
#[derive(Clone, Debug)]
pub struct ExperimentForm {
    /// Selected cipher.
    pub cipher: CipherChoice,
    /// Selected adversary.
    pub adversary: AdversaryChoice,
    /// Decimal message length.
    pub message_len: String,
    /// Cipher-specific parameter text.
    pub parameter: String,
    /// Hexadecimal first message.
    pub m0: String,
    /// Hexadecimal second message.
    pub m1: String,
    /// Decimal trial count.
    pub trials: String,
    /// Empty for a fresh OS-random seed, otherwise decimal `u64`.
    pub seed: String,
    /// Currently highlighted field.
    pub selected: Field,
    /// Whether text input, rather than global commands, is active.
    pub editing: bool,
    edit_backup: Option<String>,
}

impl Default for ExperimentForm {
    fn default() -> Self {
        Self {
            cipher: CipherChoice::OneTimePad,
            adversary: AdversaryChoice::Random,
            message_len: "1".to_owned(),
            parameter: String::new(),
            m0: "00".to_owned(),
            m1: "01".to_owned(),
            trials: "1000".to_owned(),
            seed: String::new(),
            selected: Field::Game,
            editing: false,
            edit_backup: None,
        }
    }
}

impl ExperimentForm {
    /// Moves to the next configurable field.
    pub fn select_next(&mut self) {
        self.selected = self.selected.next();
    }

    /// Moves to the previous configurable field.
    pub fn select_previous(&mut self) {
        self.selected = self.selected.previous();
    }

    /// Changes the selected field with left/right keys.
    ///
    /// Enums cycle through their choices; the message length is nudged by one
    /// byte, the biased-OTP key-bit probability by a tenth, and the leaked-bit
    /// index by one bit.
    /// Cycling the adversary only visits choices compatible with the fixed
    /// cipher, so the cipher never changes. Cycling the cipher falls back to
    /// random guessing when the current adversary becomes incompatible.
    pub fn cycle_selected(&mut self, forward: bool) -> bool {
        match self.selected {
            Field::Cipher => {
                self.cipher = if forward {
                    self.cipher.next()
                } else {
                    self.cipher.previous()
                };
                if !self.adversary.compatible_with(self.cipher) {
                    self.adversary = AdversaryChoice::Random;
                }
                self.parameter = self.cipher.default_parameter().to_owned();
                self.reset_default_pair();
                true
            }
            Field::Adversary => {
                self.adversary = if forward {
                    self.adversary.next_compatible(self.cipher)
                } else {
                    self.adversary.previous_compatible(self.cipher)
                };
                true
            }
            Field::MessageLength => self.nudge_message_len(forward),
            Field::CipherParameter if self.cipher == CipherChoice::BiasedOneTimePad => {
                self.nudge_bias(forward)
            }
            Field::CipherParameter if self.cipher == CipherChoice::LeakedBitOtp => {
                self.nudge_bit_index(forward)
            }
            Field::Game => false,
            _ => false,
        }
    }

    /// Increases or decreases the message length by one byte.
    ///
    /// The value stays within `[1, MAX_MESSAGE_LEN]`, and the default
    /// challenge pair is regenerated for the new length, mirroring what
    /// happens when a typed edit is committed. Invalid text is left alone.
    pub fn nudge_message_len(&mut self, forward: bool) -> bool {
        let Ok(len) = self.message_len.parse::<usize>() else {
            return false;
        };
        let next = if forward {
            len.saturating_add(1).min(MAX_MESSAGE_LEN)
        } else {
            len.saturating_sub(1).max(1)
        };
        if next == len {
            return false;
        }
        self.message_len = next.to_string();
        self.reset_default_pair();
        true
    }

    /// Adjusts the biased-OTP key-bit probability by a tenth.
    ///
    /// Each press moves `Pr[key bit = 1]` by `0.1`, clamped to `[0, 1]`,
    /// and the value is stored with one decimal place. Out-of-range text
    /// is clamped into range before nudging; text that is not a number is
    /// left alone for the user to repair by typing.
    pub fn nudge_bias(&mut self, forward: bool) -> bool {
        const STEP: f64 = 0.1;
        let Ok(value) = self.parameter.parse::<f64>() else {
            return false;
        };
        let value = value.clamp(0.0, 1.0);
        let next = if forward { value + STEP } else { value - STEP };
        let rendered = format!("{:.1}", next.clamp(0.0, 1.0));
        if rendered == self.parameter {
            return false;
        }
        self.parameter = rendered;
        true
    }

    /// Adjusts the leaked-bit index by one.
    ///
    /// Each press moves the index by one within `[0, 8 * message_len - 1]`,
    /// and the default challenge pair is regenerated so the messages differ
    /// exactly at the leaked bit, mirroring the message-length nudge.
    /// Out-of-range text is clamped into range before nudging; text that is
    /// not a number, or a message length that is not a number, is left alone.
    pub fn nudge_bit_index(&mut self, forward: bool) -> bool {
        let Ok(len) = self.message_len.parse::<usize>() else {
            return false;
        };
        let bits = len.saturating_mul(8);
        if bits == 0 {
            return false;
        }
        let Ok(value) = self.parameter.parse::<usize>() else {
            return false;
        };
        let value = value.clamp(0, bits - 1);
        let next = if forward {
            (value + 1).min(bits - 1)
        } else {
            value.saturating_sub(1)
        };
        let rendered = next.to_string();
        if rendered == self.parameter {
            return false;
        }
        self.parameter = rendered;
        self.reset_default_pair();
        true
    }

    /// Whether Enter begins text editing for this field.
    pub fn selected_is_text(&self) -> bool {
        self.selected.is_text(self.cipher)
    }

    /// Starts editing and retains a backup for Escape.
    pub fn begin_edit(&mut self) {
        if self.selected_is_text() {
            self.edit_backup = Some(self.selected_text().to_owned());
            self.editing = true;
        }
    }

    /// Commits text and regenerates default messages after a length/leak change.
    pub fn commit_edit(&mut self) {
        if self.editing {
            self.editing = false;
            self.edit_backup = None;
            if matches!(self.selected, Field::MessageLength)
                || (self.selected == Field::CipherParameter
                    && self.cipher == CipherChoice::LeakedBitOtp)
            {
                self.reset_default_pair();
            }
        }
    }

    /// Cancels editing and restores the original text.
    pub fn cancel_edit(&mut self) {
        if self.editing {
            if let Some(backup) = self.edit_backup.take() {
                *self.selected_text_mut() = backup;
            }
            self.editing = false;
        }
    }

    /// Appends a valid character for the active input kind.
    pub fn push_char(&mut self, character: char) {
        if !self.editing {
            return;
        }
        let accepted = match self.selected {
            Field::Message0 | Field::Message1 => character.is_ascii_hexdigit(),
            Field::CipherParameter if self.cipher == CipherChoice::BiasedOneTimePad => {
                character.is_ascii_digit() || character == '.'
            }
            _ => character.is_ascii_digit(),
        };
        if accepted {
            self.selected_text_mut().push(character);
        }
    }

    /// Removes one character from the active input.
    pub fn backspace(&mut self) {
        if self.editing {
            self.selected_text_mut().pop();
        }
    }

    /// Current text value for rendering.
    pub fn selected_text(&self) -> &str {
        match self.selected {
            Field::MessageLength => &self.message_len,
            Field::CipherParameter => &self.parameter,
            Field::Message0 => &self.m0,
            Field::Message1 => &self.m1,
            Field::Trials => &self.trials,
            Field::Seed => &self.seed,
            Field::Game | Field::Cipher | Field::Adversary => "",
        }
    }

    fn selected_text_mut(&mut self) -> &mut String {
        match self.selected {
            Field::MessageLength => &mut self.message_len,
            Field::CipherParameter => &mut self.parameter,
            Field::Message0 => &mut self.m0,
            Field::Message1 => &mut self.m1,
            Field::Trials => &mut self.trials,
            Field::Seed => &mut self.seed,
            Field::Game | Field::Cipher | Field::Adversary => unreachable!(),
        }
    }

    fn reset_default_pair(&mut self) {
        let Ok(len) = self.message_len.parse::<usize>() else {
            return;
        };
        if len == 0 || len > MAX_MESSAGE_LEN {
            return;
        }
        let mut m1 = vec![0u8; len];
        if self.cipher == CipherChoice::LeakedBitOtp {
            if let Ok(bit) = self.parameter.parse::<usize>() {
                if bit < len * 8 {
                    m1[bit / 8] = 1 << (bit % 8);
                } else {
                    m1[len - 1] = 1;
                }
            } else {
                m1[len - 1] = 1;
            }
        } else {
            m1[len - 1] = 1;
        }
        self.m0 = "00".repeat(len);
        self.m1 = encode_hex(&m1);
    }

    /// Parses and validates all fields, constructing matching game components.
    pub fn build(&self) -> Result<BuiltConfiguration> {
        let message_len = self.message_len.parse::<usize>().map_err(|_| {
            Error::InvalidParameter("message length must be a positive integer".to_owned())
        })?;
        if message_len == 0 {
            return Err(Error::InvalidParameter(
                "terminal challenge messages must be nonempty".to_owned(),
            ));
        }
        if message_len > MAX_MESSAGE_LEN {
            return Err(Error::InvalidParameter(format!(
                "message length {message_len} exceeds the {MAX_MESSAGE_LEN}-byte limit"
            )));
        }
        let pair = ChallengePair::new(
            decode_hex(&self.m0, message_len)?,
            decode_hex(&self.m1, message_len)?,
        )?;
        let cipher = match self.cipher {
            CipherChoice::Identity => {
                CipherBundle::with_enumeration(IdentityCipher::new(message_len))
            }
            CipherChoice::OneTimePad => {
                CipherBundle::with_enumeration(OneTimePad::new(message_len))
            }
            CipherChoice::BiasedOneTimePad => {
                let probability = self.parameter.parse::<f64>().map_err(|_| {
                    Error::InvalidParameter("key-bit bias must be a number in [0,1]".to_owned())
                })?;
                CipherBundle::with_enumeration(BiasedOneTimePad::new(message_len, probability)?)
            }
            CipherChoice::RepeatingXor => {
                let key_len = self.parameter.parse::<usize>().map_err(|_| {
                    Error::InvalidParameter("repeated-key length must be an integer".to_owned())
                })?;
                CipherBundle::with_enumeration(RepeatingByteXor::new(key_len, message_len)?)
            }
            CipherChoice::LeakedBitOtp => {
                let bit = self.parameter.parse::<usize>().map_err(|_| {
                    Error::InvalidParameter("leaked bit index must be an integer".to_owned())
                })?;
                CipherBundle::with_enumeration(LeakedBitOneTimePad::new(message_len, bit)?)
            }
        };
        self.adversary.validate_compatibility(self.cipher)?;

        let adversary: Arc<dyn Adversary> = match self.adversary {
            AdversaryChoice::Random => Arc::new(RandomAdversary::new(pair.clone())),
            AdversaryChoice::Optimal => {
                Arc::new(OptimalLikelihoodAdversary::new(&cipher, pair.clone())?)
            }
            AdversaryChoice::BiasedKey => {
                let probability = self.parameter.parse::<f64>().map_err(|_| {
                    Error::InvalidParameter("adversary bias must be numeric".to_owned())
                })?;
                Arc::new(BiasedKeyAdversary::new(pair.clone(), probability)?)
            }
            AdversaryChoice::RepeatingXor => {
                let key_len = self.parameter.parse::<usize>().map_err(|_| {
                    Error::InvalidParameter("adversary key length must be an integer".to_owned())
                })?;
                Arc::new(RepeatingXorAdversary::new(pair.clone(), key_len)?)
            }
            AdversaryChoice::LeakedBit => {
                let bit = self.parameter.parse::<usize>().map_err(|_| {
                    Error::InvalidParameter("adversary leak index must be an integer".to_owned())
                })?;
                Arc::new(LeakedBitAdversary::new(pair.clone(), bit))
            }
        };

        let trials = self.trials.parse::<u64>().map_err(|_| {
            Error::InvalidParameter("trial count must be a positive integer".to_owned())
        })?;
        if trials == 0 {
            return Err(Error::InvalidParameter(
                "trial count must be positive".to_owned(),
            ));
        }
        let seed = if self.seed.trim().is_empty() {
            None
        } else {
            Some(self.seed.parse::<u64>().map_err(|_| {
                Error::InvalidParameter("seed must be an unsigned decimal integer".to_owned())
            })?)
        };
        Ok(BuiltConfiguration {
            cipher,
            adversary,
            pair,
            trials,
            seed,
        })
    }
}

/// Fully validated components produced from the terminal form.
pub struct BuiltConfiguration {
    /// Cipher and optional exact capability.
    pub cipher: CipherBundle,
    /// Matching adversary configuration.
    pub adversary: Arc<dyn Adversary>,
    /// Public messages used for exact pair analysis.
    pub pair: ChallengePair,
    /// Requested trial count.
    pub trials: u64,
    /// User seed or `None` for OS randomness.
    pub seed: Option<u64>,
}

/// Encodes bytes as lowercase hexadecimal without separators.
pub fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(input: &str, expected_len: usize) -> Result<Vec<u8>> {
    if !input.is_ascii() {
        return Err(Error::InvalidMessage(
            "messages must contain only ASCII hexadecimal digits".to_owned(),
        ));
    }
    if input.len() != expected_len * 2 {
        return Err(Error::InvalidMessage(format!(
            "expected {expected_len} bytes ({} hex digits), got {} hex digits",
            expected_len * 2,
            input.len()
        )));
    }
    (0..expected_len)
        .map(|index| {
            u8::from_str_radix(&input[index * 2..index * 2 + 2], 16).map_err(|_| {
                Error::InvalidMessage("messages must contain only hexadecimal digits".to_owned())
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{AdversaryChoice, CipherChoice, ExperimentForm, Field};

    #[test]
    fn incompatible_adversary_is_reported_before_parameter_parsing() {
        for (adversary, required_cipher) in [
            (AdversaryChoice::BiasedKey, "Biased OTP"),
            (AdversaryChoice::RepeatingXor, "Repeating-byte XOR"),
            (AdversaryChoice::LeakedBit, "OTP + leaked bit"),
        ] {
            let form = ExperimentForm {
                adversary,
                ..ExperimentForm::default()
            };
            let error = form.build().err().expect("configuration must be rejected");
            let message = error.to_string();
            assert!(message.contains("requires"), "{message}");
            assert!(message.contains(required_cipher), "{message}");
            assert!(!message.contains("must be numeric"), "{message}");
            assert!(!message.contains("must be an integer"), "{message}");
        }
    }

    #[test]
    fn cipher_cycling_snaps_incompatible_adversary_to_random() {
        let mut form = ExperimentForm {
            cipher: CipherChoice::Identity,
            adversary: AdversaryChoice::BiasedKey,
            selected: Field::Cipher,
            ..ExperimentForm::default()
        };
        assert!(form.cycle_selected(true));
        assert_eq!(form.cipher, CipherChoice::OneTimePad);
        assert_eq!(form.adversary, AdversaryChoice::Random);
        assert_eq!(form.parameter, "");
    }

    #[test]
    fn adversary_cycling_stays_within_compatible_choices_and_keeps_cipher() {
        let mut form = ExperimentForm {
            selected: Field::Adversary,
            ..ExperimentForm::default()
        };

        // OTP: Random -> Optimal -> Random, skipping the specialized attacks.
        assert!(form.cycle_selected(true));
        assert_eq!(form.adversary, AdversaryChoice::Optimal);
        assert_eq!(form.cipher, CipherChoice::OneTimePad);
        assert!(form.cycle_selected(true));
        assert_eq!(form.adversary, AdversaryChoice::Random);
        assert_eq!(form.cipher, CipherChoice::OneTimePad);

        // Backwards from Random reaches Optimal as well.
        assert!(form.cycle_selected(false));
        assert_eq!(form.adversary, AdversaryChoice::Optimal);
        assert_eq!(form.cipher, CipherChoice::OneTimePad);
    }

    #[test]
    fn leaked_bit_cipher_cycles_only_through_its_adversaries() {
        let mut form = ExperimentForm {
            cipher: CipherChoice::LeakedBitOtp,
            parameter: "0".to_owned(),
            selected: Field::Adversary,
            ..ExperimentForm::default()
        };

        assert!(form.cycle_selected(true));
        assert_eq!(form.adversary, AdversaryChoice::Optimal);
        assert!(form.cycle_selected(true));
        assert_eq!(form.adversary, AdversaryChoice::LeakedBit);
        assert_eq!(form.cipher, CipherChoice::LeakedBitOtp);
        assert!(form.cycle_selected(true));
        assert_eq!(form.adversary, AdversaryChoice::Random);
        assert_eq!(form.cipher, CipherChoice::LeakedBitOtp);
    }

    #[test]
    fn message_length_nudging_stays_in_bounds_and_regenerates_defaults() {
        let mut form = ExperimentForm {
            selected: Field::MessageLength,
            ..ExperimentForm::default()
        };

        // Right increases the length and regenerates the default pair.
        assert!(form.cycle_selected(true));
        assert_eq!(form.message_len, "2");
        assert_eq!(form.m0, "0000");
        assert_eq!(form.m1, "0001");

        // Left restores the original length and pair.
        assert!(form.cycle_selected(false));
        assert_eq!(form.message_len, "1");
        assert_eq!(form.m0, "00");
        assert_eq!(form.m1, "01");

        // The minimum is 1: decrementing there is a no-op.
        assert!(!form.cycle_selected(false));
        assert_eq!(form.message_len, "1");

        // The maximum is MAX_MESSAGE_LEN (128): incrementing there is a no-op.
        form.message_len = "128".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.message_len, "128");
        assert!(form.cycle_selected(false));
        assert_eq!(form.message_len, "127");

        // Invalid text is left alone for the user to repair by typing.
        form.message_len = "abc".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.message_len, "abc");
    }

    #[test]
    fn bias_nudging_moves_by_a_tenth_and_clamps() {
        let mut form = ExperimentForm {
            cipher: CipherChoice::BiasedOneTimePad,
            parameter: "0.5".to_owned(),
            selected: Field::CipherParameter,
            ..ExperimentForm::default()
        };

        // Right adds 0.1; the value is normalized to one decimal.
        assert!(form.cycle_selected(true));
        assert_eq!(form.parameter, "0.6");
        assert!(form.cycle_selected(false));
        assert_eq!(form.parameter, "0.5");

        // Both bounds clamp without changing the text.
        form.parameter = "0.0".to_owned();
        assert!(!form.cycle_selected(false));
        assert_eq!(form.parameter, "0.0");
        form.parameter = "1.0".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.parameter, "1.0");

        // Out-of-range text is clamped into range before nudging.
        form.parameter = "1.5".to_owned();
        assert!(form.cycle_selected(true));
        assert_eq!(form.parameter, "1.0");

        // Non-numeric text is left alone.
        form.parameter = "abc".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.parameter, "abc");

        // Other ciphers' parameter fields are not nudged.
        let mut other = ExperimentForm {
            cipher: CipherChoice::RepeatingXor,
            parameter: "1".to_owned(),
            selected: Field::CipherParameter,
            ..ExperimentForm::default()
        };
        assert!(!other.cycle_selected(true));
        assert_eq!(other.parameter, "1");
    }

    #[test]
    fn bit_index_nudging_stays_in_bounds_and_regenerates_defaults() {
        let mut form = ExperimentForm {
            cipher: CipherChoice::LeakedBitOtp,
            parameter: "0".to_owned(),
            selected: Field::CipherParameter,
            ..ExperimentForm::default()
        };

        // Right moves the index and regenerates the default pair.
        assert!(form.cycle_selected(true));
        assert_eq!(form.parameter, "1");
        assert_eq!(form.m0, "00");
        assert_eq!(form.m1, "02");

        // Left restores the index and pair.
        assert!(form.cycle_selected(false));
        assert_eq!(form.parameter, "0");
        assert_eq!(form.m0, "00");
        assert_eq!(form.m1, "01");

        // The minimum is 0: decrementing there is a no-op.
        assert!(!form.cycle_selected(false));
        assert_eq!(form.parameter, "0");

        // The maximum is 8 * message_len - 1: incrementing there is a no-op.
        form.parameter = "7".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.parameter, "7");
        assert!(form.cycle_selected(false));
        assert_eq!(form.parameter, "6");

        // Out-of-range text is clamped into range before nudging.
        form.parameter = "99".to_owned();
        assert!(form.cycle_selected(true));
        assert_eq!(form.parameter, "7");

        // Non-numeric text is left alone.
        form.parameter = "abc".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.parameter, "abc");

        // A non-numeric message length also leaves the index alone.
        form.message_len = "abc".to_owned();
        form.parameter = "1".to_owned();
        assert!(!form.cycle_selected(true));
        assert_eq!(form.parameter, "1");
    }

    #[test]
    fn field_navigation_order_matches_the_configuration_layout() {
        let mut form = ExperimentForm::default();
        let order = [
            Field::Cipher,
            Field::Adversary,
            Field::MessageLength,
            Field::Message0,
            Field::Message1,
            Field::Trials,
            Field::CipherParameter,
            Field::Seed,
        ];
        for field in order {
            form.select_next();
            assert_eq!(form.selected, field);
        }
        form.select_next();
        assert_eq!(form.selected, Field::Game);
        for field in order.into_iter().rev() {
            form.select_previous();
            assert_eq!(form.selected, field);
        }
        form.select_previous();
        assert_eq!(form.selected, Field::Game);
    }
}
