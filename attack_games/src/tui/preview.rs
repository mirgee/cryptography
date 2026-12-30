use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::adversaries::{
    BiasedKeyAdversary, LeakedBitAdversary, OptimalLikelihoodAdversary, RepeatingXorAdversary,
};
use crate::analysis::{map_recovery, recovery_probability, PROBABILITY_EPSILON};
use crate::ciphers::BiasedOneTimePad;
use crate::core::{
    Adversary, ChallengePair, ChallengeView, Cipher, Ciphertext, Error, Key, Result,
};

use super::config::{encode_hex, AdversaryChoice, CipherChoice, ExperimentForm};
use super::security::format_probability;

const EXAMPLE_BIT: bool = false;
const EXAMPLE_CHALLENGER_SEED: u64 = 0x6174_7461_636b_0001;
const EXAMPLE_ADVERSARY_SEED: u64 = 0x6174_7461_636b_0002;

/// The quantities a strategy compares to reach its guess, for display only.
///
/// The values come from the same adversary methods each trial calls, so the
/// preview can never contradict the actual decision. `None` means the
/// evidence is omitted because the selected adversary cannot run.
#[derive(Clone, Debug, PartialEq)]
enum Evidence {
    /// No evidence is used: the guess is a fair coin flip.
    Random,
    /// Optimal likelihood: `(P[c|m0], P[c|m1])`.
    Likelihood { p0: f64, p1: f64 },
    /// Biased key: `(log P[k0], log P[k1])` for the implied keys.
    KeyLikelihood { log0: f64, log1: f64 },
    /// Repeating XOR: which candidates satisfy the repeated-key structure.
    Consistency { possible0: bool, possible1: bool },
    /// Leaked bit: the leaked value and each message's bit at that position.
    LeakedBits {
        leaked: bool,
        bit0: bool,
        bit1: bool,
    },
}

#[derive(Clone, Debug)]
struct MapPreview {
    recovered_message: Option<Vec<u8>>,
    recovery_probability: f64,
}

/// A deterministic, illustrative encryption and adversary decision.
///
/// This is deliberately separate from the real security game: the fixed bit and
/// key are shown for education and are never used in experiment statistics.
#[derive(Clone, Debug)]
pub struct ExampleView {
    cipher: CipherChoice,
    adversary: AdversaryChoice,
    parameter: String,
    pair: ChallengePair,
    key: Key,
    ciphertext: Ciphertext,
    guess: Option<bool>,
    evidence: Option<Evidence>,
    map_recovery: Option<MapPreview>,
}

impl ExampleView {
    /// Plays one fixed-bit, fixed-seed example with the configured components.
    pub fn build(form: &ExperimentForm) -> Result<Self> {
        let configuration = form.build()?;
        configuration.cipher.cipher().validate()?;
        configuration.adversary.validate(&configuration.cipher)?;

        let mut adversary_rng = ChaCha20Rng::seed_from_u64(EXAMPLE_ADVERSARY_SEED);
        let mut trial = configuration.adversary.fresh_trial();
        let pair = trial.choose_messages(&mut adversary_rng)?;
        pair.validate()?;

        let mut challenger_rng = ChaCha20Rng::seed_from_u64(EXAMPLE_CHALLENGER_SEED);
        let key = configuration
            .cipher
            .cipher()
            .sample_key(pair.m0.len(), &mut challenger_rng)?;
        let ciphertext = configuration
            .cipher
            .cipher()
            .encrypt(&key, pair.message(EXAMPLE_BIT))?;
        let view = ChallengeView {
            m0: &pair.m0,
            m1: &pair.m1,
            ciphertext: &ciphertext,
        };
        let guess = trial.guess(&view, &mut adversary_rng)?;
        let evidence = evidence_for(configuration.adversary.as_ref(), &view)?;
        let map_recovery = map_preview_for(configuration.cipher.cipher().as_ref(), &view)?;

        Ok(Self {
            cipher: form.cipher,
            adversary: form.adversary,
            parameter: form.parameter.clone(),
            pair,
            key,
            ciphertext,
            guess: Some(guess),
            evidence: Some(evidence),
            map_recovery,
        })
    }

    /// Keeps the cipher illustration available when an adversary cannot run.
    pub fn build_with_fallback(form: &ExperimentForm) -> Result<Self> {
        match Self::build(form) {
            Ok(example) => Ok(example),
            Err(_) => {
                let mut fallback_form = form.clone();
                fallback_form.adversary = AdversaryChoice::Random;
                let mut example = Self::build(&fallback_form)?;
                example.adversary = form.adversary;
                example.guess = None;
                example.evidence = None;
                Ok(example)
            }
        }
    }

    fn lines(&self) -> Vec<Line<'static>> {
        let mut lines = vec![section_title(format!("CIPHER — {}", self.cipher.name()))];
        match self.cipher {
            CipherChoice::Identity => {
                lines.push(Line::from("E((), m) = m"));
                lines.push(Line::from(
                    "The only key is empty; plaintext is not hidden.",
                ));
            }
            CipherChoice::OneTimePad => {
                lines.push(Line::from("E(k, m) = m XOR k"));
                lines.push(Line::from(
                    "A fresh uniform key has one full byte per message byte.",
                ));
                lines.push(Line::from(
                    "For each c and m, exactly one k = c XOR m explains c.",
                ));
            }
            CipherChoice::BiasedOneTimePad => {
                lines.push(Line::from("E(k, m) = m XOR k"));
                lines.push(Line::from(format!(
                    "Each key bit is 1 with probability p = {}.",
                    self.parameter
                )));
                lines.push(Line::from(
                    "p = 0.5 gives uniform keys; other values make some keys more likely.",
                ));
            }
            CipherChoice::RepeatingXor => {
                lines.push(Line::from(format!(
                    "E(k, m)[i] = m[i] XOR k[i mod {}]",
                    self.parameter
                )));
                lines.push(Line::from("The same key slots repeat across the message."));
            }
            CipherChoice::LeakedBitOtp => {
                lines.push(Line::from(format!(
                    "E(k, m) = (m XOR k, m[bit {}])",
                    self.parameter
                )));
                lines.push(Line::from(
                    "The body is padded, but the separate plaintext bit bypasses the pad.",
                ));
            }
        }

        lines.push(Line::from(""));
        lines.push(Line::from(format!("m0 = {}", encode_hex(&self.pair.m0))));
        lines.push(Line::from(format!("m1 = {}", encode_hex(&self.pair.m1))));
        lines.push(Line::from(
            "Fixed example bit b = 0, so the challenger encrypts m0.",
        ));
        lines.push(Line::from(format!("k  = {}", display_bytes(&self.key))));

        match self.cipher {
            CipherChoice::Identity => {
                lines.push(Line::from(format!(
                    "c  = m0 = {}",
                    encode_hex(&self.ciphertext.body)
                )));
            }
            CipherChoice::RepeatingXor => {
                let expanded = (0..self.pair.m0.len())
                    .map(|index| self.key[index % self.key.len()])
                    .collect::<Vec<_>>();
                lines.push(Line::from(format!(
                    "repeated k = {}",
                    display_bytes(&expanded)
                )));
                lines.push(Line::from(format!(
                    "c = m0 XOR repeated k = {}",
                    encode_hex(&self.ciphertext.body)
                )));
            }
            CipherChoice::LeakedBitOtp => {
                lines.push(Line::from(format!(
                    "body = m0 XOR k = {}",
                    encode_hex(&self.ciphertext.body)
                )));
                lines.push(Line::from(format!(
                    "leaked plaintext bit = {}",
                    self.ciphertext
                        .leaked_bit
                        .map(|bit| if bit { "1" } else { "0" })
                        .unwrap_or("?")
                )));
            }
            CipherChoice::OneTimePad => {
                lines.push(Line::from(format!(
                    "c  = m0 XOR k = {}",
                    encode_hex(&self.ciphertext.body)
                )));
            }
            CipherChoice::BiasedOneTimePad => {
                lines.push(Line::from(format!(
                    "c  = m0 XOR k = {}",
                    encode_hex(&self.ciphertext.body)
                )));
                if let Some(map_recovery) = &self.map_recovery {
                    if let Some(recovered) = &map_recovery.recovered_message {
                        lines.push(Line::from(format!(
                            "MAP RECOVERY: Most likely plaintext is {} with probability {}",
                            encode_hex(recovered),
                            format_probability(map_recovery.recovery_probability)
                        )));
                    } else {
                        lines.push(Line::from(
                            "MAP RECOVERY: Every plaintext is equally likely",
                        ));
                    }
                }
            }
        }

        lines.push(Line::from(""));
        lines.push(section_title(format!(
            "ADVERSARY — {}",
            self.adversary.name()
        )));
        match self.adversary {
            AdversaryChoice::Random => {
                lines.push(Line::from("Ignore the ciphertext and flip a fair coin."));
            }
            AdversaryChoice::Optimal => {
                lines.push(Line::from("Compare P[c | m0] with P[c | m1]."));
                lines.push(Line::from(
                    "Choose the larger likelihood; break ties randomly.",
                ));
            }
            AdversaryChoice::BiasedKey => {
                lines.push(Line::from(
                    "Derive the key implied by each candidate message:",
                ));
                lines.push(Line::from(format!(
                    "k0 = c XOR m0 = {}",
                    self.derived_key(false)
                )));
                lines.push(Line::from(format!(
                    "k1 = c XOR m1 = {}",
                    self.derived_key(true)
                )));
                lines.push(Line::from("Choose the candidate whose key is more likely."));
            }
            AdversaryChoice::RepeatingXor => {
                lines.push(Line::from(
                    "Derive the key bytes implied by each candidate:",
                ));
                lines.push(Line::from(format!(
                    "c XOR m0 = {}",
                    self.derived_key(false)
                )));
                lines.push(Line::from(format!("c XOR m1 = {}", self.derived_key(true))));
                lines.push(Line::from(
                    "Check which candidate satisfies every repeated-key slot.",
                ));
            }
            AdversaryChoice::LeakedBit => {
                lines.push(Line::from(
                    "Compare the ciphertext's leaked bit with each message.",
                ));
                lines.push(Line::from(
                    "The message with the matching bit is the guess.",
                ));
            }
        }

        lines.push(Line::from(""));
        match (&self.evidence, self.guess) {
            (Some(evidence), Some(guess)) => push_decision(&mut lines, evidence, guess),
            _ => {
                lines.push(Line::from(Span::styled(
                    "No example guess from the selected adversary.",
                    Style::default().fg(Color::Yellow),
                )));
                lines.push(Line::from(
                    "The cipher example and decision rule above remain illustrative.",
                ));
            }
        }
        lines
    }

    fn derived_key(&self, message1: bool) -> String {
        let message = self.pair.message(message1);
        let bytes = self
            .ciphertext
            .body
            .iter()
            .zip(message)
            .map(|(ciphertext, message)| ciphertext ^ message)
            .collect::<Vec<_>>();
        display_bytes(&bytes)
    }
}

/// Collects the decision evidence a strategy computes for one challenge view.
///
/// The values come from the same adversary methods the trial calls, so the
/// preview can never contradict the actual guess. Only the five built-in
/// strategies are recognized; everything else falls through to the random
/// coin, and the fallback path omits the evidence entirely.
fn evidence_for(adversary: &dyn Adversary, view: &ChallengeView<'_>) -> Result<Evidence> {
    if let Some(optimal) = adversary
        .as_any()
        .downcast_ref::<OptimalLikelihoodAdversary>()
    {
        let (p0, p1) = optimal.likelihoods(view.ciphertext);
        Ok(Evidence::Likelihood { p0, p1 })
    } else if let Some(biased) = adversary.as_any().downcast_ref::<BiasedKeyAdversary>() {
        let (log0, log1) = biased.key_log_likelihoods(view)?;
        Ok(Evidence::KeyLikelihood { log0, log1 })
    } else if let Some(repeating) = adversary.as_any().downcast_ref::<RepeatingXorAdversary>() {
        let (possible0, possible1) = repeating.consistency(view);
        Ok(Evidence::Consistency {
            possible0,
            possible1,
        })
    } else if let Some(leaked) = adversary.as_any().downcast_ref::<LeakedBitAdversary>() {
        let (bit0, bit1) = leaked.message_bits(view)?;
        let leaked = view
            .ciphertext
            .leaked_bit
            .ok_or_else(|| Error::InvalidCiphertext("no plaintext bit was leaked".to_owned()))?;
        Ok(Evidence::LeakedBits { leaked, bit0, bit1 })
    } else {
        Ok(Evidence::Random)
    }
}

fn map_preview_for(cipher: &dyn Cipher, view: &ChallengeView<'_>) -> Result<Option<MapPreview>> {
    if let Some(biased) = cipher.as_any().downcast_ref::<BiasedOneTimePad>() {
        let probability_one = biased.probability_one();
        let recovered_message = map_recovery(probability_one, &view.ciphertext.body)?;
        let recovery_probability =
            recovery_probability(probability_one, view.ciphertext.body.len() * 8)?;
        Ok(Some(MapPreview {
            recovered_message,
            recovery_probability,
        }))
    } else {
        Ok(None)
    }
}

/// Renders the decision record: the evidence, the guess, and the fixed truth.
fn push_decision(lines: &mut Vec<Line<'static>>, evidence: &Evidence, guess: bool) {
    match evidence {
        Evidence::Random => {
            lines.push(Line::from("The guess ignores c: a fair coin decides."));
        }
        Evidence::Likelihood { p0, p1 } => {
            lines.push(Line::from(format!(
                "P[c | m0] = {}",
                super::security::format_probability(*p0)
            )));
            lines.push(Line::from(format!(
                "P[c | m1] = {}",
                super::security::format_probability(*p1)
            )));
            if (*p0 - *p1).abs() <= PROBABILITY_EPSILON {
                lines.push(Line::from(
                    "Equal likelihoods: nothing to exploit; the tie is broken by coin.",
                ));
            } else if p1 > p0 {
                lines.push(Line::from("P[c | m1] is larger: the evidence favors m1."));
            } else {
                lines.push(Line::from("P[c | m0] is larger: the evidence favors m0."));
            }
        }
        Evidence::KeyLikelihood { log0, log1 } => {
            lines.push(Line::from(format!("log P[k0] = {log0:.4}")));
            lines.push(Line::from(format!("log P[k1] = {log1:.4}")));
            if log0 == log1 {
                lines.push(Line::from(
                    "Equal key probabilities: the tie is broken by coin.",
                ));
            } else if log1 > log0 {
                lines.push(Line::from("k1 is more likely: the evidence favors m1."));
            } else {
                lines.push(Line::from("k0 is more likely: the evidence favors m0."));
            }
        }
        Evidence::Consistency {
            possible0,
            possible1,
        } => {
            lines.push(Line::from(format!(
                "m0 satisfies every repeated-key slot: {possible0}"
            )));
            lines.push(Line::from(format!(
                "m1 satisfies every repeated-key slot: {possible1}"
            )));
            lines.push(Line::from(match (possible0, possible1) {
                (true, false) => "Only m0 explains c.",
                (false, true) => "Only m1 explains c.",
                (true, true) => "Both candidates explain c: the tie is broken by coin.",
                (false, false) => "Neither candidate explains c.",
            }));
        }
        Evidence::LeakedBits { leaked, bit0, bit1 } => {
            lines.push(Line::from(format!(
                "leaked bit = {}, m0's bit = {}, m1's bit = {}",
                u8::from(*leaked),
                u8::from(*bit0),
                u8::from(*bit1)
            )));
            lines.push(Line::from(if *leaked == *bit0 {
                "The leak matches m0, not m1."
            } else {
                "The leak matches m1, not m0."
            }));
        }
    }

    lines.push(Line::from(Span::styled(
        format!("→ guess {}", if guess { "m1" } else { "m0" }),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    let won = guess == EXAMPLE_BIT;
    lines.push(Line::from(vec![
        Span::styled("Challenger encrypted m0 — ".to_owned(), Style::default()),
        Span::styled(
            if won { "right" } else { "wrong" }.to_owned(),
            Style::default().fg(if won { Color::LightGreen } else { Color::Red }),
        ),
        Span::styled(" for this fixed sample.".to_owned(), Style::default()),
    ]));
}

/// Renders the current deterministic configuration example.
///
/// Configuration errors are shown by the form pane instead, so this panel
/// stays purely illustrative.
pub fn render_preview(
    frame: &mut Frame<'_>,
    area: Rect,
    example: Option<&ExampleView>,
    editing: bool,
) {
    let block = Block::default().title(" EXAMPLE ").borders(Borders::ALL);
    if editing {
        frame.render_widget(
            Paragraph::new("Commit or restore the active edit to update the example.")
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let Some(example) = example else {
        frame.render_widget(
            Paragraph::new("The example is unavailable for this configuration.")
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };
    frame.render_widget(
        Paragraph::new(example.lines())
            .block(block)
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn section_title(title: String) -> Line<'static> {
    Line::from(Span::styled(
        title,
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))
}

fn display_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "<empty>".to_owned()
    } else {
        encode_hex(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{Evidence, ExampleView};
    use crate::tui::{AdversaryChoice, CipherChoice, ExperimentForm};

    #[test]
    fn default_example_is_deterministic() {
        let form = ExperimentForm::default();
        let first = ExampleView::build(&form).unwrap();
        let second = ExampleView::build(&form).unwrap();
        assert_eq!(first.key, second.key);
        assert_eq!(first.ciphertext, second.ciphertext);
        assert_eq!(first.guess, second.guess);
        assert_eq!(first.pair, form.build().unwrap().pair);
        assert!(matches!(first.evidence, Some(Evidence::Random)));
        assert_eq!(first.evidence, second.evidence);
    }

    #[test]
    fn repeating_xor_example_uses_the_selected_messages_and_attack() {
        let mut form = ExperimentForm::default();
        form.cipher = CipherChoice::RepeatingXor;
        form.adversary = AdversaryChoice::RepeatingXor;
        form.message_len = "2".to_owned();
        form.parameter = "1".to_owned();
        form.m0 = "0000".to_owned();
        form.m1 = "0001".to_owned();
        form.trials = "1".to_owned();
        let example = ExampleView::build(&form).unwrap();
        assert_eq!(example.pair.m0, vec![0, 0]);
        assert_eq!(example.pair.m1, vec![0, 1]);
        assert_eq!(example.guess, Some(false), "the consistent candidate is m0");
        assert_eq!(
            example.evidence,
            Some(Evidence::Consistency {
                possible0: true,
                possible1: false
            }),
            "m0 satisfies the repeated slot while m1 does not"
        );
        assert_eq!(example.key.len(), 1);
        assert_eq!(
            example.ciphertext.body,
            vec![example.key[0], example.key[0]]
        );
    }

    #[test]
    fn four_byte_cipher_preview_survives_unavailable_adversaries() {
        for adversary in [
            AdversaryChoice::BiasedKey,
            AdversaryChoice::RepeatingXor,
            AdversaryChoice::LeakedBit,
        ] {
            let mut form = ExperimentForm::default();
            form.adversary = adversary;
            form.message_len = "4".to_owned();
            form.m0 = "00000000".to_owned();
            form.m1 = "00000001".to_owned();
            let example = ExampleView::build_with_fallback(&form).unwrap();
            assert_eq!(example.pair.m0.len(), 4);
            assert_eq!(example.key.len(), 4);
            assert_eq!(example.ciphertext.body.len(), 4);
            assert_eq!(example.guess, None);
            assert_eq!(example.evidence, None);
        }
    }

    #[test]
    fn four_byte_optimal_likelihood_preview_uses_the_analytic_model() {
        let mut form = ExperimentForm::default();
        form.adversary = AdversaryChoice::Optimal;
        form.message_len = "4".to_owned();
        form.m0 = "00000000".to_owned();
        form.m1 = "00000001".to_owned();
        let example = ExampleView::build(&form).unwrap();
        assert_eq!(example.pair.m0.len(), 4);
        assert!(example.guess.is_some());
        let (p0, p1) = match example.evidence.expect("evidence exists") {
            Evidence::Likelihood { p0, p1 } => (p0, p1),
            other => panic!("expected likelihood evidence, got {other:?}"),
        };
        // A four-byte OTP gives 2^-32 under both messages: an exact power of
        // two, and a tie the fixed coin breaks.
        assert_eq!(p0, 0.5f64.powi(32));
        assert_eq!(p1, 0.5f64.powi(32));
    }

    #[test]
    fn optimal_evidence_is_the_uniform_otp_tie() {
        let mut form = ExperimentForm::default();
        form.adversary = AdversaryChoice::Optimal;
        let example = ExampleView::build(&form).unwrap();
        let (p0, p1) = match example.evidence.expect("evidence exists") {
            Evidence::Likelihood { p0, p1 } => (p0, p1),
            other => panic!("expected likelihood evidence, got {other:?}"),
        };
        // One-byte OTP: every ciphertext is equally likely under both messages.
        assert_eq!(p0, 1.0 / 256.0);
        assert_eq!(p1, 1.0 / 256.0);
        assert!(
            example.guess.is_some(),
            "the tie is broken by the fixed coin"
        );
    }

    #[test]
    fn identity_evidence_fully_separates_the_messages() {
        let mut form = ExperimentForm::default();
        form.cipher = CipherChoice::Identity;
        form.adversary = AdversaryChoice::Optimal;
        let example = ExampleView::build(&form).unwrap();
        let (p0, p1) = match example.evidence.expect("evidence exists") {
            Evidence::Likelihood { p0, p1 } => (p0, p1),
            other => panic!("expected likelihood evidence, got {other:?}"),
        };
        assert_eq!(p0, 1.0);
        assert_eq!(p1, 0.0);
        assert_eq!(example.guess, Some(false));
    }

    #[test]
    fn evidence_always_agrees_with_the_trial_guess() {
        let configurations = [
            // Random: a coin flip with no evidence.
            ExperimentForm::default(),
            // Optimal on the OTP: an exact likelihood tie.
            {
                let mut form = ExperimentForm::default();
                form.adversary = AdversaryChoice::Optimal;
                form
            },
            // Optimal on the identity cipher: decisive likelihoods.
            {
                let mut form = ExperimentForm::default();
                form.cipher = CipherChoice::Identity;
                form.adversary = AdversaryChoice::Optimal;
                form
            },
            // Biased key: the likelier implied key decides.
            {
                let mut form = ExperimentForm::default();
                form.cipher = CipherChoice::BiasedOneTimePad;
                form.adversary = AdversaryChoice::BiasedKey;
                form.parameter = "0.8".to_owned();
                form
            },
            // Repeating XOR: only one candidate satisfies the reused slot.
            {
                let mut form = ExperimentForm::default();
                form.cipher = CipherChoice::RepeatingXor;
                form.adversary = AdversaryChoice::RepeatingXor;
                form.message_len = "2".to_owned();
                form.parameter = "1".to_owned();
                form.m0 = "0000".to_owned();
                form.m1 = "0001".to_owned();
                form
            },
            // Leaked bit: the leaked value identifies the message directly.
            {
                let mut form = ExperimentForm::default();
                form.cipher = CipherChoice::LeakedBitOtp;
                form.adversary = AdversaryChoice::LeakedBit;
                form.parameter = "0".to_owned();
                form
            },
        ];
        for form in configurations {
            let example = ExampleView::build(&form).unwrap();
            let guess = example.guess.expect("guess exists");
            match example.evidence.expect("evidence exists") {
                Evidence::Random => {}
                Evidence::Likelihood { p0, p1 } => {
                    if p0 != p1 {
                        assert_eq!(guess, p1 > p0, "guess must follow the larger likelihood");
                    }
                }
                Evidence::KeyLikelihood { log0, log1 } => {
                    if log0 != log1 {
                        assert_eq!(guess, log1 > log0, "guess must follow the likelier key");
                    }
                }
                Evidence::Consistency {
                    possible0,
                    possible1,
                } => {
                    if possible0 != possible1 {
                        assert_eq!(
                            guess, possible1,
                            "guess must follow the consistent candidate"
                        );
                    }
                }
                Evidence::LeakedBits { leaked, bit0, bit1 } => {
                    assert_ne!(bit0, bit1, "challenge messages must differ at the leak");
                    assert_eq!(guess, leaked == bit1, "guess must match the leaked bit");
                }
            }
        }
    }
}
