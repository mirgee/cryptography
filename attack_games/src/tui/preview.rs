use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::core::{ChallengePair, ChallengeView, Ciphertext, Key, Result};

use super::config::{encode_hex, AdversaryChoice, CipherChoice, ExperimentForm};

const EXAMPLE_BIT: bool = false;
const EXAMPLE_CHALLENGER_SEED: u64 = 0x6174_7461_636b_0001;
const EXAMPLE_ADVERSARY_SEED: u64 = 0x6174_7461_636b_0002;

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
        let guess = trial.guess(
            &ChallengeView {
                m0: &pair.m0,
                m1: &pair.m1,
                ciphertext: &ciphertext,
            },
            &mut adversary_rng,
        )?;

        Ok(Self {
            cipher: form.cipher,
            adversary: form.adversary,
            parameter: form.parameter.clone(),
            pair,
            key,
            ciphertext,
            guess: Some(guess),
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
            CipherChoice::OneTimePad | CipherChoice::BiasedOneTimePad => {
                lines.push(Line::from(format!(
                    "c  = m0 XOR k = {}",
                    encode_hex(&self.ciphertext.body)
                )));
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
        if let Some(guess) = self.guess {
            let won = guess == EXAMPLE_BIT;
            lines.push(Line::from(Span::styled(
                format!(
                    "Example guess: {} (bit {}) — {}",
                    if guess { "m1" } else { "m0" },
                    u8::from(guess),
                    if won { "CORRECT" } else { "INCORRECT" }
                ),
                Style::default()
                    .fg(if won { Color::LightGreen } else { Color::Red })
                    .add_modifier(Modifier::BOLD),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "No example guess from the selected adversary.",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(
                "The cipher example and decision rule above remain illustrative.",
            ));
        }
        lines.push(Line::from(
            "Fixed-seed illustration only; this is not an experiment trial.",
        ));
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
    let block = Block::default()
        .title(" CIPHER & ADVERSARY EXAMPLE ")
        .borders(Borders::ALL);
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
    use super::ExampleView;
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
        assert_eq!(example.key.len(), 1);
        assert_eq!(
            example.ciphertext.body,
            vec![example.key[0], example.key[0]]
        );
    }

    #[test]
    fn four_byte_cipher_preview_survives_unavailable_adversaries() {
        for adversary in [
            AdversaryChoice::Optimal,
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
        }
    }
}
