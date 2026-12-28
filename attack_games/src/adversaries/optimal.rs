use std::any::Any;
use std::sync::Arc;

use rand::RngCore;

use crate::analysis::{conditional_distribution, CiphertextDistribution, PROBABILITY_EPSILON};
use crate::core::{
    Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Ciphertext,
    DistributionModel, EnumerableCipher, Error, Result,
};

/// Bayes-optimal adversary for a small deterministic enumerable cipher.
///
/// It compares `P[c | m0]` with `P[c | m1]` using the actual weighted key
/// distribution and guesses the more likely message. Ties are broken randomly.
/// Structured ciphers expose a compact analytic model whose probabilities are
/// evaluated per trial, so the adversary scales to message spaces far beyond
/// enumeration; otherwise the two conditional distributions are enumerated.
pub struct OptimalLikelihoodAdversary {
    cipher: Arc<dyn EnumerableCipher>,
    pair: ChallengePair,
    model: LikelihoodModel,
}

/// The exact decision evidence, either enumerated once or evaluated on demand.
#[derive(Clone)]
enum LikelihoodModel {
    /// Exhaustively enumerated conditional distributions.
    Enumerated {
        distribution0: CiphertextDistribution,
        distribution1: CiphertextDistribution,
    },
    /// A compact analytic model evaluated per ciphertext.
    Analytic(DistributionModel),
}

impl LikelihoodModel {
    /// The two conditional probabilities of a ciphertext, `(P[c|m0], P[c|m1])`.
    fn likelihoods(&self, pair: &ChallengePair, ciphertext: &Ciphertext) -> (f64, f64) {
        match self {
            Self::Enumerated {
                distribution0,
                distribution1,
            } => pair_likelihoods(distribution0, distribution1, ciphertext),
            Self::Analytic(model) => (
                model.probability(&pair.m0, ciphertext),
                model.probability(&pair.m1, ciphertext),
            ),
        }
    }
}

impl OptimalLikelihoodAdversary {
    /// Precomputes both public conditional distributions, or their analytic model.
    pub fn new(cipher: &CipherBundle, pair: ChallengePair) -> Result<Self> {
        let enumerable = cipher.enumerable().ok_or_else(|| {
            Error::Incompatible(
                "the optimal likelihood adversary requires an enumerable cipher".to_owned(),
            )
        })?;
        let model = match enumerable.analytic_model() {
            Some(model) => LikelihoodModel::Analytic(model),
            None => {
                let distribution0 = conditional_distribution(enumerable.as_ref(), &pair.m0)?;
                let distribution1 = conditional_distribution(enumerable.as_ref(), &pair.m1)?;
                LikelihoodModel::Enumerated {
                    distribution0,
                    distribution1,
                }
            }
        };
        Ok(Self {
            cipher: enumerable.clone(),
            pair,
            model,
        })
    }

    /// The two conditional probabilities of a ciphertext, `(P[c|m0], P[c|m1])`.
    ///
    /// This is the exact decision evidence each trial compares; the terminal
    /// preview displays the same values.
    pub fn likelihoods(&self, ciphertext: &Ciphertext) -> (f64, f64) {
        self.model.likelihoods(&self.pair, ciphertext)
    }
}

fn pair_likelihoods(
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
    ciphertext: &Ciphertext,
) -> (f64, f64) {
    (
        distribution0.probability(ciphertext),
        distribution1.probability(ciphertext),
    )
}

struct Trial {
    pair: ChallengePair,
    model: LikelihoodModel,
}

impl AdversaryTrial for Trial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, view: &ChallengeView<'_>, rng: &mut dyn RngCore) -> Result<bool> {
        let (p0, p1) = self.model.likelihoods(&self.pair, view.ciphertext);
        if (p0 - p1).abs() <= PROBABILITY_EPSILON {
            Ok(rng.next_u32() & 1 == 1)
        } else {
            Ok(p1 > p0)
        }
    }
}

impl Adversary for OptimalLikelihoodAdversary {
    fn name(&self) -> &str {
        "Optimal likelihood"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(Trial {
            pair: self.pair.clone(),
            model: self.model.clone(),
        })
    }

    fn validate(&self, cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()?;
        let actual = cipher.enumerable().ok_or_else(|| {
            Error::Incompatible("optimal likelihood requires enumeration".to_owned())
        })?;
        if Arc::ptr_eq(&self.cipher, actual) {
            Ok(())
        } else {
            Err(Error::Incompatible(
                "the likelihood model was built for a different cipher".to_owned(),
            ))
        }
    }
}
