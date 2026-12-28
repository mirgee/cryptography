# Attack Games

An interactive, educational Rust laboratory for Chapter 2 of Dan Boneh and
Victor Shoup's *A Graduate Course in Applied Cryptography*. All ciphers and
messages are local, synthetic teaching examples—not production cryptography.

## Run

```sh
cargo run
```

The default configuration is a one-byte one-time pad, random guessing, 1,000
trials, and a fresh random seed. Enter a decimal seed to make the run repeatable.
The actual seed is always shown and retained for same-seed repetition.

### Controls

| Key | Action |
| --- | --- |
| `1`, `2`, `3`, `Tab` | Configuration, experiment, and exact analysis pages |
| `Up`, `Down` | Select a configuration field |
| `Left`, `Right` | Cycle a cipher/adversary, nudge message bytes, key-bit bias, or leaked-bit index, or scroll exact distributions |
| `Enter` | Edit/commit a text field |
| `Esc` | Restore a field while editing |
| `s` | Start the configured experiment |
| `p` | Pause/resume between trials |
| `c` | Cancel and preserve partial statistics |
| `r` | Repeat the last validated configuration and actual seed |
| `x` | Recompute exhaustive analysis |
| `q` | Quit |

Messages are hexadecimal byte strings. The biased-OTP parameter is
`Pr[key bit = 1]`, not a probability of zero. Repeating XOR uses a uniformly
sampled key of the specified byte length, repeated over the message. For the
leaked-bit OTP, bit 0 is the least significant bit of byte 0.

## Mathematical correspondence

### Bit-guessing semantic security

`SemanticSecurityGame` implements the requested attack game directly:

1. A fresh per-trial adversary chooses distinct equal-length `m0` and `m1`.
2. The challenger samples a secret bit `b` and a fresh key `K`.
3. The adversary receives only `m0`, `m1`, and `E(K,m_b)` through
   `ChallengeView`, and outputs a guess.
4. The game records whether the guess equals `b`.

The key and bit are local to the challenger and are not fields of
`ChallengeView` or `TrialOutcome`. Each trial uses independently derived ChaCha20
RNG streams for challenger and adversary. A pause does not consume randomness;
resuming continues the same deterministic schedule.

For `N` trials with `W` wins, the displayed estimators are

```text
p_hat = W/N
advantage_hat = |p_hat - 1/2|.
```

A 95% **Wilson score interval** is used for `Pr[win]` because it remains bounded
and behaves better than a normal approximation near 0 and 1 or for small `N`.
The advantage interval is the image of the probability interval under
`A(p)=|p-1/2|`. Consequently, its lower endpoint is zero whenever the
probability interval contains `1/2`; it is not an artificially symmetric
interval around the estimate.

Empirical agreement with a security expectation is statistical evidence only.
It is never treated as a proof of security.

### Exhaustive conditional distributions

For a deterministic cipher and a finite weighted key distribution, exact
analysis enumerates

```text
P[c | m] = Pr[E(K,m) = c]
         = sum_k Pr[K=k] * 1[E(k,m) = c].
```

This includes nonuniform biased keys and omitted zero-probability support. Key
weights and resulting distributions are checked to sum to one within a numerical
tolerance. “Exact” means **exhaustive, not sampled**; arithmetic is `f64`, with
absolute probability tolerance `1e-12` for distribution comparisons and `1e-9`
for normalization checks.

Perfect security requires identical conditional distributions for every message
pair. The checker compares each distribution with the first distribution:
equality is transitive, so this is equivalent to checking all quadratic pairs.
A failure includes two messages, a ciphertext, and both probabilities. An
explicit-message-set checker is also available when the full byte-string space
is too large.

For challenge distributions `P0` and `P1`:

```text
TV(P0,P1) = 1/2 * sum_c |P0(c) - P1(c)|
optimal Pr[win] = (1 + TV)/2
optimal bit-guessing advantage = TV/2.
```

The last expression uses this project's requested advantage convention
`|Pr[win]-1/2|`; it is not twice that quantity. The likelihood adversary chooses
the message with greater conditional ciphertext probability and breaks ties
randomly, attaining this optimum for the enumerated model.

### Analytic models for large message spaces

Enumeration is exponential in the message length, so beyond two bytes the
exact analysis switches to compact analytic models. Each built-in cipher
exposes the structure of `P[c|m]` directly through `DistributionModel`:

| Model        | Ciphers                                                       | `P[c\|m]`                                            |
| ------------ | ------------------------------------------------------------- | ---------------------------------------------------- |
| `PointMass`  | Identity                                                      | `1` when `c = m`, else `0`                           |
| `Uniform`    | OTP; biased OTP at `p = 1/2`; repeating XOR with `r >= n`     | `2^(-8n)` for every ciphertext                       |
| `ProductBits`| Biased OTP                                                    | independent bits; `Ber(p)` or `Ber(1-p)` per message bit |
| `RepeatedKey`| Repeating XOR, `r < n`                                        | `2^(-8r)` on the period-`r` coset of `m`, else `0`   |
| `LeakedBit`  | Leaked-bit OTP                                                | `2^(-8n)` when the leaked bit matches `m`, else `0`  |

These support exact point evaluation (`P[c|m]` in linear time), closed-form
pairwise total variation and a largest-discrepancy witness, and a whole-space
security certificate covering all `256^n` messages rather than an enumerated
prefix. The enumerated path remains the fallback for unstructured ciphers and
is used as the test oracle: the tests assert bit-for-bit agreement between the
analytic models and exhaustive enumeration for every one-byte message pair and
representative two-byte pairs.

### Constructions and known attacks

| Cipher | Implementation | Security observation |
| --- | --- | --- |
| Identity | Singleton empty key; ciphertext equals message | Distinct messages have disjoint distributions; optimal advantage `1/2` |
| One-time pad | Uniform fresh full-length key; XOR | All conditional distributions are identical; TV and advantage are zero |
| Biased OTP | Independent key bits with configurable `Pr[1]=p`; XOR | For a one-bit challenge, optimal success is `max(p,1-p)` and advantage `|p-1/2|` |
| Repeating-byte XOR | Uniform `r`-byte key repeated across an `n`-byte message | Reuse constraints expose inconsistent message candidates |
| OTP + leaked bit | `(K xor m, m[bit_index])` | If challenge messages differ at that bit, direct lookup always wins |

All constructions satisfy `D(k,E(k,m))=m` over their supported inputs, including
the deliberately insecure ones. Decryption correctness does not imply security.

For Shannon's key-size intuition, the full `n`-byte message space has `256^n`
messages. The ordinary OTP has `256^n` independent keys. Repeating XOR with
`r<n` has only `256^r` independent keys while remaining decryption-correct; over
the full message space it cannot provide perfect security. Exhaustive checks are
bounded, so larger spaces switch to the analytic models instead of replacing an
exact check with a statistical test; only a cipher with neither capability
reports the space as unanalyzable.

## Architecture

The package has one library and one terminal binary:

- `core`: cipher, optional enumerable-cipher, adversary, and minimal game traits;
- `ciphers` and `adversaries`: interchangeable Chapter 2 components;
- `games`: secret challenge orchestration;
- `experiment`: deterministic sequential engine and nonblocking worker lifecycle;
- `analysis`: exhaustive distributions, analytic models, security witnesses, TV, and statistics;
- `tui`: form validation, application state, ratatui/crossterm rendering.

`SecurityGame` exposes only trial execution and a win/loss outcome, so later
message-recovery, parity-prediction, or distinguishing games can reuse the
experiment engine. Finite enumeration is a separate `EnumerableCipher`
capability, not a requirement of `Cipher`. Encryption is deterministic given a
key; randomized encryption should receive a separate exact-analysis model when
it is needed rather than being silently approximated here.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Tests include property-based decryption, exact weighted probabilities,
normalization, perfect-security passes/failures and witnesses, analytic TV and
advantages, confidence-interval fixtures, deterministic seeds, incompatible
components, fresh adversary state, lifecycle controls, and ratatui `TestBackend`
rendering against known data.

After `cargo build`, a Unix pseudo-terminal smoke test can also be run:

```sh
python3 scripts/tui_smoke.py
```

It drives the actual binary through seeded completion, pause/resume,
cancellation, same-seed restart, exact OTP visualization, and clean exit.

## Practical limits

- Exhaustive enumeration defaults to at most 65,536 keys (`256^2`) per
  distribution and 256 messages for an enumerated full-space security check.
  Larger message spaces use the analytic models above, which are exact for
  every message length; a 128-byte cap on the configuration form keeps
  terminal displays and `f64` probabilities manageable.
- Probability arithmetic is floating point, not arbitrary-precision rational
  arithmetic. Uniform-family probabilities are exact powers of two; the
  independent-bit products are evaluated in log space. Extremely small
  probabilities can still underflow for ciphers without a structured model.
- Only deterministic encryption is modeled by exact analysis.
- Progress is throttled to at most roughly 1,000 chart snapshots per run; final
  statistics always include every completed trial. The sequential `run_all`
  helper retains all records, while the TUI worker retains only chart snapshots.
- Large heatmaps and distribution tables are scrolled/windowed to stay within
  the terminal. Very narrow terminals necessarily truncate explanatory text.
- Worker pause/cancel takes effect between trials, not in the middle of a cipher
  operation.
