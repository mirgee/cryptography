//! Educational implementations of cryptographic security games.
//!
//! This crate distinguishes **exact exhaustive analysis** from **empirical
//! experiments**. Empirical success in a security game is statistical evidence,
//! never a proof that a cipher is secure.

pub mod adversaries;
pub mod analysis;
pub mod ciphers;
pub mod core;
pub mod experiment;
pub mod games;
pub mod tui;

pub use core::{Error, Result};
