//! Typed post-C17 identity envelope. Cryptographic/historical validation never
//! establishes present issuer grantability; database and policy owners fence it.
mod generated;
mod participant_generated;
mod scalar;
mod wire;

pub use scalar::*;
pub use wire::*;

#[cfg(test)]
mod tests;
