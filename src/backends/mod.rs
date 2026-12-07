//! Backend implementations for Dory primitives
//!
//! This module provides concrete implementations of the abstract traits
//! defined in the primitives module. Currently supports:
//! - arkworks: BN254 and BLS12-381 pairing curves using Arkworks

#[cfg(any(feature = "bn254", feature = "bls12-381"))]
pub mod arkworks;

#[cfg(any(feature = "bn254", feature = "bls12-381"))]
pub use arkworks::*;
