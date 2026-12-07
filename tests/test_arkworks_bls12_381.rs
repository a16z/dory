//! BLS12-381 arkworks backend integration tests.

#![cfg(feature = "bls12-381")]

use ark_bls12_381 as engine;
use dory_pcs::backends::arkworks::bls12_381 as backend;
use dory_pcs::backends::arkworks::BLS12_381 as Curve;

mod arkworks;
