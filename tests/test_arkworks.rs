//! BN254 arkworks backend integration tests.

#![cfg(feature = "bn254")]

use ark_bn254 as engine;
use dory_pcs::backends::arkworks as backend;
use dory_pcs::backends::arkworks::BN254 as Curve;

mod arkworks;

/// Byte edits that make a canonical BN254 point encoding non-canonical.
///
/// The arkworks short Weierstrass encoding stores coordinates little-endian and
/// puts its flags in the top bits of the last byte (0x80 marks a negative y).
mod noncanonical {
    /// Sets a coordinate byte of an encoded point at infinity.
    pub(crate) fn set_infinity_coordinate(bytes: &mut [u8]) {
        bytes[0] = 1;
    }

    /// Toggles the y-sign flag of an uncompressed finite point.
    pub(crate) fn flip_sign(bytes: &mut [u8]) {
        *bytes.last_mut().unwrap() ^= 0x80;
    }
}
