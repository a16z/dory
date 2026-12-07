//! BLS12-381 arkworks backend integration tests.

#![cfg(feature = "bls12-381")]

use ark_bls12_381 as engine;
use dory_pcs::backends::arkworks::bls12_381 as backend;
use dory_pcs::backends::arkworks::BLS12_381 as Curve;

mod arkworks;

/// Byte edits that make a canonical BLS12-381 point encoding non-canonical.
///
/// ark-bls12-381 uses the zcash encoding: big-endian coordinates with flags in
/// the top three bits of the first byte (0x80 compressed, 0x40 infinity,
/// 0x20 y-sign).
mod noncanonical {
    /// Sets a coordinate byte of an encoded point at infinity.
    pub(crate) fn set_infinity_coordinate(bytes: &mut [u8]) {
        *bytes.last_mut().unwrap() = 1;
    }

    /// Sets the y-sign flag of an uncompressed finite point.
    pub(crate) fn flip_sign(bytes: &mut [u8]) {
        bytes[0] ^= 0x20;
    }
}
