//! Arkworks backend for BN254 and BLS12-381.
//!
//! BN254 types and constructors are available directly in this module with
//! the `bn254` feature. The `bls12-381` feature provides the corresponding
//! types in `bls12_381`.

// Each invocation configures the same routines with concrete arkworks types.
macro_rules! arkworks_curve {
    ($engine:ident, $ark_pairing:ident, $curve:ident, $curve_doc:literal, $check_point_encoding:literal) => {
        use engine::$ark_pairing as Engine;
        use $curve as Curve;
        use $engine as engine;

        #[doc = $curve_doc]
        #[derive(Default, Clone, Debug)]
        pub struct $curve;

        const CHECK_POINT_ENCODING: bool = $check_point_encoding;
    };
}

macro_rules! reexport_curve {
    () => {
        pub use ark_field::ArkFr;
        pub use ark_group::{ArkG1, ArkG2, ArkGT, G1Routines, G2Routines};
        pub use ark_poly::ArkworksPolynomial;
        pub use ark_proof::ArkDoryProof;
        pub use ark_setup::{ArkworksProverSetup, ArkworksVerifierSetup};
        pub use blake2b_transcript::Blake2bTranscript;

        #[cfg(feature = "prepared-cache")]
        pub use ark_cache::{
            get_prepared_cache, init_cache, invalidate_cache, is_cached, PreparedCache,
        };
    };
}

#[cfg(feature = "bn254")]
arkworks_curve!(ark_bn254, Bn254, BN254, "The BN254 pairing curve.", true);

#[cfg(feature = "bn254")]
macro_rules! curve_pairing {
    ($implement:ident) => {
        $implement!(
            "BN254::multi_pair",
            "BN254::multi_pair_g2_setup",
            "BN254::multi_pair_g1_setup",
            "BN254::gt_msm"
        );
    };
}

#[cfg(feature = "bn254")]
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_field;

#[cfg(feature = "bn254")]
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_group;

#[cfg(feature = "bn254")]
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_pairing;

#[cfg(feature = "bn254")]
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_poly;

#[cfg(feature = "bn254")]
mod ark_proof;

#[cfg(feature = "bn254")]
mod ark_serde;

#[cfg(feature = "bn254")]
mod ark_setup;

#[cfg(feature = "bn254")]
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod blake2b_transcript;

/// Prepared-point cache for BN254.
///
/// Pairings can reuse prepared G1 and G2 points to skip affine conversion and
/// pairing preprocessing. A lookup returns prepared points when the caller's
/// points match a prefix of the cached points. Otherwise the pairing prepares
/// the caller's points directly.
///
/// # Example
///
/// ```
/// use dory_pcs::backends::arkworks::{init_cache, BN254};
/// use dory_pcs::setup::ProverSetup;
///
/// let setup = ProverSetup::<BN254>::new(4);
/// init_cache(&setup.g1_vec, &setup.g2_vec);
/// ```
#[cfg(all(feature = "bn254", feature = "prepared-cache"))]
pub mod ark_cache;

#[cfg(feature = "bn254")]
reexport_curve!();

#[cfg(feature = "bls12-381")]
pub mod bls12_381;

#[cfg(feature = "bls12-381")]
pub use bls12_381::BLS12_381;
