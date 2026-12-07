//! BLS12-381 field, groups, routines, and setup types.

arkworks_curve!(
    ark_bls12_381,
    Bls12_381,
    BLS12_381,
    "The BLS12-381 pairing curve.",
    false
);

macro_rules! curve_pairing {
    ($implement:ident) => {
        $implement!(
            "BLS12_381::multi_pair",
            "BLS12_381::multi_pair_g2_setup",
            "BLS12_381::multi_pair_g1_setup",
            "BLS12_381::gt_msm"
        );
    };
}

// Instantiate the BN254 modules' shared source with BLS12-381 types. The
// ordinary module declarations in the parent keep that source visible to rustfmt.
#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_field {
    include!("ark_field.rs");
}

#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_group {
    include!("ark_group.rs");
}

#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_pairing {
    include!("ark_pairing.rs");
}

#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod ark_poly {
    include!("ark_poly.rs");
}

mod ark_proof {
    include!("ark_proof.rs");
}

mod ark_serde {
    include!("ark_serde.rs");
}

mod ark_setup {
    include!("ark_setup.rs");
}

#[allow(missing_docs)]
#[allow(clippy::missing_errors_doc)]
#[allow(clippy::missing_panics_doc)]
mod blake2b_transcript {
    include!("blake2b_transcript.rs");
}

/// Prepared-point cache for BLS12-381.
///
/// Pairings can reuse prepared G1 and G2 points to skip affine conversion and
/// pairing preprocessing. A lookup returns prepared points when the caller's
/// points match a prefix of the cached points. Otherwise the pairing prepares
/// the caller's points directly.
///
/// # Example
///
/// ```
/// use dory_pcs::backends::arkworks::bls12_381::{init_cache, BLS12_381};
/// use dory_pcs::setup::ProverSetup;
///
/// let setup = ProverSetup::<BLS12_381>::new(4);
/// init_cache(&setup.g1_vec, &setup.g2_vec);
/// ```
#[cfg(feature = "prepared-cache")]
pub mod ark_cache {
    include!("ark_cache.rs");
}

reexport_curve!();

#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
impl BLS12_381 {
    pub(crate) const URS_TAG: &str = "bls12_381";
}
