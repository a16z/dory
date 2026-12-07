// Arkworks-specific setup wrappers
//
// Provides wrapper types for `ProverSetup` and `VerifierSetup` with transparent access.
// Serialization implementations via `CanonicalSerialize` and `CanonicalDeserialize`
// are in the `ark_serde` module.

use crate::setup::{ProverSetup, VerifierSetup};
use std::ops::{Deref, DerefMut};

use super::Curve;

/// Wrapper around the curve-specific `ProverSetup` with arkworks canonical serialization
///
/// Provides transparent access to the inner setup while adding support for
/// arkworks' CanonicalSerialize and CanonicalDeserialize traits, allowing
/// easy serialization for users of the arkworks ecosystem.
#[derive(Clone, Debug)]
#[repr(transparent)]
pub struct ArkworksProverSetup(pub ProverSetup<Curve>);

/// Wrapper around the curve-specific `VerifierSetup` with arkworks canonical serialization
///
/// Provides transparent access to the inner setup while adding support for
/// arkworks' CanonicalSerialize and CanonicalDeserialize traits, allowing
/// easy serialization for users of the arkworks ecosystem.
#[derive(Clone, Debug)]
#[repr(transparent)]
pub struct ArkworksVerifierSetup(pub VerifierSetup<Curve>);

impl ArkworksProverSetup {
    /// Generate new prover setup with transparent randomness
    ///
    /// For square matrices, generates n = 2^((max_log_n+1)/2) generators for both G1 and G2,
    /// supporting polynomials up to 2^max_log_n coefficients arranged as n×n matrices.
    ///
    /// # Parameters
    /// - `max_log_n`: Maximum log₂ of polynomial size (for n×n matrix with n² = 2^max_log_n)
    pub fn new(max_log_n: usize) -> Self {
        #[cfg(feature = "prepared-cache")]
        super::invalidate_cache();

        Self(ProverSetup::new(max_log_n))
    }

    /// Load prover setup from disk cache, or generate and cache if not available
    #[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
    pub fn new_from_urs(max_log_n: usize) -> Self {
        let (prover_setup, _) = crate::setup::<Curve>(max_log_n);
        Self(prover_setup)
    }

    /// Derive verifier setup from this prover setup
    pub fn to_verifier_setup(&self) -> ArkworksVerifierSetup {
        ArkworksVerifierSetup(self.0.to_verifier_setup())
    }

    /// Unwrap into inner the curve-specific `ProverSetup`
    pub fn into_inner(self) -> ProverSetup<Curve> {
        self.0
    }
}

impl ArkworksVerifierSetup {
    /// Unwrap into inner the curve-specific `VerifierSetup`
    pub fn into_inner(self) -> VerifierSetup<Curve> {
        self.0
    }
}

impl From<ProverSetup<Curve>> for ArkworksProverSetup {
    fn from(setup: ProverSetup<Curve>) -> Self {
        Self(setup)
    }
}

impl From<ArkworksProverSetup> for ProverSetup<Curve> {
    fn from(setup: ArkworksProverSetup) -> Self {
        setup.0
    }
}

impl From<VerifierSetup<Curve>> for ArkworksVerifierSetup {
    fn from(setup: VerifierSetup<Curve>) -> Self {
        Self(setup)
    }
}

impl From<ArkworksVerifierSetup> for VerifierSetup<Curve> {
    fn from(setup: ArkworksVerifierSetup) -> Self {
        setup.0
    }
}

impl Deref for ArkworksProverSetup {
    type Target = ProverSetup<Curve>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ArkworksProverSetup {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for ArkworksVerifierSetup {
    type Target = VerifierSetup<Curve>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ArkworksVerifierSetup {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
