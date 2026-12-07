//! Common test utilities for arkworks backend tests

#![allow(unreachable_pub)]

use crate::backend::{ArkFr, ArkworksPolynomial, Blake2bTranscript, G1Routines, G2Routines};
use crate::Curve;
use dory_pcs::primitives::arithmetic::Field;
use dory_pcs::proof::DoryProof;
use dory_pcs::setup::{ProverSetup, VerifierSetup};

pub mod cache;
pub mod commitment;
pub mod evaluation;
pub mod homomorphic;
pub mod integration;
pub mod non_square;
pub mod routines;
pub mod serialization;
pub mod setup;
pub mod soundness;
#[cfg(feature = "zk")]
pub mod zk;

pub fn random_polynomial(size: usize) -> ArkworksPolynomial {
    let coefficients: Vec<ArkFr> = (0..size).map(|_| ArkFr::random()).collect();
    ArkworksPolynomial::new(coefficients)
}

pub fn constant_polynomial(value: u64, num_vars: usize) -> ArkworksPolynomial {
    let size = 1 << num_vars;
    let coeff = ArkFr::from_u64(value);
    let coefficients = vec![coeff; size];
    ArkworksPolynomial::new(coefficients)
}

pub fn random_point(num_vars: usize) -> Vec<ArkFr> {
    (0..num_vars).map(|_| ArkFr::random()).collect()
}

pub fn test_setup(max_log_n: usize) -> ProverSetup<Curve> {
    ProverSetup::new(max_log_n)
}

pub fn test_setup_pair(max_log_n: usize) -> (ProverSetup<Curve>, VerifierSetup<Curve>) {
    let prover_setup = test_setup(max_log_n);
    let verifier_setup = prover_setup.to_verifier_setup();
    (prover_setup, verifier_setup)
}

pub fn fresh_transcript() -> Blake2bTranscript<Curve> {
    Blake2bTranscript::new(b"dory-test")
}

pub type TestG1Routines = G1Routines;
pub type TestG2Routines = G2Routines;

#[cfg(any(feature = "disk-persistence", feature = "prepared-cache"))]
fn in_isolated_test(test_path: &str) -> bool {
    use rand_core::RngCore;

    const CHILD_TEST: &str = "DORY_ISOLATED_TEST";
    let (_, test_name) = test_path.split_once("::").unwrap();
    if std::env::var(CHILD_TEST).as_deref() == Ok(test_name) {
        return true;
    }

    struct TestDirectory(std::path::PathBuf);
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let directory =
        std::env::temp_dir().join(format!("dory-test-{:016x}", rand_core::OsRng.next_u64()));
    std::fs::create_dir(&directory).unwrap();
    let directory = TestDirectory(directory);
    // Set the cache directory in the child, where no other tests can use it.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_TEST, test_name)
        .env("LOCALAPPDATA", &directory.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test_name} failed in child process ({})\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    false
}
