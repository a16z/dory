//! Check the URS files of each curve under the same cache directory.
//!
//! This test binary holds a single test, so setting `LOCALAPPDATA` affects no
//! other test.

#![cfg(all(
    feature = "bn254",
    feature = "bls12-381",
    feature = "disk-persistence",
    not(target_arch = "wasm32")
))]

use dory_pcs::backends::arkworks::{ArkG1, ArkG2, ArkGT, BLS12_381, BN254};
use dory_pcs::primitives::arithmetic::PairingCurve;
use dory_pcs::primitives::DorySerialize;
use dory_pcs::setup;

/// A downstream curve that reuses BN254's groups under its own setup file.
#[derive(Clone)]
struct CustomCurve;

impl PairingCurve for CustomCurve {
    type G1 = ArkG1;
    type G2 = ArkG2;
    type GT = ArkGT;

    const URS_TAG: Option<&'static str> = Some("custom");

    fn pair(p: &ArkG1, q: &ArkG2) -> ArkGT {
        BN254::pair(p, q)
    }
}

/// Invalid uppercase tag that would collide with lowercase `"custom"` on case-insensitive disks.
#[derive(Clone)]
struct UppercaseCurve;

impl PairingCurve for UppercaseCurve {
    type G1 = ArkG1;
    type G2 = ArkG2;
    type GT = ArkGT;

    const URS_TAG: Option<&'static str> = Some("CUSTOM");

    fn pair(p: &ArkG1, q: &ArkG2) -> ArkGT {
        BN254::pair(p, q)
    }
}

#[test]
fn same_size_uses_distinct_urs_files() {
    assert_eq!(BN254::URS_TAG, None);
    assert_eq!(BLS12_381::URS_TAG, Some("bls12_381"));

    let cache = std::env::temp_dir().join(format!("dory-urs-curves-{}", std::process::id()));
    std::env::set_var("LOCALAPPDATA", &cache);

    assert!(std::panic::catch_unwind(|| setup::<UppercaseCurve>(4)).is_err());

    let (bn, _) = setup::<BN254>(4);
    let (bls, _) = setup::<BLS12_381>(4);
    let (custom, _) = setup::<CustomCurve>(4);
    let (loaded_bn, _) = setup::<BN254>(4);
    let (loaded_bls, _) = setup::<BLS12_381>(4);
    let (loaded_custom, _) = setup::<CustomCurve>(4);

    let dir = cache.join("dory");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        ["dory_4.urs", "dory_bls12_381_4.urs", "dory_custom_4.urs"]
    );
    assert_eq!(setup_bytes(&bn), setup_bytes(&loaded_bn));
    assert_eq!(setup_bytes(&bls), setup_bytes(&loaded_bls));
    assert_eq!(setup_bytes(&custom), setup_bytes(&loaded_custom));
    // The custom curve shares BN254's groups but not its setup file.
    assert_ne!(setup_bytes(&bn), setup_bytes(&custom));

    std::fs::remove_dir_all(cache).unwrap();
}

fn setup_bytes(setup: &impl DorySerialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    setup.serialize_compressed(&mut bytes).unwrap();
    bytes
}
