//! Check both URS files under the same cache directory in an isolated process.

#![cfg(all(
    feature = "bn254",
    feature = "bls12-381",
    feature = "disk-persistence",
    not(target_arch = "wasm32")
))]

use dory_pcs::backends::arkworks::{BLS12_381, BN254};
use dory_pcs::primitives::DorySerialize;
use dory_pcs::setup;

#[test]
fn same_size_uses_distinct_urs_files() {
    let cache = std::env::temp_dir().join(format!("dory-urs-curves-{}", std::process::id()));
    std::env::set_var("LOCALAPPDATA", &cache);

    let (bn, _) = setup::<BN254>(4);
    let (bls, _) = setup::<BLS12_381>(4);
    let (loaded_bn, _) = setup::<BN254>(4);
    let (loaded_bls, _) = setup::<BLS12_381>(4);

    let dir = cache.join("dory");
    assert!(dir.join("dory_4.urs").is_file());
    assert!(dir.join("dory_bls12_381_4.urs").is_file());
    assert_eq!(setup_bytes(&bn), setup_bytes(&loaded_bn));
    assert_eq!(setup_bytes(&bls), setup_bytes(&loaded_bls));

    std::fs::remove_dir_all(cache).unwrap();
}

fn setup_bytes(setup: &impl DorySerialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    setup.serialize_compressed(&mut bytes).unwrap();
    bytes
}
