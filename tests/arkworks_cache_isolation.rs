//! Prepared caches for the two arkworks curves coexist independently.

#![cfg(all(feature = "bn254", feature = "bls12-381", feature = "prepared-cache"))]

use dory_pcs::backends::arkworks::{self as bn254, bls12_381, BLS12_381, BN254};
use dory_pcs::primitives::arithmetic::PairingCurve;
use dory_pcs::ProverSetup;
use std::sync::Arc;

#[test]
fn prepared_cache_is_isolated_by_curve() {
    let bn = ProverSetup::<BN254>::new(4);
    let bls = ProverSetup::<BLS12_381>::new(6);

    bn254::init_cache(&bn.g1_vec, &bn.g2_vec);
    let bn_cache = bn254::get_prepared_cache().unwrap();
    assert!(!bls12_381::is_cached());

    bls12_381::init_cache(&bls.g1_vec, &bls.g2_vec);
    let bls_cache = bls12_381::get_prepared_cache().unwrap();
    assert!(Arc::ptr_eq(
        &bn_cache,
        &bn254::get_prepared_cache().unwrap()
    ));
    assert_eq!(bn_cache.g1_len(), 4);
    assert_eq!(bls_cache.g1_len(), 8);

    let bn_result = BN254::multi_pair(&bn.g1_vec, &bn.g2_vec);
    let bls_result = BLS12_381::multi_pair(&bls.g1_vec, &bls.g2_vec);
    assert_eq!(
        BN254::multi_pair_g1_setup(&bn.g1_vec, &bn.g2_vec),
        bn_result
    );
    assert_eq!(
        BN254::multi_pair_g2_setup(&bn.g1_vec, &bn.g2_vec),
        bn_result
    );
    assert_eq!(
        BLS12_381::multi_pair_g1_setup(&bls.g1_vec, &bls.g2_vec),
        bls_result
    );
    assert_eq!(
        BLS12_381::multi_pair_g2_setup(&bls.g1_vec, &bls.g2_vec),
        bls_result
    );

    bn254::invalidate_cache();
    assert!(!bn254::is_cached());
    assert!(Arc::ptr_eq(
        &bls_cache,
        &bls12_381::get_prepared_cache().unwrap()
    ));

    bn254::init_cache(&bn.g1_vec, &bn.g2_vec);
    let bn_cache = bn254::get_prepared_cache().unwrap();
    bls12_381::invalidate_cache();
    assert!(!bls12_381::is_cached());
    assert!(Arc::ptr_eq(
        &bn_cache,
        &bn254::get_prepared_cache().unwrap()
    ));
}
