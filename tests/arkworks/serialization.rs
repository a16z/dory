//! Proof serialization round-trip tests

use super::*;
use crate::backend::{
    ArkDoryProof, ArkG1, ArkG2, ArkGT, ArkworksProverSetup, ArkworksVerifierSetup,
};
use ark_ec::CurveConfig;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Valid, Validate,
};
use dory_pcs::primitives::poly::Polynomial;
use dory_pcs::{prove, verify, Transparent};
use std::collections::{LinkedList, VecDeque};

fn make_transparent_proof() -> (ArkDoryProof, crate::backend::ArkGT, Vec<ArkFr>) {
    let mut prover_rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(42);
    let (setup, verifier_setup) = test_setup_pair(4);

    let poly = random_polynomial(16);
    let point = random_point(4);
    let (tier_2, tier_1, commit_blind) = poly
        .commit::<Curve, Transparent, TestG1Routines>(2, 2, &setup, &mut prover_rng)
        .unwrap();
    let mut transcript = fresh_transcript();
    let (proof, _) = prove::<_, Curve, TestG1Routines, TestG2Routines, _, _, Transparent>(
        &poly,
        &point,
        tier_1,
        commit_blind,
        2,
        2,
        &setup,
        &mut transcript,
        &mut prover_rng,
    )
    .unwrap();

    // Sanity: verify before serialization
    let eval = poly.evaluate(&point);
    let mut vt = fresh_transcript();
    verify::<_, Curve, TestG1Routines, TestG2Routines, _>(
        tier_2,
        eval,
        &point,
        &proof,
        verifier_setup,
        &mut vt,
    )
    .unwrap();

    (proof, tier_2, point)
}

#[test]
fn test_transparent_proof_roundtrip_compressed() {
    let (proof, _, _) = make_transparent_proof();

    let mut buf = Vec::new();
    proof.serialize_compressed(&mut buf).unwrap();
    assert_eq!(buf.len(), proof.compressed_size());

    let decoded = ArkDoryProof::deserialize_compressed(&buf[..]).unwrap();
    assert_eq!(proof, decoded);
}

#[test]
fn test_transparent_proof_roundtrip_uncompressed() {
    let (proof, _, _) = make_transparent_proof();

    let mut buf = Vec::new();
    proof.serialize_uncompressed(&mut buf).unwrap();
    assert_eq!(buf.len(), proof.uncompressed_size());

    let decoded = ArkDoryProof::deserialize_uncompressed(&buf[..]).unwrap();
    assert_eq!(proof, decoded);
}

const BOTH_ENCODINGS: &[Compress] = &[Compress::Yes, Compress::No];

/// Returns `(u^2 x, u^3 y)` for the generator `(x, y)` and `u = 2`.
///
/// The point lies on `y^2 = x^3 + u^6 b` instead of the real curve. With
/// `a = 0` the group law never uses `b`, so a subgroup-only check accepts it,
/// and only the curve-equation check rejects it.
fn off_curve_g1() -> ArkG1 {
    use crate::engine::{Fq, G1Affine};
    use ark_ec::AffineRepr;

    let g = G1Affine::generator();
    let u = Fq::from(2u64);
    let point = G1Affine::new_unchecked(g.x * u * u, g.y * u * u * u);
    assert!(!point.is_on_curve());
    assert!(point.is_in_correct_subgroup_assuming_on_curve());
    ArkG1(point.into())
}

/// The G2 analogue of [`off_curve_g1`], with `u = 2` in `Fq2`.
fn off_curve_g2() -> ArkG2 {
    use crate::engine::{Fq2, G2Affine};
    use ark_ec::AffineRepr;

    let g = G2Affine::generator();
    let u = Fq2::from(2u64);
    let point = G2Affine::new_unchecked(g.x * u * u, g.y * u * u * u);
    assert!(!point.is_on_curve());
    assert!(point.is_in_correct_subgroup_assuming_on_curve());
    ArkG2(point.into())
}

fn out_of_subgroup_g1() -> Option<ArkG1> {
    use crate::engine::{g1, Fq, G1Affine};

    if g1::Config::COFACTOR == [1] {
        return None;
    }
    let point = (0..64u64)
        .filter_map(|x| G1Affine::get_point_from_x_unchecked(Fq::from(x), false))
        .find(|point| !point.is_in_correct_subgroup_assuming_on_curve())
        .expect("test fixture needs an on-curve G1 point outside the subgroup");
    assert!(point.is_on_curve());
    Some(ArkG1(point.into()))
}

fn out_of_subgroup_g2() -> ArkG2 {
    use crate::engine::{Fq2, G2Affine};

    let point = (0..64u64)
        .filter_map(|x| G2Affine::get_point_from_x_unchecked(Fq2::from(x), false))
        .find(|point| !point.is_in_correct_subgroup_assuming_on_curve())
        .expect("test fixture needs a G2 point outside the subgroup");
    ArkG2(point.into())
}

fn assert_point_rejects<P>(point: P, compress: Compress)
where
    P: CanonicalSerialize
        + CanonicalDeserialize
        + dory_pcs::primitives::DorySerialize
        + dory_pcs::primitives::DoryDeserialize,
{
    use dory_pcs::primitives::serialization::Compress as DoryCompress;
    use dory_pcs::primitives::{DoryDeserialize, DorySerialize};

    let mut point_bytes = Vec::new();
    CanonicalSerialize::serialize_with_mode(&point, &mut point_bytes, compress).unwrap();
    let decoded = match compress {
        Compress::Yes => <P as CanonicalDeserialize>::deserialize_compressed(&point_bytes[..]),
        Compress::No => <P as CanonicalDeserialize>::deserialize_uncompressed(&point_bytes[..]),
    };
    assert!(matches!(decoded, Err(SerializationError::InvalidData)));
    assert!(<P as CanonicalDeserialize>::deserialize_with_mode(
        &point_bytes[..],
        compress,
        Validate::No,
    )
    .is_ok());

    let dory_decoded = match compress {
        Compress::Yes => <P as DoryDeserialize>::deserialize_compressed(&point_bytes[..]),
        Compress::No => <P as DoryDeserialize>::deserialize_uncompressed(&point_bytes[..]),
    };
    assert!(dory_decoded.is_err());

    let mut batch_bytes = Vec::new();
    let batch = vec![point];
    CanonicalSerialize::serialize_with_mode(&batch, &mut batch_bytes, compress).unwrap();
    assert!(matches!(
        <Vec<P> as CanonicalDeserialize>::deserialize_with_mode(
            &batch_bytes[..],
            compress,
            Validate::Yes,
        ),
        Err(SerializationError::InvalidData)
    ));

    let dory_compress = match compress {
        Compress::Yes => DoryCompress::Yes,
        Compress::No => DoryCompress::No,
    };
    assert!(<P as DoryDeserialize>::deserialize_with_mode(
        &point_bytes[..],
        dory_compress,
        dory_pcs::primitives::serialization::Validate::No,
    )
    .is_ok());
    batch_bytes.clear();
    DorySerialize::serialize_with_mode(&batch, &mut batch_bytes, dory_compress).unwrap();
    assert!(match dory_compress {
        DoryCompress::Yes => <Vec<P> as DoryDeserialize>::deserialize_compressed(&batch_bytes[..]),
        DoryCompress::No => <Vec<P> as DoryDeserialize>::deserialize_uncompressed(&batch_bytes[..]),
    }
    .is_err());
}

#[test]
fn checked_uncompressed_point_decoders_reject_off_curve_g1_and_g2() {
    assert_point_rejects(off_curve_g1(), Compress::No);
    assert_point_rejects(off_curve_g2(), Compress::No);
}

#[test]
fn checked_point_decoders_reject_points_outside_subgroup() {
    let g2 = out_of_subgroup_g2();
    for &compress in BOTH_ENCODINGS {
        assert_point_rejects(g2, compress);
    }
    if let Some(g1) = out_of_subgroup_g1() {
        for &compress in BOTH_ENCODINGS {
            assert_point_rejects(g1, compress);
        }
    }
}

fn out_of_subgroup_gt() -> ArkGT {
    ArkGT(ark_ec::pairing::PairingOutput(
        crate::engine::Fq12::default(),
    ))
}

#[test]
fn target_group_decoders_honor_validation_mode() {
    for &compress in BOTH_ENCODINGS {
        assert_point_rejects(out_of_subgroup_gt(), compress);
    }
}

fn assert_setup_validation_modes<T: CanonicalDeserialize + CanonicalSerialize>(
    value: &T,
    encodings: &[Compress],
    field: &str,
) {
    for &compress in encodings {
        let mut bytes = Vec::new();
        value.serialize_with_mode(&mut bytes, compress).unwrap();
        let context = std::any::type_name::<T>();
        let encoding = match compress {
            Compress::Yes => "compressed",
            Compress::No => "uncompressed",
        };
        assert!(
            T::deserialize_with_mode(&bytes[..], compress, Validate::No).is_ok(),
            "unchecked {context} rejected {field} in {encoding} data"
        );
        assert!(
            matches!(
                T::deserialize_with_mode(&bytes[..], compress, Validate::Yes),
                Err(SerializationError::InvalidData)
            ),
            "checked {context} did not report invalid {field} in {encoding} data"
        );
    }
}

fn assert_setup_collections_reject<T>(setup: T, encodings: &[Compress], field: &str)
where
    T: CanonicalDeserialize + CanonicalSerialize + Clone,
{
    assert!(
        matches!(setup.check(), Err(SerializationError::InvalidData)),
        "setup validity check did not report invalid data for {field}"
    );
    assert_setup_validation_modes(&setup, encodings, field);
    assert_setup_validation_modes(&vec![setup.clone()], encodings, field);
    assert_setup_validation_modes(&VecDeque::from([setup.clone()]), encodings, field);
    assert_setup_validation_modes(&LinkedList::from([setup.clone()]), encodings, field);
    assert_setup_validation_modes(&[setup], encodings, field);
}

type SetupField<S, G> = (&'static str, fn(&mut S) -> &mut G);

fn assert_setup_fields_reject<S, G>(
    valid: &S,
    fields: &[SetupField<S, G>],
    invalid_points: impl IntoIterator<Item = (G, &'static [Compress])>,
) where
    S: CanonicalDeserialize + CanonicalSerialize + Clone,
    G: Copy,
{
    for (point, encodings) in invalid_points {
        for &(name, field) in fields {
            let mut setup = valid.clone();
            *field(&mut setup) = point;
            assert_setup_collections_reject(setup, encodings, name);
        }
    }
}

#[test]
fn checked_prover_setup_collections_validate_group_fields() {
    let valid = ArkworksProverSetup(test_setup(2));

    assert_setup_fields_reject(
        &valid,
        &[
            ("g1_vec[0]", |s| &mut s.0.g1_vec[0]),
            ("h1", |s| &mut s.0.h1),
        ],
        invalid_g1_inputs(),
    );
    assert_setup_fields_reject(
        &valid,
        &[
            ("g2_vec[0]", |s| &mut s.0.g2_vec[0]),
            ("h2", |s| &mut s.0.h2),
        ],
        [
            (out_of_subgroup_g2(), BOTH_ENCODINGS),
            (off_curve_g2(), &[Compress::No]),
        ],
    );
    assert_setup_fields_reject(
        &valid,
        &[("ht", |s| &mut s.0.ht)],
        [(out_of_subgroup_gt(), BOTH_ENCODINGS)],
    );
}

#[test]
fn checked_verifier_setup_collections_validate_group_fields() {
    let valid = ArkworksVerifierSetup(test_setup(2).to_verifier_setup());

    assert_setup_fields_reject(
        &valid,
        &[("g1_0", |s| &mut s.0.g1_0), ("h1", |s| &mut s.0.h1)],
        invalid_g1_inputs(),
    );
    assert_setup_fields_reject(
        &valid,
        &[("g2_0", |s| &mut s.0.g2_0), ("h2", |s| &mut s.0.h2)],
        [
            (out_of_subgroup_g2(), BOTH_ENCODINGS),
            (off_curve_g2(), &[Compress::No]),
        ],
    );
    assert_setup_fields_reject(
        &valid,
        &[
            ("delta_1l[0]", |s| &mut s.0.delta_1l[0]),
            ("delta_1r[0]", |s| &mut s.0.delta_1r[0]),
            ("delta_2l[0]", |s| &mut s.0.delta_2l[0]),
            ("delta_2r[0]", |s| &mut s.0.delta_2r[0]),
            ("chi[0]", |s| &mut s.0.chi[0]),
            ("ht", |s| &mut s.0.ht),
        ],
        [(out_of_subgroup_gt(), BOTH_ENCODINGS)],
    );
}

fn assert_proof_rejects(valid: &ArkDoryProof, invalid: ArkDoryProof, encodings: &[Compress]) {
    assert!(matches!(
        invalid.check(),
        Err(SerializationError::InvalidData)
    ));
    let batch = vec![valid.clone(), invalid];
    for &compress in encodings {
        let mut bytes = Vec::new();
        batch[1].serialize_with_mode(&mut bytes, compress).unwrap();
        let proof = match compress {
            Compress::Yes => ArkDoryProof::deserialize_compressed(&bytes[..]),
            Compress::No => ArkDoryProof::deserialize_uncompressed(&bytes[..]),
        };
        assert!(matches!(proof, Err(SerializationError::InvalidData)));

        bytes.clear();
        batch.serialize_with_mode(&mut bytes, compress).unwrap();
        assert!(matches!(
            Vec::<ArkDoryProof>::deserialize_with_mode(&bytes[..], compress, Validate::Yes),
            Err(SerializationError::InvalidData)
        ));
    }
}

fn assert_collection_roundtrip(proof: &ArkDoryProof) {
    let proofs = vec![proof.clone(), proof.clone()];
    for &compress in BOTH_ENCODINGS {
        let mut bytes = Vec::new();
        proofs.serialize_with_mode(&mut bytes, compress).unwrap();
        assert_eq!(
            Vec::<ArkDoryProof>::deserialize_with_mode(&bytes[..], compress, Validate::Yes)
                .unwrap(),
            proofs
        );
    }
}

fn invalid_g1_inputs() -> impl Iterator<Item = (ArkG1, &'static [Compress])> {
    std::iter::once((off_curve_g1(), &[Compress::No][..]))
        .chain(out_of_subgroup_g1().map(|point| (point, BOTH_ENCODINGS)))
}

#[test]
fn checked_proof_collection_validates_transparent_messages() {
    let (proof, _, _) = make_transparent_proof();
    assert_collection_roundtrip(&proof);

    let invalid_gt = out_of_subgroup_gt();
    let invalid_g2 = out_of_subgroup_g2();

    let mut invalid = proof.clone();
    invalid.vmv_message.c = invalid_gt;
    assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

    let mut invalid = proof.clone();
    invalid.first_messages[0].e2_beta = invalid_g2;
    assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

    let mut invalid = proof.clone();
    invalid.second_messages[0].e2_plus = invalid_g2;
    assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

    let mut invalid = proof.clone();
    invalid.final_message.as_mut().unwrap().e2 = invalid_g2;
    assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

    let mut invalid = proof.clone();
    invalid.first_messages[0].e2_beta = off_curve_g2();
    assert_proof_rejects(&proof, invalid, &[Compress::No]);

    for (point, encodings) in invalid_g1_inputs() {
        let mut invalid = proof.clone();
        invalid.vmv_message.e1 = point;
        assert_proof_rejects(&proof, invalid, encodings);

        let mut invalid = proof.clone();
        invalid.first_messages[0].e1_beta = point;
        assert_proof_rejects(&proof, invalid, encodings);

        let mut invalid = proof.clone();
        invalid.final_message.as_mut().unwrap().e1 = point;
        assert_proof_rejects(&proof, invalid, encodings);
    }
}

#[test]
fn oversized_round_count_is_rejected_before_reading_messages() {
    let (proof, _, _) = make_transparent_proof();
    let mut bytes = Vec::new();
    proof
        .vmv_message
        .c
        .serialize_compressed(&mut bytes)
        .unwrap();
    proof
        .vmv_message
        .d2
        .serialize_compressed(&mut bytes)
        .unwrap();
    proof
        .vmv_message
        .e1
        .serialize_compressed(&mut bytes)
        .unwrap();
    u64::BITS.serialize_compressed(&mut bytes).unwrap();

    assert!(matches!(
        ArkDoryProof::deserialize_compressed(&bytes[..]),
        Err(SerializationError::InvalidData)
    ));
}

#[test]
fn test_transparent_proof_roundtrip_verifies() {
    let mut prover_rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(42);
    let (setup, verifier_setup) = test_setup_pair(4);

    let poly = random_polynomial(16);
    let point = random_point(4);
    let (tier_2, tier_1, commit_blind) = poly
        .commit::<Curve, Transparent, TestG1Routines>(2, 2, &setup, &mut prover_rng)
        .unwrap();

    let mut transcript = fresh_transcript();
    let (proof, _) = prove::<_, Curve, TestG1Routines, TestG2Routines, _, _, Transparent>(
        &poly,
        &point,
        tier_1,
        commit_blind,
        2,
        2,
        &setup,
        &mut transcript,
        &mut prover_rng,
    )
    .unwrap();

    // Round-trip through serialization
    let mut buf = Vec::new();
    proof.serialize_compressed(&mut buf).unwrap();
    let decoded = ArkDoryProof::deserialize_compressed(&buf[..]).unwrap();

    // Verify the deserialized proof
    let eval = poly.evaluate(&point);
    let mut vt = fresh_transcript();
    verify::<_, Curve, TestG1Routines, TestG2Routines, _>(
        tier_2,
        eval,
        &point,
        &decoded,
        verifier_setup,
        &mut vt,
    )
    .unwrap();
}

#[cfg(feature = "zk")]
mod zk_roundtrip {
    use super::*;
    use dory_pcs::{prove, verify, ZK};

    fn make_zk_proof() -> (ArkDoryProof, crate::backend::ArkGT, Vec<ArkFr>) {
        let mut prover_rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(42);
        let (setup, verifier_setup) = test_setup_pair(4);

        let poly = random_polynomial(16);
        let point = random_point(4);
        let (tier_2, tier_1, commit_blind) = poly
            .commit::<Curve, Transparent, TestG1Routines>(2, 2, &setup, &mut prover_rng)
            .unwrap();

        let mut transcript = fresh_transcript();
        let (proof, _) = prove::<_, Curve, TestG1Routines, TestG2Routines, _, _, ZK>(
            &poly,
            &point,
            tier_1,
            commit_blind,
            2,
            2,
            &setup,
            &mut transcript,
            &mut prover_rng,
        )
        .unwrap();

        // Sanity: ZK fields must be populated
        assert!(proof.e2.is_some());
        assert!(proof.y_com.is_some());
        assert!(proof.sigma1_proof.is_some());
        assert!(proof.sigma2_proof.is_some());
        assert!(proof.scalar_product_proof.is_some());

        let eval = poly.evaluate(&point);
        let mut vt = fresh_transcript();
        verify::<_, Curve, TestG1Routines, TestG2Routines, _>(
            tier_2,
            eval,
            &point,
            &proof,
            verifier_setup,
            &mut vt,
        )
        .unwrap();

        (proof, tier_2, point)
    }

    #[test]
    fn test_zk_proof_roundtrip_compressed() {
        let (proof, _, _) = make_zk_proof();

        let mut buf = Vec::new();
        proof.serialize_compressed(&mut buf).unwrap();
        assert_eq!(buf.len(), proof.compressed_size());

        let decoded = ArkDoryProof::deserialize_compressed(&buf[..]).unwrap();
        assert_eq!(proof, decoded);
    }

    #[test]
    fn checked_proof_collection_validates_zk_messages() {
        let (proof, _, _) = make_zk_proof();
        assert_collection_roundtrip(&proof);

        let invalid_gt = out_of_subgroup_gt();
        let invalid_g2 = out_of_subgroup_g2();

        let mut invalid = proof.clone();
        invalid.e2 = Some(invalid_g2);
        assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

        let mut invalid = proof.clone();
        invalid.sigma1_proof.as_mut().unwrap().a1 = invalid_g2;
        assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

        let mut invalid = proof.clone();
        invalid.sigma2_proof.as_mut().unwrap().a = invalid_gt;
        assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

        let mut invalid = proof.clone();
        invalid.scalar_product_proof.as_mut().unwrap().p1 = invalid_gt;
        assert_proof_rejects(&proof, invalid, BOTH_ENCODINGS);

        for (point, encodings) in invalid_g1_inputs() {
            let mut invalid = proof.clone();
            invalid.y_com = Some(point);
            assert_proof_rejects(&proof, invalid, encodings);
        }
    }

    #[test]
    fn test_zk_proof_roundtrip_verifies() {
        let mut prover_rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(42);
        let (setup, verifier_setup) = test_setup_pair(4);

        let poly = random_polynomial(16);
        let point = random_point(4);
        let (tier_2, tier_1, commit_blind) = poly
            .commit::<Curve, Transparent, TestG1Routines>(2, 2, &setup, &mut prover_rng)
            .unwrap();

        let mut transcript = fresh_transcript();
        let (proof, _) = prove::<_, Curve, TestG1Routines, TestG2Routines, _, _, ZK>(
            &poly,
            &point,
            tier_1,
            commit_blind,
            2,
            2,
            &setup,
            &mut transcript,
            &mut prover_rng,
        )
        .unwrap();

        let mut buf = Vec::new();
        proof.serialize_compressed(&mut buf).unwrap();
        let decoded = ArkDoryProof::deserialize_compressed(&buf[..]).unwrap();

        let eval = poly.evaluate(&point);
        let mut vt = fresh_transcript();
        verify::<_, Curve, TestG1Routines, TestG2Routines, _>(
            tier_2,
            eval,
            &point,
            &decoded,
            verifier_setup,
            &mut vt,
        )
        .unwrap();
    }

    #[test]
    fn test_zk_proof_larger_size_than_transparent() {
        let (zk_proof, _, _) = make_zk_proof();
        let (transparent_proof, _, _) = super::make_transparent_proof();

        let zk_size = zk_proof.compressed_size();
        let transparent_size = transparent_proof.compressed_size();

        assert!(
            zk_size > transparent_size,
            "ZK proof ({zk_size}) should be larger than transparent ({transparent_size})"
        );
    }
}

/// Both point decoders reject an infinity flag with nonzero coordinates, and a
/// y-sign flag on an uncompressed point, in checked and unchecked modes. The
/// test root's `noncanonical` module supplies the curve's byte edits.
#[test]
fn point_decoders_reject_noncanonical_encodings() {
    use ark_serialize::{
        CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Validate,
    };
    use dory_pcs::primitives::{
        arithmetic::Group,
        serialization::{Compress as DoryCompress, Validate as DoryValidate},
        DoryDeserialize,
    };
    use std::fmt::Debug;

    fn check_point<P>(
        point: P,
        compress: Compress,
        dory_compress: DoryCompress,
        change: impl FnOnce(&mut [u8]),
    ) where
        P: CanonicalSerialize + CanonicalDeserialize + DoryDeserialize + Eq + Debug,
    {
        let mut bytes = Vec::new();
        point.serialize_with_mode(&mut bytes, compress).unwrap();
        assert_eq!(
            <P as CanonicalDeserialize>::deserialize_with_mode(&bytes[..], compress, Validate::Yes)
                .unwrap(),
            point
        );
        assert_eq!(
            <P as DoryDeserialize>::deserialize_with_mode(
                &bytes[..],
                dory_compress,
                DoryValidate::Yes
            )
            .unwrap(),
            point
        );
        change(&mut bytes);
        for (validate, dory_validate) in [
            (Validate::Yes, DoryValidate::Yes),
            (Validate::No, DoryValidate::No),
        ] {
            assert!(matches!(
                <P as CanonicalDeserialize>::deserialize_with_mode(&bytes[..], compress, validate),
                Err(SerializationError::InvalidData)
            ));
            assert!(<P as DoryDeserialize>::deserialize_with_mode(
                &bytes[..],
                dory_compress,
                dory_validate,
            )
            .is_err());
        }
    }

    for (compress, dory_compress) in [
        (Compress::Yes, DoryCompress::Yes),
        (Compress::No, DoryCompress::No),
    ] {
        check_point(
            ArkG1::identity(),
            compress,
            dory_compress,
            crate::noncanonical::set_infinity_coordinate,
        );
        check_point(
            ArkG2::identity(),
            compress,
            dory_compress,
            crate::noncanonical::set_infinity_coordinate,
        );
    }
    check_point(
        ArkG1::random(),
        Compress::No,
        DoryCompress::No,
        crate::noncanonical::flip_sign,
    );
    check_point(
        ArkG2::random(),
        Compress::No,
        DoryCompress::No,
        crate::noncanonical::flip_sign,
    );
}
