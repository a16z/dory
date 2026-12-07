//! Freeze BLS12-381's transparent proof, setup, and transcript encodings.
//!
//! BLS12-381 setups persist to disk in ark-bls12-381's own point encoding, so
//! these digests catch encoding changes from an arkworks upgrade.

#![cfg(feature = "bls12-381")]

use ark_bls12_381::{Fr, G1Projective, G2Projective};
use ark_ec::PrimeGroup;
use ark_serialize::{CanonicalSerialize, Compress};
use blake2::{Blake2b512, Digest};
use dory_pcs::backends::arkworks::bls12_381::{
    ArkDoryProof, ArkFr, ArkG1, ArkG2, ArkworksPolynomial, ArkworksProverSetup, Blake2bTranscript,
    G1Routines, G2Routines,
};
use dory_pcs::backends::arkworks::BLS12_381;
use dory_pcs::primitives::arithmetic::PairingCurve;
use dory_pcs::primitives::serialization::Compress as DoryCompress;
use dory_pcs::primitives::transcript::Transcript;
use dory_pcs::primitives::DorySerialize;
use dory_pcs::{prove, Polynomial, ProverSetup, Transparent};

/// Encodes a fixed transparent proof, its setups, and a later transcript
/// challenge, and returns the hex Blake2b-512 digest of the bytes.
fn wire_digest(compress: Compress) -> String {
    // Fixed points and a transparent proof make every tested byte reproducible.
    let g1 = |i: u64| ArkG1(G1Projective::generator() * Fr::from(i));
    let g2 = |i: u64| ArkG2(G2Projective::generator() * Fr::from(i));
    let h1 = g1(11);
    let h2 = g2(13);
    let setup = ProverSetup::<BLS12_381> {
        g1_vec: (1..=4).map(g1).collect(),
        g2_vec: (5..=8).map(g2).collect(),
        h1,
        h2,
        ht: BLS12_381::pair(&h1, &h2),
    };
    let poly = ArkworksPolynomial::new((1..=16u64).map(|i| ArkFr(Fr::from(i))).collect());
    let point = [2u64, 3, 5, 7].map(|i| ArkFr(Fr::from(i)));
    // Transparent mode takes the RNG but draws nothing from it.
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(0);
    let (_, rows, blind) = poly
        .commit::<BLS12_381, Transparent, G1Routines>(2, 2, &setup, &mut rng)
        .unwrap();
    let mut transcript = Blake2bTranscript::new(b"dory-bls12-381-wire-compatibility");
    let (proof, _): (ArkDoryProof, _) =
        prove::<_, BLS12_381, G1Routines, G2Routines, _, _, Transparent>(
            &poly,
            &point,
            rows,
            blind,
            2,
            2,
            &setup,
            &mut transcript,
            &mut rng,
        )
        .unwrap();

    let mut bytes = Vec::new();
    proof.serialize_with_mode(&mut bytes, compress).unwrap();
    let setup = ArkworksProverSetup(setup);
    setup.serialize_with_mode(&mut bytes, compress).unwrap();
    setup
        .to_verifier_setup()
        .serialize_with_mode(&mut bytes, compress)
        .unwrap();
    let dory_compress = match compress {
        Compress::Yes => DoryCompress::Yes,
        Compress::No => DoryCompress::No,
    };
    DorySerialize::serialize_with_mode(
        &transcript.challenge_scalar(b"post-proof-challenge"),
        &mut bytes,
        dory_compress,
    )
    .unwrap();
    format!("{:x}", Blake2b512::digest(bytes))
}

// With the zk feature enabled, canonical proofs also encode the absent ZK
// fields, so each encoding has one digest per feature set.

#[test]
fn bls12_381_compressed_wire_compatibility() {
    #[cfg(feature = "zk")]
    let expected = "ec0675d4b7d1d35409d9179f13d978842cade752d57a25caa7e9dbf0405594c04e9499aff36963a6b8aac9ab9bd6900877956d45fe3b714d8c4430efc8ba343b";
    #[cfg(not(feature = "zk"))]
    let expected = "a186f55bd5452f46fbd1565255f5fe60b50fe555a222eff5ff6e59f2c517d3f1daf1db18c41f46e0057470a6b4f4383de8467454c0cc63d8e5e6c86b53467ea3";
    assert_eq!(wire_digest(Compress::Yes), expected);
}

#[test]
fn bls12_381_uncompressed_wire_compatibility() {
    #[cfg(feature = "zk")]
    let expected = "58fe70cb07f909d05b0d9d70ef721718f21c5b3ed8c31d4a74eeb47e75eec3d6f2da3cfea857b4adedbaa1cbccb6599c9deab6f54e207810e15bf89ec5025572";
    #[cfg(not(feature = "zk"))]
    let expected = "3d6069f8548a9ada62472a49350e8405f534be78afcff0559c25290ed7d95aa53af955a389eb90e6f456374e4ba5532ee992c6f25d146e944e88ffaee76b93e4";
    assert_eq!(wire_digest(Compress::No), expected);
}
