//! Freeze BN254's transparent proof, setup, and transcript encodings.

#![cfg(feature = "bn254")]

use ark_bn254::{Fr, G1Projective, G2Projective};
use ark_ec::PrimeGroup;
use ark_serialize::CanonicalSerialize;
use blake2::{Blake2b512, Digest};
use dory_pcs::backends::arkworks::{
    ArkDoryProof, ArkFr, ArkG1, ArkG2, ArkworksPolynomial, ArkworksProverSetup, Blake2bTranscript,
    G1Routines, G2Routines, BN254,
};
use dory_pcs::primitives::arithmetic::PairingCurve;
use dory_pcs::primitives::transcript::Transcript;
use dory_pcs::primitives::DorySerialize;
use dory_pcs::{prove, Polynomial, ProverSetup, Transparent};

#[test]
fn bn254_wire_compatibility() {
    // Fixed points and a transparent proof make every tested byte reproducible.
    let g1 = |i: u64| ArkG1(G1Projective::generator() * Fr::from(i));
    let g2 = |i: u64| ArkG2(G2Projective::generator() * Fr::from(i));
    let h1 = g1(11);
    let h2 = g2(13);
    let setup = ProverSetup::<BN254> {
        g1_vec: (1..=4).map(g1).collect(),
        g2_vec: (5..=8).map(g2).collect(),
        h1,
        h2,
        ht: BN254::pair(&h1, &h2),
    };
    let poly = ArkworksPolynomial::new((1..=16u64).map(|i| ArkFr(Fr::from(i))).collect());
    let point = [2u64, 3, 5, 7].map(|i| ArkFr(Fr::from(i)));
    // Transparent mode takes the RNG but draws nothing from it.
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(0);
    let (_, rows, blind) = poly
        .commit::<BN254, Transparent, G1Routines>(2, 2, &setup, &mut rng)
        .unwrap();
    let mut transcript = Blake2bTranscript::new(b"dory-bn254-wire-compatibility");
    let (proof, _): (ArkDoryProof, _) =
        prove::<_, BN254, G1Routines, G2Routines, _, _, Transparent>(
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
    CanonicalSerialize::serialize_compressed(&proof, &mut bytes).unwrap();
    let setup = ArkworksProverSetup(setup);
    CanonicalSerialize::serialize_compressed(&setup, &mut bytes).unwrap();
    CanonicalSerialize::serialize_compressed(&setup.to_verifier_setup(), &mut bytes).unwrap();
    DorySerialize::serialize_compressed(
        &transcript.challenge_scalar(b"post-proof-challenge"),
        &mut bytes,
    )
    .unwrap();

    // These digests were produced by origin/main (154b3e4). With the zk
    // feature enabled, canonical proofs also encode the absent ZK fields.
    #[cfg(feature = "zk")]
    let expected = "33a70666cb9e8e97c13332f7561f9cb2f9d1ec858a2d53fb337d577b88ad3501bddb13d0f1baa75cd2c44e37178480521076ff355107ae529de71ee056c3ad33";
    #[cfg(not(feature = "zk"))]
    let expected = "0f12de77a42f720e502fa0039346ae60de8ae81b75089540acbe7b932d32b1fac96c2187ed918d58a9ae0a9e8edcbb3bbeb32a454c7a8d435ab69bc564c7fd37";
    assert_eq!(format!("{:x}", Blake2b512::digest(bytes)), expected);
}
