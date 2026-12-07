//! Benchmark commit, prove, verify, and end-to-end execution with prepared caches.
//!
//! The `bn254` and `bls12_381` groups compare the curves at 2^8, 2^12, and
//! 2^16 coefficients. The `bn254_2^26` group measures BN254 commit, prove, and
//! verify at 2^26 coefficients (nu = sigma = 13), the sizes Jolt uses.
//!
//! Run both curves with:
//! cargo bench --bench arkworks_proof --features backends,bls12-381,prepared-cache
//!
//! Run only the curve comparison, or only the large BN254 group, with a filter:
//! cargo bench --bench arkworks_proof --features backends,bls12-381,prepared-cache -- 'bn254/|bls12_381/'
//! cargo bench --bench arkworks_proof --features backends,prepared-cache -- 'bn254_2\^26'

#![allow(missing_docs)]

use criterion::{criterion_group, criterion_main, Criterion};

macro_rules! bench_curve {
    ($module:ident, $backend:path, $curve:ident) => {
        mod $module {
            use backend::{
                init_cache, $curve as Curve, ArkFr, ArkworksPolynomial, Blake2bTranscript,
                G1Routines, G2Routines,
            };
            use criterion::{black_box, BenchmarkId, Criterion};
            use dory_pcs::mode::Transparent;
            use dory_pcs::primitives::arithmetic::Field;
            use dory_pcs::{prove, verify, Polynomial, ProverSetup};
            use rand::{rngs::StdRng, SeedableRng};
            use $backend as backend;

            pub(super) fn bench(c: &mut Criterion) {
                let mut rng = StdRng::seed_from_u64(42);
                let mut group = c.benchmark_group(stringify!($module));
                for log_n in [8, 12, 16] {
                    let nu = log_n / 2;
                    let sigma = nu;
                    let size = 1 << log_n;

                    let prover = ProverSetup::<Curve>::new(log_n);
                    let verifier = prover.to_verifier_setup();
                    init_cache(&prover.g1_vec, &prover.g2_vec);

                    let poly =
                        ArkworksPolynomial::new((0..size).map(|_| ArkFr::random()).collect());
                    let point: Vec<_> = (0..log_n).map(|_| ArkFr::random()).collect();
                    let evaluation = poly.evaluate(&point);
                    let (commitment, rows, blind) = poly
                        .commit::<Curve, Transparent, G1Routines>(nu, sigma, &prover, &mut rng)
                        .unwrap();
                    let (proof, _) = prove::<_, Curve, G1Routines, G2Routines, _, _, Transparent>(
                        &poly,
                        &point,
                        rows.clone(),
                        blind,
                        nu,
                        sigma,
                        &prover,
                        &mut Blake2bTranscript::new(b"dory-bench"),
                        &mut rng,
                    )
                    .unwrap();

                    group.bench_function(BenchmarkId::new("commit", size), |b| {
                        b.iter(|| {
                            black_box(&poly)
                                .commit::<Curve, Transparent, G1Routines>(
                                    nu, sigma, &prover, &mut rng,
                                )
                                .unwrap()
                        });
                    });

                    group.bench_function(BenchmarkId::new("prove", size), |b| {
                        b.iter(|| {
                            prove::<_, Curve, G1Routines, G2Routines, _, _, Transparent>(
                                black_box(&poly),
                                black_box(&point),
                                black_box(rows.clone()),
                                black_box(blind),
                                nu,
                                sigma,
                                black_box(&prover),
                                &mut Blake2bTranscript::new(b"dory-bench"),
                                &mut rng,
                            )
                            .unwrap()
                        });
                    });

                    group.bench_function(BenchmarkId::new("verify", size), |b| {
                        b.iter(|| {
                            verify::<_, Curve, G1Routines, G2Routines, _>(
                                black_box(commitment),
                                black_box(evaluation),
                                black_box(&point),
                                black_box(&proof),
                                black_box(verifier.clone()),
                                &mut Blake2bTranscript::new(b"dory-bench"),
                            )
                            .unwrap();
                        });
                    });

                    group.bench_function(BenchmarkId::new("end_to_end", size), |b| {
                        b.iter(|| {
                            let poly = ArkworksPolynomial::new(
                                (0..size).map(|_| ArkFr::random()).collect(),
                            );
                            let (commitment, rows, blind) = poly
                                .commit::<Curve, Transparent, G1Routines>(
                                    nu, sigma, &prover, &mut rng,
                                )
                                .unwrap();
                            let point: Vec<_> = (0..log_n).map(|_| ArkFr::random()).collect();
                            let evaluation = poly.evaluate(&point);
                            let (proof, _) =
                                prove::<_, Curve, G1Routines, G2Routines, _, _, Transparent>(
                                    &poly,
                                    &point,
                                    rows,
                                    blind,
                                    nu,
                                    sigma,
                                    &prover,
                                    &mut Blake2bTranscript::new(b"dory-bench"),
                                    &mut rng,
                                )
                                .unwrap();
                            verify::<_, Curve, G1Routines, G2Routines, _>(
                                commitment,
                                evaluation,
                                &point,
                                &proof,
                                verifier.clone(),
                                &mut Blake2bTranscript::new(b"dory-bench"),
                            )
                            .unwrap();
                        });
                    });
                }
                group.finish();
            }
        }
    };
}

#[cfg(feature = "bn254")]
bench_curve!(bn254, dory_pcs::backends::arkworks, BN254);
#[cfg(feature = "bls12-381")]
bench_curve!(
    bls12_381,
    dory_pcs::backends::arkworks::bls12_381,
    BLS12_381
);

/// BN254 commit, prove, and verify at 2^26 coefficients.
#[cfg(feature = "bn254")]
mod bn254_large {
    use criterion::{black_box, Criterion};
    use dory_pcs::backends::arkworks::{
        init_cache, ArkDoryProof, ArkFr, ArkGT, ArkworksPolynomial, ArkworksProverSetup,
        ArkworksVerifierSetup, Blake2bTranscript, G1Routines, G2Routines, BN254,
    };
    use dory_pcs::mode::Transparent;
    use dory_pcs::primitives::arithmetic::Field;
    use dory_pcs::{prove, setup, verify, Polynomial};
    use rand::{rngs::StdRng, SeedableRng};
    use std::sync::OnceLock;

    const LOG_N: usize = 26;
    const NU: usize = LOG_N / 2;
    const SIGMA: usize = LOG_N - NU;

    struct LargeFixture {
        prover: ArkworksProverSetup,
        verifier: ArkworksVerifierSetup,
        poly: ArkworksPolynomial,
        point: Vec<ArkFr>,
        evaluation: ArkFr,
        commitment: ArkGT,
        rows: Vec<dory_pcs::backends::arkworks::ArkG1>,
        blind: ArkFr,
        proof: ArkDoryProof,
    }

    fn fixture() -> &'static LargeFixture {
        static FIXTURE: OnceLock<LargeFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let mut rng = StdRng::seed_from_u64(42);
            // With `disk-persistence`, `setup` reuses the saved 2^26 setup.
            let (prover, verifier) = setup::<BN254>(LOG_N);
            init_cache(&prover.g1_vec, &prover.g2_vec);

            let poly = ArkworksPolynomial::new((0..1 << LOG_N).map(|_| ArkFr::random()).collect());
            let point: Vec<_> = (0..LOG_N).map(|_| ArkFr::random()).collect();
            let evaluation = poly.evaluate(&point);
            let (commitment, rows, blind) = poly
                .commit::<BN254, Transparent, G1Routines>(NU, SIGMA, &prover, &mut rng)
                .unwrap();
            let (proof, _) = prove::<_, BN254, G1Routines, G2Routines, _, _, Transparent>(
                &poly,
                &point,
                rows.clone(),
                blind,
                NU,
                SIGMA,
                &prover,
                &mut Blake2bTranscript::new(b"dory-bench"),
                &mut rng,
            )
            .unwrap();
            LargeFixture {
                prover: ArkworksProverSetup(prover),
                verifier: ArkworksVerifierSetup(verifier),
                poly,
                point,
                evaluation,
                commitment,
                rows,
                blind,
                proof,
            }
        })
    }

    pub(super) fn bench(c: &mut Criterion) {
        let mut group = c.benchmark_group("bn254_2^26");
        group.sample_size(10);
        group.bench_function("commit", |b| {
            let fixture = fixture();
            let mut rng = StdRng::seed_from_u64(42);
            b.iter(|| {
                black_box(&fixture.poly)
                    .commit::<BN254, Transparent, G1Routines>(
                        NU,
                        SIGMA,
                        &fixture.prover.0,
                        &mut rng,
                    )
                    .unwrap()
            });
        });
        group.bench_function("prove", |b| {
            let fixture = fixture();
            let mut rng = StdRng::seed_from_u64(42);
            b.iter(|| {
                prove::<_, BN254, G1Routines, G2Routines, _, _, Transparent>(
                    black_box(&fixture.poly),
                    black_box(&fixture.point),
                    black_box(fixture.rows.clone()),
                    black_box(fixture.blind),
                    NU,
                    SIGMA,
                    black_box(&fixture.prover.0),
                    &mut Blake2bTranscript::new(b"dory-bench"),
                    &mut rng,
                )
                .unwrap()
            });
        });
        group.bench_function("verify", |b| {
            let fixture = fixture();
            b.iter(|| {
                verify::<_, BN254, G1Routines, G2Routines, _>(
                    black_box(fixture.commitment),
                    black_box(fixture.evaluation),
                    black_box(&fixture.point),
                    black_box(&fixture.proof),
                    black_box(fixture.verifier.0.clone()),
                    &mut Blake2bTranscript::new(b"dory-bench"),
                )
                .unwrap();
            });
        });
        group.finish();
    }
}

#[cfg_attr(
    not(any(feature = "bn254", feature = "bls12-381")),
    allow(unused_variables)
)]
fn bench_curves(c: &mut Criterion) {
    #[cfg(feature = "bn254")]
    bn254::bench(c);
    #[cfg(feature = "bls12-381")]
    bls12_381::bench(c);
    #[cfg(feature = "bn254")]
    bn254_large::bench(c);
}

criterion_group!(benches, bench_curves);
criterion_main!(benches);
