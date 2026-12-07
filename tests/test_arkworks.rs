//! BN254 arkworks backend integration tests.

#![cfg(feature = "bn254")]

use ark_bn254 as engine;
use dory_pcs::backends::arkworks as backend;
use dory_pcs::backends::arkworks::BN254 as Curve;

mod arkworks;

#[test]
fn bn254_point_decoders_reject_noncanonical_encodings() {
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
            backend::ArkG1::identity(),
            compress,
            dory_compress,
            |bytes| bytes[0] = 1,
        );
        check_point(
            backend::ArkG2::identity(),
            compress,
            dory_compress,
            |bytes| bytes[0] = 1,
        );
    }
    let flip_sign = |bytes: &mut [u8]| *bytes.last_mut().unwrap() ^= 0x80;
    check_point(
        backend::ArkG1::random(),
        Compress::No,
        DoryCompress::No,
        flip_sign,
    );
    check_point(
        backend::ArkG2::random(),
        Compress::No,
        DoryCompress::No,
        flip_sign,
    );
}
