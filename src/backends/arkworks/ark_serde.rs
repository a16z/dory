// Manual implementations of Dory serialization traits for arkworks wrapper types

use super::{ArkFr, ArkG1, ArkG2, ArkGT};
use crate::primitives::serialization::{Compress, SerializationError, Valid, Validate};
use crate::primitives::{DoryDeserialize, DorySerialize};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress as ArkCompress,
    SerializationError as ArkSerializationError, Valid as ArkValid, Validate as ArkValidate,
};
use std::io::{Read, Write};

use super::Curve;
use crate::setup::{ProverSetup, VerifierSetup};

impl Valid for ArkFr {
    fn check(&self) -> Result<(), SerializationError> {
        self.0
            .check()
            .map_err(|e| SerializationError::InvalidData(format!("{e:?}")))
    }
}

impl DorySerialize for ArkFr {
    fn serialize_with_mode<W: Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match compress {
            Compress::Yes => self
                .0
                .serialize_compressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
            Compress::No => self
                .0
                .serialize_uncompressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
        }
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        match compress {
            Compress::Yes => self.0.compressed_size(),
            Compress::No => self.0.uncompressed_size(),
        }
    }
}

impl DoryDeserialize for ArkFr {
    fn deserialize_with_mode<R: Read>(
        reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        let inner = match compress {
            Compress::Yes => super::engine::Fr::deserialize_compressed(reader)
                .map_err(|e| SerializationError::InvalidData(format!("{e}")))?,
            Compress::No => super::engine::Fr::deserialize_uncompressed(reader)
                .map_err(|e| SerializationError::InvalidData(format!("{e}")))?,
        };

        if matches!(validate, Validate::Yes) {
            inner
                .check()
                .map_err(|e| SerializationError::InvalidData(format!("{e:?}")))?;
        }

        Ok(ArkFr(inner))
    }
}

fn deserialize_point<T: CanonicalDeserialize + CanonicalSerialize + Default>(
    mut reader: impl Read,
    compress: ArkCompress,
    validate: ArkValidate,
) -> Result<T, ArkSerializationError> {
    let point = if super::CHECK_POINT_ENCODING {
        // The decoded point no longer records coordinate aliases, so compare
        // the bytes even when Arkworks defers group checks for a collection.
        let size = T::default().serialized_size(compress);
        let mut encoded = vec![0; size];
        reader.read_exact(&mut encoded)?;
        let point = T::deserialize_with_mode(&encoded[..], compress, ArkValidate::No)?;
        let mut canonical = Vec::with_capacity(size);
        point.serialize_with_mode(&mut canonical, compress)?;
        if encoded != canonical {
            return Err(ArkSerializationError::InvalidData);
        }
        point
    } else {
        T::deserialize_with_mode(reader, compress, ArkValidate::No)?
    };

    // Some arkworks decoders assume the point is on the curve when checking
    // subgroup membership. Valid::check enforces both conditions.
    if matches!(validate, ArkValidate::Yes) {
        point.check()?;
    }
    Ok(point)
}

fn deserialize_dory_group<T: CanonicalDeserialize>(
    reader: impl Read,
    compress: Compress,
    validate: Validate,
) -> Result<T, SerializationError> {
    let compress = match compress {
        Compress::Yes => ArkCompress::Yes,
        Compress::No => ArkCompress::No,
    };
    let validate = match validate {
        Validate::Yes => ArkValidate::Yes,
        Validate::No => ArkValidate::No,
    };
    T::deserialize_with_mode(reader, compress, validate)
        .map_err(|e| SerializationError::InvalidData(format!("{e}")))
}

#[cfg(test)]
mod point_decoder_tests {
    use super::*;

    const ON_CURVE: u8 = 1;
    const PASSES_SUBGROUP_TEST: u8 = 2;

    #[derive(Default, CanonicalSerialize)]
    struct MockPoint(u8);

    impl ArkValid for MockPoint {
        fn check(&self) -> Result<(), ArkSerializationError> {
            if self.0 == ON_CURVE | PASSES_SUBGROUP_TEST {
                Ok(())
            } else {
                Err(ArkSerializationError::InvalidData)
            }
        }
    }

    impl CanonicalDeserialize for MockPoint {
        fn deserialize_with_mode<R: Read>(
            reader: R,
            compress: ArkCompress,
            validate: ArkValidate,
        ) -> Result<Self, ArkSerializationError> {
            // Model a decoder whose subgroup test assumes curve membership.
            let flags =
                <u8 as CanonicalDeserialize>::deserialize_with_mode(reader, compress, validate)?;
            if matches!(validate, ArkValidate::Yes) && flags & PASSES_SUBGROUP_TEST == 0 {
                return Err(ArkSerializationError::InvalidData);
            }
            Ok(Self(flags))
        }
    }

    #[test]
    fn checked_decoder_runs_full_validation_after_parsing() {
        for compress in [ArkCompress::Yes, ArkCompress::No] {
            let bytes = &[PASSES_SUBGROUP_TEST][..];
            assert!(MockPoint::deserialize_with_mode(bytes, compress, ArkValidate::Yes).is_ok());
            assert!(deserialize_point::<MockPoint>(bytes, compress, ArkValidate::No).is_ok());
            assert!(matches!(
                deserialize_point::<MockPoint>(bytes, compress, ArkValidate::Yes),
                Err(ArkSerializationError::InvalidData)
            ));
            let bytes = &[ON_CURVE | PASSES_SUBGROUP_TEST][..];
            assert!(deserialize_point::<MockPoint>(bytes, compress, ArkValidate::Yes).is_ok());
        }
    }
}

macro_rules! impl_point_deserialize {
    ($point:ident) => {
        impl ArkValid for $point {
            fn check(&self) -> Result<(), ArkSerializationError> {
                self.0.check()
            }
        }

        impl CanonicalDeserialize for $point {
            fn deserialize_with_mode<R: Read>(
                reader: R,
                compress: ArkCompress,
                validate: ArkValidate,
            ) -> Result<Self, ArkSerializationError> {
                deserialize_point(reader, compress, validate).map(Self)
            }
        }

        impl DoryDeserialize for $point {
            fn deserialize_with_mode<R: Read>(
                reader: R,
                compress: Compress,
                validate: Validate,
            ) -> Result<Self, SerializationError> {
                deserialize_dory_group(reader, compress, validate)
            }
        }
    };
}

impl_point_deserialize!(ArkG1);
impl_point_deserialize!(ArkG2);

impl Valid for ArkG1 {
    fn check(&self) -> Result<(), SerializationError> {
        self.0
            .check()
            .map_err(|e| SerializationError::InvalidData(format!("{e:?}")))
    }
}

impl DorySerialize for ArkG1 {
    fn serialize_with_mode<W: Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match compress {
            Compress::Yes => self
                .0
                .serialize_compressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
            Compress::No => self
                .0
                .serialize_uncompressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
        }
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        match compress {
            Compress::Yes => self.0.compressed_size(),
            Compress::No => self.0.uncompressed_size(),
        }
    }
}

impl Valid for ArkG2 {
    fn check(&self) -> Result<(), SerializationError> {
        self.0
            .check()
            .map_err(|e| SerializationError::InvalidData(format!("{e:?}")))
    }
}

impl DorySerialize for ArkG2 {
    fn serialize_with_mode<W: Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match compress {
            Compress::Yes => self
                .0
                .serialize_compressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
            Compress::No => self
                .0
                .serialize_uncompressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
        }
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        match compress {
            Compress::Yes => self.0.compressed_size(),
            Compress::No => self.0.uncompressed_size(),
        }
    }
}

impl Valid for ArkGT {
    fn check(&self) -> Result<(), SerializationError> {
        self.0
            .check()
            .map_err(|e| SerializationError::InvalidData(format!("{e:?}")))
    }
}

impl DorySerialize for ArkGT {
    fn serialize_with_mode<W: Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match compress {
            Compress::Yes => self
                .0
                .serialize_compressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
            Compress::No => self
                .0
                .serialize_uncompressed(writer)
                .map_err(|e| SerializationError::InvalidData(format!("{e}"))),
        }
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        match compress {
            Compress::Yes => self.0.compressed_size(),
            Compress::No => self.0.uncompressed_size(),
        }
    }
}

impl DoryDeserialize for ArkGT {
    fn deserialize_with_mode<R: Read>(
        reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        deserialize_dory_group(reader, compress, validate)
    }
}

// Arkworks-specific Dory proof type
use super::ArkDoryProof;

mod opt_serde {
    use ark_serialize::{
        CanonicalDeserialize as De, CanonicalSerialize as Ser, Compress, SerializationError, Valid,
        Validate,
    };
    use std::io::{Read, Write};

    pub(super) fn ser_opt<W: Write, T: Ser>(
        v: &Option<T>,
        w: &mut W,
        c: Compress,
    ) -> Result<(), SerializationError> {
        match v {
            Some(val) => {
                Ser::serialize_with_mode(&1u8, &mut *w, c)?;
                Ser::serialize_with_mode(val, w, c)
            }
            None => Ser::serialize_with_mode(&0u8, w, c),
        }
    }

    pub(super) fn de_opt<R: Read, T: De>(
        r: &mut R,
        c: Compress,
        v: Validate,
    ) -> Result<Option<T>, SerializationError> {
        match <u8 as De>::deserialize_with_mode(&mut *r, c, v)? {
            0 => Ok(None),
            1 => Ok(Some(T::deserialize_with_mode(r, c, v)?)),
            _ => Err(SerializationError::InvalidData),
        }
    }

    pub(super) fn size_opt<T: Ser>(v: &Option<T>, c: Compress) -> usize {
        1 + v.as_ref().map_or(0, |val| Ser::serialized_size(val, c))
    }

    macro_rules! impl_serde {
        ($ty:ty, [$($field:ident),+]) => {
            impl Valid for $ty {
                fn check(&self) -> Result<(), SerializationError> {
                    $(Valid::check(&self.$field)?;)+
                    Ok(())
                }
            }
            impl Ser for $ty {
                fn serialize_with_mode<W: Write>(&self, mut w: W, c: Compress) -> Result<(), SerializationError> {
                    $(Ser::serialize_with_mode(&self.$field, &mut w, c)?;)+
                    Ok(())
                }
                fn serialized_size(&self, c: Compress) -> usize {
                    0 $(+ Ser::serialized_size(&self.$field, c))+
                }
            }
            impl De for $ty {
                fn deserialize_with_mode<R: Read>(mut r: R, c: Compress, v: Validate) -> Result<Self, SerializationError> {
                    Ok(Self { $($field: De::deserialize_with_mode(&mut r, c, v)?),+ })
                }
            }
        };
    }

    use super::{ArkFr, ArkG1, ArkG2, ArkGT};
    use crate::messages::{
        FirstReduceMessage, ScalarProductMessage, ScalarProductProof, SecondReduceMessage,
        VMVMessage,
    };
    #[cfg(feature = "zk")]
    use crate::messages::{Sigma1Proof, Sigma2Proof};

    #[cfg(feature = "zk")]
    impl_serde!(Sigma1Proof<ArkG1, ArkG2, ArkFr>, [a1, a2, z1, z2, z3]);
    #[cfg(feature = "zk")]
    impl_serde!(Sigma2Proof<ArkFr, ArkGT>, [a, z1, z2]);
    impl_serde!(VMVMessage<ArkG1, ArkGT>, [c, d2, e1]);
    impl_serde!(
        FirstReduceMessage<ArkG1, ArkG2, ArkGT>,
        [d1_left, d1_right, d2_left, d2_right, e1_beta, e2_beta]
    );
    impl_serde!(
        SecondReduceMessage<ArkG1, ArkG2, ArkGT>,
        [c_plus, c_minus, e1_plus, e1_minus, e2_plus, e2_minus]
    );
    impl_serde!(ScalarProductMessage<ArkG1, ArkG2>, [e1, e2]);
    impl_serde!(ScalarProductProof<ArkG1, ArkG2, ArkFr, ArkGT>, [p1, p2, q, r, e1, e2, r1, r2, r3]);
}

impl ArkValid for ArkDoryProof {
    fn check(&self) -> Result<(), ArkSerializationError> {
        ArkValid::check(&self.vmv_message)?;
        ArkValid::check(&self.first_messages)?;
        ArkValid::check(&self.second_messages)?;
        ArkValid::check(&self.final_message)?;
        #[cfg(feature = "zk")]
        {
            ArkValid::check(&self.e2)?;
            ArkValid::check(&self.y_com)?;
            ArkValid::check(&self.sigma1_proof)?;
            ArkValid::check(&self.sigma2_proof)?;
            ArkValid::check(&self.scalar_product_proof)?;
        }
        Ok(())
    }
}

impl CanonicalSerialize for ArkDoryProof {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: ArkCompress,
    ) -> Result<(), ArkSerializationError> {
        CanonicalSerialize::serialize_with_mode(&self.vmv_message, &mut writer, compress)?;

        let num_rounds = self.first_messages.len() as u32;
        CanonicalSerialize::serialize_with_mode(&num_rounds, &mut writer, compress)?;

        // Both round vectors use the same length prefix.
        for message in &self.first_messages {
            CanonicalSerialize::serialize_with_mode(message, &mut writer, compress)?;
        }
        for message in &self.second_messages {
            CanonicalSerialize::serialize_with_mode(message, &mut writer, compress)?;
        }

        // Serialize final message (present in transparent proofs only)
        opt_serde::ser_opt(&self.final_message, &mut writer, compress)?;

        // Serialize nu and sigma
        CanonicalSerialize::serialize_with_mode(&(self.nu as u32), &mut writer, compress)?;
        CanonicalSerialize::serialize_with_mode(&(self.sigma as u32), &mut writer, compress)?;

        #[cfg(feature = "zk")]
        {
            opt_serde::ser_opt(&self.e2, &mut writer, compress)?;
            opt_serde::ser_opt(&self.y_com, &mut writer, compress)?;
            opt_serde::ser_opt(&self.sigma1_proof, &mut writer, compress)?;
            opt_serde::ser_opt(&self.sigma2_proof, &mut writer, compress)?;
            opt_serde::ser_opt(&self.scalar_product_proof, &mut writer, compress)?;
        }

        Ok(())
    }

    fn serialized_size(&self, compress: ArkCompress) -> usize {
        let mut size = CanonicalSerialize::serialized_size(&self.vmv_message, compress);
        size += 4; // u32 round count
        for message in &self.first_messages {
            size += CanonicalSerialize::serialized_size(message, compress);
        }
        for message in &self.second_messages {
            size += CanonicalSerialize::serialized_size(message, compress);
        }

        // Final message (present in transparent proofs only)
        size += opt_serde::size_opt(&self.final_message, compress);

        // nu and sigma
        size += 8; // 2 * u32

        #[cfg(feature = "zk")]
        {
            size += opt_serde::size_opt(&self.e2, compress);
            size += opt_serde::size_opt(&self.y_com, compress);
            size += opt_serde::size_opt(&self.sigma1_proof, compress);
            size += opt_serde::size_opt(&self.sigma2_proof, compress);
            size += opt_serde::size_opt(&self.scalar_product_proof, compress);
        }

        size
    }
}

impl CanonicalDeserialize for ArkDoryProof {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: ArkCompress,
        validate: ArkValidate,
    ) -> Result<Self, ArkSerializationError> {
        let vmv_message =
            CanonicalDeserialize::deserialize_with_mode(&mut reader, compress, validate)?;

        let num_rounds =
            <u32 as CanonicalDeserialize>::deserialize_with_mode(&mut reader, compress, validate)?;
        // The prover uses 2^rounds columns. Even on a 64-bit target, 64
        // rounds cannot fit in an addressable polynomial.
        if num_rounds >= u64::BITS {
            return Err(ArkSerializationError::InvalidData);
        }
        let num_rounds = num_rounds as usize;

        let mut first_messages = Vec::with_capacity(num_rounds);
        for _ in 0..num_rounds {
            first_messages.push(CanonicalDeserialize::deserialize_with_mode(
                &mut reader,
                compress,
                validate,
            )?);
        }
        let mut second_messages = Vec::with_capacity(num_rounds);
        for _ in 0..num_rounds {
            second_messages.push(CanonicalDeserialize::deserialize_with_mode(
                &mut reader,
                compress,
                validate,
            )?);
        }

        // Deserialize final message (present in transparent proofs only)
        let final_message = opt_serde::de_opt(&mut reader, compress, validate)?;

        // Deserialize nu and sigma
        let nu =
            <u32 as CanonicalDeserialize>::deserialize_with_mode(&mut reader, compress, validate)?
                as usize;
        let sigma =
            <u32 as CanonicalDeserialize>::deserialize_with_mode(&mut reader, compress, validate)?
                as usize;

        Ok(ArkDoryProof {
            vmv_message,
            first_messages,
            second_messages,
            final_message,
            nu,
            sigma,
            #[cfg(feature = "zk")]
            e2: opt_serde::de_opt(&mut reader, compress, validate)?,
            #[cfg(feature = "zk")]
            y_com: opt_serde::de_opt(&mut reader, compress, validate)?,
            #[cfg(feature = "zk")]
            sigma1_proof: opt_serde::de_opt(&mut reader, compress, validate)?,
            #[cfg(feature = "zk")]
            sigma2_proof: opt_serde::de_opt(&mut reader, compress, validate)?,
            #[cfg(feature = "zk")]
            scalar_product_proof: opt_serde::de_opt(&mut reader, compress, validate)?,
        })
    }
}

// Setup wrapper types (declared in ark_setup.rs, serialization impls here)
use super::{ArkworksProverSetup, ArkworksVerifierSetup};

impl ArkValid for ArkworksProverSetup {
    fn check(&self) -> Result<(), ArkSerializationError> {
        let setup = &self.0;
        ArkValid::check(&setup.g1_vec)?;
        ArkValid::check(&setup.g2_vec)?;
        ArkValid::check(&setup.h1)?;
        ArkValid::check(&setup.h2)?;
        ArkValid::check(&setup.ht)
    }
}

impl CanonicalSerialize for ArkworksProverSetup {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: ArkCompress,
    ) -> Result<(), ArkSerializationError> {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };

        DorySerialize::serialize_with_mode(&self.0, &mut writer, dory_compress)
            .map_err(|_| ArkSerializationError::InvalidData)
    }

    fn serialized_size(&self, compress: ArkCompress) -> usize {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };
        DorySerialize::serialized_size(&self.0, dory_compress)
    }
}

impl CanonicalDeserialize for ArkworksProverSetup {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: ArkCompress,
        validate: ArkValidate,
    ) -> Result<Self, ArkSerializationError> {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };

        let dory_validate = match validate {
            ArkValidate::Yes => Validate::Yes,
            ArkValidate::No => Validate::No,
        };

        let setup =
            ProverSetup::<Curve>::deserialize_with_mode(&mut reader, dory_compress, dory_validate)
                .map_err(|_| ArkSerializationError::InvalidData)?;

        Ok(Self(setup))
    }
}

impl ArkValid for ArkworksVerifierSetup {
    fn check(&self) -> Result<(), ArkSerializationError> {
        let setup = &self.0;
        ArkValid::check(&setup.delta_1l)?;
        ArkValid::check(&setup.delta_1r)?;
        ArkValid::check(&setup.delta_2l)?;
        ArkValid::check(&setup.delta_2r)?;
        ArkValid::check(&setup.chi)?;
        ArkValid::check(&setup.g1_0)?;
        ArkValid::check(&setup.g2_0)?;
        ArkValid::check(&setup.h1)?;
        ArkValid::check(&setup.h2)?;
        ArkValid::check(&setup.ht)
    }
}

impl CanonicalSerialize for ArkworksVerifierSetup {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: ArkCompress,
    ) -> Result<(), ArkSerializationError> {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };

        DorySerialize::serialize_with_mode(&self.0, &mut writer, dory_compress)
            .map_err(|_| ArkSerializationError::InvalidData)
    }

    fn serialized_size(&self, compress: ArkCompress) -> usize {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };
        DorySerialize::serialized_size(&self.0, dory_compress)
    }
}

impl CanonicalDeserialize for ArkworksVerifierSetup {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: ArkCompress,
        validate: ArkValidate,
    ) -> Result<Self, ArkSerializationError> {
        let dory_compress = match compress {
            ArkCompress::Yes => Compress::Yes,
            ArkCompress::No => Compress::No,
        };

        let dory_validate = match validate {
            ArkValidate::Yes => Validate::Yes,
            ArkValidate::No => Validate::No,
        };

        let setup = VerifierSetup::<Curve>::deserialize_with_mode(
            &mut reader,
            dory_compress,
            dory_validate,
        )
        .map_err(|_| ArkSerializationError::InvalidData)?;

        Ok(Self(setup))
    }
}
