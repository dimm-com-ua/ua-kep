//! Ukrainian DSTU 4145 little-endian encoding and polynomial-basis domains.
use super::*;
#[cfg(feature = "dstu-sign")]
mod private;
use der::asn1::{Any, OctetString};
use hex_literal::hex;
#[cfg(all(feature = "keys", any(feature = "asice", test)))]
pub(crate) use private::compressed;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{Dsa, DsaInit, RandomDsaKCalculator};
use tc_dstu4145::{Dstu4145Curve, Dstu4145Signer};
use tc_ec_core::{BinaryFieldElement, Curve, FieldElement};
use tc_ec_key::EcPublicKey;
use tc_f2m_curve::{F2mCtCurve, F2mCtPoint, named_curves::*};

pub(crate) const LE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1");
pub(crate) const WITH_KUPYNA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1");
pub(crate) const GOST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.2.1");
pub(crate) const KUPYNA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.2.2.1");
const CURVE6: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1.2.6");
const CURVE7: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1.2.7");
const CURVE8: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1.2.8");
const CURVE9: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1.2.9");
const KU_CURVE6: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1.2.6");
const KU_CURVE7: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1.2.7");
const KU_CURVE8: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1.2.8");
const KU_CURVE9: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1.2.9");
// Exact DER of the explicit polynomial-basis curve 6. Never accept arbitrary domains.
pub(crate) const EXPLICIT6: &[u8] = &hex!(
    "307530070202010102010c020100
042110bee3db6aea9e1f86578c45c12594ff942394a7d738f9187e6515017294f4ce01
022100800000000000000000000000000000006759213af182e987d3e17714907d470d
0421b60fd2d8dce8a93423c6101bca91c47a007e6c300b26cd556c9b0e7d20ef292a00"
);
// Explicit polynomial-basis curve 9 (431 bits), including its compressed generator.
pub(crate) const EXPLICIT9: &[u8] = &hex!(
    "3081bc300f020201af30090201010201030201050201010436f3ca40c669a4da173149ca12c32dae186b53ac6bc6365997deaeae8ad2d888f9bfd53401694ef9c4273d8cfe6dc28f706a0f4910ce0302363fffffffffffffffffffffffffffffffffffffffffffffffffffffba3175458009a8c0a724f02f81aa8a1fcbaf80d90c7a95110504cf04367c857c94c5433bfd991e17c22684065850a9a249ed7bc249ae5a4e878689f872ef7ad524082ec3038e9aede7ba6ba13381d979ba621a"
);
pub(crate) const DKE: &[u8] = &hex!(
    "A9D6EB45F13C708280C4967B231F5EADF658EBA4C037291D38D96BF025CA4E17
F8E9720DC615B43A28975F0BC1DEA36438B564EA2C179FD0123E6DB8FAC57904"
);

#[derive(der::Sequence)]
struct Parameters {
    curve: Any,
    dke: Option<OctetString>,
}

pub(crate) struct Public {
    curve: F2mCtCurve,
    point: Vec<u8>,
    size: usize,
}

impl Public {
    pub fn parse(spki: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> Result<Self> {
        let (curve, size) = domain(
            spki.algorithm
                .parameters
                .as_ref()
                .ok_or(Error::Unsupported)?,
        )?;
        let raw = spki.subject_public_key.as_bytes().ok_or(Error::Key)?;
        let mut point = OctetString::from_der(raw)?.as_bytes().to_vec();
        point.reverse();
        if point.len() != curve.field_element_encoding_length() {
            return Err(Error::Key);
        }
        Ok(Self { curve, point, size })
    }

    // DSTU 4145 §6.10 uses trace bits, unlike SEC1 compression.
    fn decompress(&self) -> Result<F2mCtPoint<'_>> {
        let c = &self.curve;
        let bit = self.point.last().ok_or(Error::Key)? & 1;
        let one = c.one();
        let mut x = c.element(&self.point).ok_or(Error::Key)?;
        if x.trace() != c.a().trace() {
            x = x.add(&one);
        }
        let inv = x.square().invert().ok_or(Error::Key)?;
        let beta = x.add(c.a()).add(&c.b().multiply(&inv));
        if beta.trace() != 0 {
            return Err(Error::Key);
        }
        let mut z = beta.half_trace();
        if z.trace() != bit {
            z = z.add(&one);
        }
        let mut xb = vec![0; self.point.len()];
        let mut yb = xb.clone();
        x.encode_to(&mut xb);
        x.multiply(&z).encode_to(&mut yb);
        c.create_point(&xb, &yb).map_err(|_| Error::Key)
    }

    /// Cofactor agreement. The secret scalar only meets the table-free private
    /// arithmetic also used for signing. The peer point is public.
    #[cfg(feature = "keys")]
    pub(crate) fn agree(&self, scalar: &[u8], peer: &Self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if self.size != peer.size {
            return Err(Error::Key);
        }
        // Validate subgroup membership before any private-key operation on the peer.
        let public = EcPublicKey::<&F2mCtCurve>::new(peer.generator(), &peer.decompress()?)
            .map_err(|_| Error::Key)?;
        private::F2mCtCurve::new(self)?.agree(self, scalar, public.q())
    }
    fn generator(&self) -> F2mCtPoint<'_> {
        generator_for(&self.curve, self.size)
    }

    #[cfg(feature = "keys")]
    pub(crate) fn check_signing_key(&self, scalar: &[u8]) -> Result<()> {
        private::F2mCtCurve::new(self)?.matched(self, scalar)?;
        Ok(())
    }
    #[cfg(feature = "dstu-sign")]
    pub fn sign(&self, scalar: &[u8], digest: &[u8]) -> Result<Vec<u8>> {
        use rand::{
            SeedableRng,
            rngs::{StdRng, SysRng},
        };
        let curve = private::F2mCtCurve::new(self)?;
        let key = curve.matched(self, scalar)?;
        let rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| Error::Key)?;
        let mut signer = Dstu4145Signer::new(RandomDsaKCalculator::new(rng));
        signer.init(&key).map_err(|_| Error::Key)?;
        let (r, s) = signer.generate_signature(digest).map_err(|_| Error::Key)?;
        let mut signature = Vec::with_capacity(2 * self.size);
        for part in [r, s] {
            // tc_bigint pads to machine words. CMS uses fixed-width little-endian halves.
            let bytes: Vec<u8> = part.to_le();
            signature.extend_from_slice(bytes.get(..self.size).ok_or(Error::Key)?);
        }
        self.verify(digest, &signature)?;
        Ok(signature)
    }

    pub fn verify(&self, digest: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() != self.size * 2 {
            return Err(Error::InvalidSignature);
        }
        let g = self.generator();
        let key =
            EcPublicKey::<&F2mCtCurve>::new(g, &self.decompress()?).map_err(|_| Error::Key)?;
        let mut verifier = Dstu4145Signer::new(RandomDsaKCalculator::new(rand::rng()));
        verifier.init(&key).map_err(|_| Error::Key)?;
        let (r, s) = signature.split_at(self.size);
        let Ok(r) = PaddedBigUint::from_le(r);
        let Ok(s) = PaddedBigUint::from_le(s);
        match verifier.verify_signature(digest, &r, &s) {
            Ok(true) => Ok(()),
            _ => Err(Error::InvalidSignature),
        }
    }
}

pub(crate) fn domain(params: &Any) -> Result<(F2mCtCurve, usize)> {
    let params: Parameters = params.decode_as()?;
    if params.dke.is_some_and(|v| v.as_bytes() != DKE) {
        return Err(Error::Unsupported);
    }
    let (curve, size) = if params.curve == Any::encode_from(&CURVE6)?
        || params.curve == Any::encode_from(&KU_CURVE6)?
        || params.curve.to_der()? == EXPLICIT6
    {
        (DSTU4145_257.ct_curve(), 32)
    } else if params.curve == Any::encode_from(&CURVE7)?
        || params.curve == Any::encode_from(&KU_CURVE7)?
    {
        (DSTU4145_307.ct_curve(), 39)
    } else if params.curve == Any::encode_from(&CURVE8)?
        || params.curve == Any::encode_from(&KU_CURVE8)?
    {
        (DSTU4145_367.ct_curve(), 46)
    } else if params.curve == Any::encode_from(&CURVE9)?
        || params.curve == Any::encode_from(&KU_CURVE9)?
        || params.curve.to_der()? == EXPLICIT9
    {
        (DSTU4145_431.ct_curve(), 54)
    } else {
        return Err(Error::Unsupported);
    };
    Ok((curve, size))
}

#[cfg(feature = "keys")]
pub(crate) fn validate_scalar(params: &Any, scalar: &[u8]) -> Result<usize> {
    let (curve, size) = domain(params)?;
    if scalar.len() < size || scalar.len() > size + 4 || scalar[size..].iter().any(|b| *b != 0) {
        return Err(Error::Key);
    }
    let g = generator_for(&curve, size);
    let Ok(d) = PaddedBigUint::from_le(&scalar[..size]);
    tc_ec_key::EcPrivateKey::<&F2mCtCurve>::new(g, d).map_err(|_| Error::Key)?;
    Ok(size)
}

fn generator_for(curve: &F2mCtCurve, size: usize) -> F2mCtPoint<'_> {
    match size {
        32 => DSTU4145_257.ct_generator(curve),
        39 => DSTU4145_307.ct_generator(curve),
        46 => DSTU4145_367.ct_generator(curve),
        54 => DSTU4145_431.ct_generator(curve),
        _ => unreachable!("domain checked on import"),
    }
}

#[cfg(test)]
#[test]
fn kupyna_named_domains() {
    for (id, size) in [
        (KU_CURVE6, 32),
        (KU_CURVE7, 39),
        (KU_CURVE8, 46),
        (KU_CURVE9, 54),
    ] {
        let params = Parameters {
            curve: Any::encode_from(&id).unwrap(),
            dke: None,
        };
        assert_eq!(domain(&Any::encode_from(&params).unwrap()).unwrap().1, size);
    }
}

#[cfg(all(test, feature = "keys"))]
#[test]
fn agreement_matches_upstream_arithmetic() {
    use tc_ec_core::Point;
    for (id, size) in [(CURVE6, 32), (CURVE7, 39), (CURVE8, 46), (CURVE9, 54)] {
        let params = Any::encode_from(&Parameters {
            curve: Any::encode_from(&id).unwrap(),
            dke: None,
        })
        .unwrap();
        let party = |seed: u8| {
            let mut scalar: Vec<u8> = (0..size)
                .map(|i| {
                    seed.wrapping_mul(31)
                        .wrapping_add((i as u8).wrapping_mul(7))
                })
                .collect();
            // Stay below the group order on every curve.
            scalar[size - 2..].fill(0);
            let mut point = compressed(&params, &scalar).unwrap();
            point.reverse();
            let (curve, size) = domain(&params).unwrap();
            (scalar, Public { curve, point, size })
        };
        let (a, a_pub) = party(3);
        let (b, b_pub) = party(5);
        let shared = a_pub.agree(&a, &b_pub).unwrap();
        assert_eq!(*shared, *b_pub.agree(&b, &a_pub).unwrap());
        // Independent upstream point arithmetic must give the same secret.
        let Ok(d) = PaddedBigUint::from_le(&a);
        let h = b_pub.curve.cofactor().unwrap();
        let q = b_pub.decompress().unwrap().multiply(h).multiply(&d);
        let mut x = vec![0; b_pub.curve.field_element_encoding_length()];
        q.normalize().x().unwrap().encode_to(&mut x);
        assert_eq!(*shared, x);
        // A scalar that does not belong to the certificate is refused.
        assert!(a_pub.agree(&b, &b_pub).is_err());
    }
}

/// The worked example of DSTU 4145-2002, Annex B. The point and signature
/// arithmetic of the dependencies must accept the published values.
#[cfg(test)]
#[test]
fn standard_example() {
    fn be(mut value: Vec<u8>) -> Vec<u8> {
        value.reverse();
        value
    }
    let n = hex!("4df1bc392d26e22bc1be0200000000000000000004");
    let Ok(n) = PaddedBigUint::from_le(&n);
    let Ok(h) = PaddedBigUint::from_le(&[2u8]);
    let mut a = vec![0; 21];
    a[20] = 1;
    let curve = F2mCtCurve::new(
        tc_f2m_curve::F2mField::pentanomial(163, 3, 6, 7).unwrap(),
        &a,
        &be(hex!("215d45c1198a635e9203b40a21c82d2a460861ff05").to_vec()),
        Some(n),
        Some(h),
    )
    .unwrap();
    let point = |x: [u8; 21], y: [u8; 21]| curve.create_point(&be(x.into()), &be(y.into()));
    let generator = point(
        hex!("2004548c5c8874feaf01fff97dc23aa9937f862d07"),
        hex!("9bfdc3ad2211b84a5f9d59c5972b8547399c4a2200"),
    )
    .unwrap();
    let public = point(
        hex!("dac2bd4af69cb7e45c78acb69c92ff23e0fde77d05"),
        hex!("aab9320577345f7badf6ab85ad06cf4b324454e803"),
    )
    .unwrap();
    let key = EcPublicKey::<&F2mCtCurve>::new(generator, &public).unwrap();
    let mut verifier = Dstu4145Signer::new(RandomDsaKCalculator::new(rand::rng()));
    verifier.init(&key).unwrap();
    let Ok(r) = PaddedBigUint::from_le(&hex!("a7088d06937ade9af524a4800d4a01aa0c2cea7402"));
    let Ok(s) = PaddedBigUint::from_le(&hex!("ca5a61b332a3d65b0f238c8e2b83317395860d1002"));
    let mut hash = hex!("ff4722f5aeed76eb2e5373df6d1680715bb92e3a8886e4ae9a0c917742c4c909");
    assert!(verifier.verify_signature(&hash, &r, &s).unwrap());
    hash[0] ^= 1;
    assert!(!verifier.verify_signature(&hash, &r, &s).unwrap());
}
