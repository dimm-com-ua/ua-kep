// Adapted from tc_f2m_curve 0.1.1, Copyright (c) 2026 Tomi Cheng.
// MIT, see LICENSE-MIT. Restricted to the four validated DSTU domains.

// tc_dstu4145 still owns the signature algorithm. Use its curve trait with
// a table-free field product for private operations, including key matching.
mod element;
mod point;
use super::{Error, Public, Result};
use element::F2mFieldElement;
use point::F2mCtPoint;
use std::fmt;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_binpoly::{BinField, PaddedBinPoly};
use tc_dstu4145::Dstu4145Curve;
#[cfg(all(feature = "keys", any(feature = "asice", test)))]
use tc_ec_core::BinaryFieldElement;
use tc_ec_core::{CoordinateSystem, Curve, FieldElement, Point};
use tc_ec_key::EcPrivateKey;

pub struct F2mCtCurve {
    field: BinField,
    a: F2mFieldElement,
    b: F2mFieldElement,
    order: Option<PaddedBigUint>,
    cofactor: Option<PaddedBigUint>,
}

fn taps(m: u32) -> u64 {
    match m {
        257 => 1 | (1 << 12),
        307 => 1 | (1 << 2) | (1 << 4) | (1 << 8),
        367 => 1 | (1 << 21),
        431 => 1 | (1 << 1) | (1 << 3) | (1 << 5),
        _ => unreachable!("validated DSTU field"),
    }
}

impl Dstu4145Curve for &F2mCtCurve {
    fn field_size(&self) -> u32 {
        self.field.n()
    }
    fn element(&self, bytes: &[u8]) -> Option<F2mFieldElement> {
        if bytes.len() != (self.field.n() as usize).div_ceil(8) {
            return None;
        }
        PaddedBinPoly::from_be(self.field, bytes)
            .ok()
            .map(F2mFieldElement::new)
    }
}

fn convert(field: BinField, value: &impl FieldElement) -> Result<F2mFieldElement> {
    let mut bytes = vec![0; value.encoded_length()];
    value.encode_to(&mut bytes);
    Ok(F2mFieldElement::new(
        PaddedBinPoly::from_be(field, &bytes).map_err(|_| Error::Key)?,
    ))
}

impl F2mCtCurve {
    pub(super) fn new(public: &Public) -> Result<Self> {
        let c = &public.curve;
        let field = match c.field_size() {
            257 => BinField::trinomial(257, 12),
            307 => BinField::pentanomial(307, 2, 4, 8),
            367 => BinField::trinomial(367, 21),
            431 => BinField::pentanomial(431, 1, 3, 5),
            _ => return Err(Error::Unsupported),
        }
        .map_err(|_| Error::Key)?;
        Ok(Self {
            field,
            a: convert(field, c.a())?,
            b: convert(field, c.b())?,
            order: c.order().cloned(),
            cofactor: c.cofactor().cloned(),
        })
    }

    fn point(&self, point: super::F2mCtPoint<'_>) -> Result<F2mCtPoint<'_>> {
        Ok(F2mCtPoint::new(
            self,
            convert(self.field, &point.x().ok_or(Error::Key)?)?,
            convert(self.field, &point.y().ok_or(Error::Key)?)?,
        ))
    }

    fn key(&self, public: &Public, scalar: &[u8]) -> Result<EcPrivateKey<&Self>> {
        if scalar.len() != public.size {
            return Err(Error::Key);
        }
        let Ok(d) = PaddedBigUint::from_le(scalar);
        let key = EcPrivateKey::<&Self>::new(self.point(public.generator())?, d)
            .map_err(|_| Error::Key)?;
        Ok(key)
    }

    pub(super) fn matched(&self, public: &Public, scalar: &[u8]) -> Result<EcPrivateKey<&Self>> {
        let key = self.key(public, scalar)?;
        let expected = self.point(public.decompress()?)?;
        if key.g().multiply(key.d()).negate() != expected {
            return Err(Error::Key);
        }
        Ok(key)
    }

    /// Affine x of `d * h * Q` for a validated public point Q.
    #[cfg(feature = "keys")]
    pub(super) fn agree(
        &self,
        public: &Public,
        scalar: &[u8],
        peer: &super::F2mCtPoint<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let key = self.matched(public, scalar)?;
        let h = self.cofactor.as_ref().ok_or(Error::Key)?;
        let point = self.point(peer.normalize())?.multiply(h).multiply(key.d());
        let x = point.x().ok_or(Error::Key)?;
        let mut out = zeroize::Zeroizing::new(vec![0; x.encoded_length()]);
        x.encode_to(&mut out);
        Ok(out)
    }
}
impl<'a> Curve for &'a F2mCtCurve {
    type Field = F2mFieldElement;
    type Point = F2mCtPoint<'a>;
    type Scalar = PaddedBigUint;

    fn a(&self) -> &F2mFieldElement {
        &self.a
    }

    fn b(&self) -> &F2mFieldElement {
        &self.b
    }

    fn order(&self) -> Option<&PaddedBigUint> {
        self.order.as_ref()
    }

    fn cofactor(&self) -> Option<&PaddedBigUint> {
        self.cofactor.as_ref()
    }

    fn zero(&self) -> F2mFieldElement {
        F2mFieldElement::new(PaddedBinPoly::zero(self.field))
    }

    fn one(&self) -> F2mFieldElement {
        F2mFieldElement::new(PaddedBinPoly::one(self.field))
    }

    fn infinity(&self) -> F2mCtPoint<'a> {
        F2mCtPoint::infinity(self)
    }

    fn create_point(&self, x: F2mFieldElement, y: F2mFieldElement) -> F2mCtPoint<'a> {
        F2mCtPoint::new(self, x, y)
    }

    fn coordinate_system(&self) -> CoordinateSystem {
        CoordinateSystem::Affine
    }

    /// The Montgomery ladder of [`F2mCtPoint::multiply`]. Constant time.
    fn multiply(point: &F2mCtPoint<'a>, scalar: &PaddedBigUint) -> F2mCtPoint<'a> {
        point.multiply(scalar)
    }
}

/// Same field and coefficients, as in BC; the order and cofactor are left out. Variable
/// time: only for public curves, as the comparison stops at the first part that differs.
impl PartialEq for F2mCtCurve {
    fn eq(&self, other: &Self) -> bool {
        self.field == other.field && self.a == other.a && self.b == other.b
    }
}

impl Eq for F2mCtCurve {}

/// Shows the field only. Constant time.
impl fmt::Debug for F2mCtCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("F2mCtCurve")
            .field("field", &self.field)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "keys", any(feature = "asice", test)))]
pub(crate) fn compressed(params: &der::asn1::Any, scalar: &[u8]) -> Result<Vec<u8>> {
    let (curve, size) = super::domain(params)?;
    let domain = Public {
        curve,
        size,
        point: Vec::new(),
    };
    let curve = F2mCtCurve::new(&domain)?;
    let key = curve.key(&domain, scalar.get(..size).ok_or(Error::Key)?)?;
    let point = key.g().multiply(key.d()).negate().normalize();
    let x = point.x().ok_or(Error::Key)?;
    let y = point.y().ok_or(Error::Key)?;
    let mut bytes = vec![0; x.encoded_length()];
    x.encode_to(&mut bytes);
    bytes.reverse();
    bytes[0] = (bytes[0] & !1) | y.multiply(&x.invert().ok_or(Error::Key)?).trace();
    Ok(bytes)
}
