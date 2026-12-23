// Adapted from tc_f2m_curve 0.1.1, Copyright (c) 2026 Tomi Cheng.
// MIT, see LICENSE-MIT. Restricted to the four validated DSTU domains.
use tc_binpoly::PaddedBinPoly;
use tc_constant_time::{Choice, ConditionallySelectable, ConstantTimeEq};
use tc_ec_core::{BinaryFieldElement, FieldElement};
use tc_zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct F2mFieldElement {
    value: PaddedBinPoly,
}

impl F2mFieldElement {
    pub(crate) fn new(value: PaddedBinPoly) -> Self {
        Self { value }
    }

    /// BC's `SquarePow`: `x^(2^count)`. Constant time; the work grows with `count`, which is
    /// public.
    pub fn square_n(&self, count: usize) -> Self {
        Self::new(self.value.square_n(count))
    }

    fn m(&self) -> usize {
        self.value.field().n() as usize
    }

    /// `x⁻¹`, and `0` for `0`, without revealing which. Constant time as far as `multiply` is.
    pub(super) fn invert_or_zero(&self) -> Self {
        // Itoh–Tsujii addition chain for 2^m - 2. Only the public degree controls the chain.
        let n = self.m() - 1;
        let mut v = self.clone();
        let mut width = 1;
        for i in (0..n.ilog2()).rev() {
            v = v.square_n(width).multiply(&v);
            width *= 2;
            if (n >> i) & 1 != 0 {
                v = v.square().multiply(self);
                width += 1;
            }
        }
        v.square()
    }

    // OR of every limb, with the low bit of the first flipped when `one` is set.
    fn fold(&self, one: bool) -> u64 {
        let limbs = self.value.limbs();
        let first = limbs[0] ^ u64::from(one);
        limbs[1..].iter().fold(first, |acc, &limb| acc | limb)
    }
}

/// Wipes the value through tc_binpoly's volatile writes. Constant time.
impl Drop for F2mFieldElement {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Constant time in the value and the choice. Panics when the fields differ.
impl ConditionallySelectable for F2mFieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self::new(PaddedBinPoly::conditional_select(
            &a.value, &b.value, choice,
        ))
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.value.conditional_assign(&other.value, choice);
    }

    fn conditional_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        PaddedBinPoly::conditional_swap(&mut a.value, &mut b.value, choice);
    }
}

/// Constant time; the fields are public.
impl ConstantTimeEq for F2mFieldElement {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        self.value.ct_eq(&rhs.value)
    }
}

impl FieldElement for F2mFieldElement {
    /// Whether this is zero. Constant time; only the answer is revealed.
    fn is_zero(&self) -> bool {
        self.fold(false) == 0
    }

    /// Whether this is one. Constant time; only the answer is revealed.
    fn is_one(&self) -> bool {
        self.fold(true) == 0
    }

    /// `x + y`, a coefficient-wise XOR. Constant time. Panics when the fields differ.
    fn add(&self, rhs: &Self) -> Self {
        Self::new(self.value.add(&rhs.value))
    }

    /// `x - y`, the same as `x + y` in characteristic 2. Constant time. Panics when the
    /// fields differ.
    fn subtract(&self, rhs: &Self) -> Self {
        self.add(rhs)
    }

    // Horner product, reduced after each shift. All supported taps fit in
    // the low word. No secret-indexed multiplication tables on ARM or x86.
    fn multiply(&self, rhs: &Self) -> Self {
        let field = self.value.field();
        assert_eq!(field, rhs.value.field());
        let taps = super::taps(field.n());
        let mut acc = vec![0u64; field.size()].into_boxed_slice();
        let last = acc.len() - 1;
        let top = (self.m() - 1) % 64;
        for bit in (0..self.m()).rev() {
            let select = Choice::from_lsb((rhs.value.limbs()[bit / 64] >> (bit % 64)) as u8);
            let mask = 0u64.wrapping_sub(u64::from(select.unwrap_u8()));
            let carry = 0u64.wrapping_sub(acc[last] >> top);
            let mut prev = taps & carry;
            for (word, x) in acc.iter_mut().zip(self.value.limbs()) {
                let next = *word >> 63;
                *word = (*word << 1) ^ prev ^ (x & mask);
                prev = next;
            }
            acc[last] &= u64::MAX >> (63 - top);
        }
        Self::new(PaddedBinPoly::from_limbs(field, acc).expect("reduced product"))
    }

    /// `x²`. Constant time.
    fn square(&self) -> Self {
        Self::new(self.value.square())
    }

    /// The square root, `x^(2^(m - 1))`; every element has exactly one. Constant time.
    fn sqrt(&self) -> Option<Self> {
        Some(self.square_n(self.m() - 1))
    }

    /// `-x`, which is `x` in characteristic 2. Constant time.
    fn negate(&self) -> Self {
        self.clone()
    }

    /// `x⁻¹` by Itoh–Tsujii, or `None` for zero. Constant time as far as `multiply` is,
    /// apart from whether there is an inverse.
    fn invert(&self) -> Option<Self> {
        (!self.is_zero()).then(|| self.invert_or_zero())
    }

    /// `⌈m / 8⌉`. Constant time; the field is public.
    fn encoded_length(&self) -> usize {
        self.m().div_ceil(8)
    }

    /// The coefficients as a big-endian bit string, the top one first. Constant time.
    fn encode_to(&self, output: &mut [u8]) {
        assert_eq!(
            output.len(),
            self.encoded_length(),
            "the output is not the encoded length"
        );
        self.value
            .write_be(output)
            .expect("the output has the length");
    }
}

/// Constant time, even off x86: the chains take only squarings and additions and depend on
/// `m` alone. Valid only for an irreducible modulus.
impl BinaryFieldElement for F2mFieldElement {
    /// BC's `Trace`: `x + x^2 + ... + x^(2^(m - 1))` by an addition chain on `m`, which is
    /// `0` or `1`.
    fn trace(&self) -> u8 {
        let m = self.m();
        let mut k = m.ilog2();
        let mut mk = 1;
        let mut tr = self.clone();
        while k > 0 {
            tr = tr.square_n(mk).add(&tr);
            k -= 1;
            mk = m >> k;
            if mk & 1 == 1 {
                tr = tr.square().add(self);
            }
        }
        debug_assert!(tr.is_zero() || tr.is_one());
        u8::from(tr.is_one())
    }

    /// BC's `HalfTrace`: `x + x^4 + ... + x^(4^((m - 1) / 2))`, an `h` with
    /// `h^2 + h = x + trace(x)`. Panics for an even `m`, where it is not defined.
    fn half_trace(&self) -> Self {
        let m = self.m();
        assert!(m & 1 == 1, "half-trace needs an odd degree");
        let n = m.div_ceil(2);
        let mut k = n.ilog2();
        let mut nk = 1;
        let mut ht = self.clone();
        while k > 0 {
            ht = ht.square_n(nk << 1).add(&ht);
            k -= 1;
            nk = n >> k;
            if nk & 1 == 1 {
                ht = ht.square_n(2).add(self);
            }
        }
        ht
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tc_binpoly::BinField;

    #[test]
    fn portable_field_matches_reference_on_all_domains() {
        for field in [
            BinField::trinomial(257, 12),
            BinField::pentanomial(307, 2, 4, 8),
            BinField::trinomial(367, 21),
            BinField::pentanomial(431, 1, 3, 5),
        ] {
            let field = field.unwrap();
            let mut data = vec![0; (field.n() as usize).div_ceil(8)];
            let mut prev = F2mFieldElement::new(PaddedBinPoly::zero(field));
            for seed in 0..16u8 {
                for (i, v) in data.iter_mut().enumerate() {
                    *v = seed.wrapping_mul(i as u8).wrapping_add(0x83);
                }
                data[0] &= 0xff >> (8 - field.n() % 8);
                let next = F2mFieldElement::new(PaddedBinPoly::from_be(field, &data).unwrap());
                assert_eq!(prev.multiply(&next).value, prev.value.multiply(&next.value));
                assert_eq!(prev.invert_or_zero().value, prev.value.invert());
                prev = next;
            }
        }
    }
}
