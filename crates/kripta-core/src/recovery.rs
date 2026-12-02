//! Chiave di ripristino Kripta: 48 cifre in 8 gruppi da 6 (stile BitLocker),
//! circa 159 bit di entropia.

use rand::{CryptoRng, Rng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const GROUPS: usize = 8;
pub const GROUP_DIGITS: usize = 6;
pub const DIGITS: usize = GROUPS * GROUP_DIGITS;

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey(String); // 48 cifre, senza separatori

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redatta>)")
    }
}

impl RecoveryKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut s = String::with_capacity(DIGITS);
        for _ in 0..GROUPS {
            let g: u32 = rng.gen_range(0..1_000_000);
            s.push_str(&format!("{g:06}"));
        }
        RecoveryKey(s)
    }

    /// Accetta la chiave con o senza trattini/spazi.
    pub fn parse(input: &str) -> Option<Self> {
        let digits: String = input.chars().filter(|c| !matches!(c, '-' | ' ' | '\t')).collect();
        if digits.len() == DIGITS && digits.chars().all(|c| c.is_ascii_digit()) {
            Some(RecoveryKey(digits))
        } else {
            None
        }
    }

    /// Forma canonica (solo cifre): è la "password" usata per cifrare il header di ripristino.
    pub fn as_secret_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Forma leggibile: 123456-123456-...
    pub fn formatted(&self) -> String {
        self.0
            .as_bytes()
            .chunks(GROUP_DIGITS)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generate_parse() {
        let k = RecoveryKey::generate(&mut rand::rngs::OsRng);
        let f = k.formatted();
        assert_eq!(f.len(), 48 + 7);
        assert_eq!(RecoveryKey::parse(&f).unwrap(), k);
        assert!(RecoveryKey::parse("123").is_none());
        assert!(RecoveryKey::parse(&"a".repeat(48)).is_none());
    }
}
