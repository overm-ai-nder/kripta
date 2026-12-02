//! Profili di cifratura Kripta (sempre volumi VeraCrypt standard):
//!
//! | profilo  | algoritmo              | hash    | PIM  | iterazioni PBKDF2 | keyfile |
//! |----------|------------------------|---------|------|-------------------|---------|
//! | Standard | AES                    | SHA-512 | 0    | 500 000           | no      |
//! | Elevato  | AES-Twofish-Serpent    | SHA-512 | 1000 | 1 015 000         | no      |
//! | Massimo  | AES-Twofish-Serpent    | SHA-512 | 2000 | 2 015 000         | sì      |
//!
//! Il PIM (Personal Iterations Multiplier) di VeraCrypt per i volumi non di sistema con SHA-512
//! vale `iterazioni = 15000 + PIM × 1000` (PIM 0 = predefinito, 500 000).
//!
//! Keyfile: VeraCrypt mescola il contenuto dei keyfile in un "pool" di 64 byte (128 se la
//! password supera i 64 byte) usando il CRC-32 di ogni byte letto, poi somma il pool alla
//! password; il risultato (lungo quanto il pool) sostituisce la password.

use crate::cipher::Algorithm;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Standard,
    Elevato,
    Massimo,
}

/// Parametri effettivi del header VeraCrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub algorithm: Algorithm,
    /// 0 = predefinito VeraCrypt.
    pub pim: u32,
    pub keyfile: bool,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Standard, Profile::Elevato, Profile::Massimo];

    pub fn params(self) -> Params {
        match self {
            Profile::Standard => Params { algorithm: Algorithm::Aes, pim: 0, keyfile: false },
            Profile::Elevato => Params { algorithm: Algorithm::AesTwofishSerpent, pim: 1000, keyfile: false },
            Profile::Massimo => Params { algorithm: Algorithm::AesTwofishSerpent, pim: 2000, keyfile: true },
        }
    }
    pub fn id(self) -> u8 {
        self as u8
    }
    pub fn from_id(id: u8) -> Option<Self> {
        Profile::ALL.get(id as usize).copied()
    }
    pub fn name(self) -> &'static str {
        match self {
            Profile::Standard => "standard",
            Profile::Elevato => "elevato",
            Profile::Massimo => "massimo",
        }
    }
}

impl Params {
    pub const STANDARD: Params = Params { algorithm: Algorithm::Aes, pim: 0, keyfile: false };

    /// Iterazioni PBKDF2-HMAC-SHA512 per un volume non di sistema.
    pub fn iterations(&self) -> u32 {
        pim_iterations(self.pim)
    }
}

pub fn pim_iterations(pim: u32) -> u32 {
    if pim == 0 {
        crate::vcheader::VERACRYPT_SHA512_ITERATIONS
    } else {
        15_000 + pim * 1000
    }
}

/// Dimensione massima letta da ciascun keyfile (come VeraCrypt).
pub const KEYFILE_MAX_READ: usize = 1024 * 1024;
const POOL_LEGACY: usize = 64;
const POOL_MAX: usize = 128;
/// Dimensione dei keyfile generati da Kripta.
pub const KEYFILE_SIZE: usize = 64;

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *e = c;
    }
    t
}

/// Password effettiva (byte) dopo l'applicazione dei keyfile, identica a VeraCrypt.
/// Senza keyfile restituisce la password invariata.
pub fn apply_keyfiles(password: &[u8], keyfiles: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    if keyfiles.is_empty() {
        return Zeroizing::new(password.to_vec());
    }
    let size = if password.len() <= POOL_LEGACY { POOL_LEGACY } else { POOL_MAX };
    let mut pool = Zeroizing::new(vec![0u8; size]);
    pool[..password.len().min(size)].copy_from_slice(&password[..password.len().min(size)]);
    let table = crc_table();
    for kf in keyfiles {
        let mut crc: u32 = 0xFFFF_FFFF;
        let mut pos = 0usize;
        for &b in kf.iter().take(KEYFILE_MAX_READ) {
            crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
            for byte in crc.to_be_bytes() {
                pool[pos] = pool[pos].wrapping_add(byte);
                pos += 1;
            }
            if pos >= size {
                pos = 0;
            }
        }
    }
    pool
}

/// Nuovo keyfile casuale.
pub fn generate_keyfile() -> Zeroizing<Vec<u8>> {
    use rand::RngCore;
    let mut k = Zeroizing::new(vec![0u8; KEYFILE_SIZE]);
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

/// Password casuale per lo sblocco automatico aziendale: 64 caratteri alfanumerici (~380 bit),
/// sempre conforme alle regole password di Kripta.
pub fn generate_volume_password() -> Zeroizing<String> {
    use rand::Rng;
    const SET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    loop {
        let mut rng = rand::rngs::OsRng;
        let s: String = (0..64).map(|_| SET[rng.gen_range(0..SET.len())] as char).collect();
        if crate::validate_password(&s).is_ok() {
            return Zeroizing::new(s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterations() {
        assert_eq!(pim_iterations(0), 500_000);
        assert_eq!(pim_iterations(1000), 1_015_000);
        assert_eq!(Profile::Massimo.params().iterations(), 2_015_000);
        for p in Profile::ALL {
            assert_eq!(Profile::from_id(p.id()), Some(p));
        }
    }

    #[test]
    fn keyfile_pool() {
        // Nessun keyfile: password invariata.
        assert_eq!(&*apply_keyfiles(b"abc", &[]), b"abc");
        // Con keyfile il risultato è lungo quanto il pool e dipende da password e keyfile.
        let a = apply_keyfiles(b"abc", &[b"keyfile-1"]);
        assert_eq!(a.len(), 64);
        assert_eq!(&a[..0], b"");
        assert_ne!(*a, *apply_keyfiles(b"abd", &[b"keyfile-1"]));
        assert_ne!(*a, *apply_keyfiles(b"abc", &[b"keyfile-2"]));
        assert_eq!(apply_keyfiles(&[b'x'; 65], &[b"k"]).len(), 128);
        // Primo byte del keyfile 0x00: CRC = tabella[0xFF] ^ 0x00FFFFFF.
        let p = apply_keyfiles(b"", &[&[0u8]]);
        let c = crc_table()[0xFF] ^ 0x00FF_FFFF;
        assert_eq!(p[..4], c.to_be_bytes());
        assert!(p[4..].iter().all(|&b| b == 0));
        let pw = generate_volume_password();
        assert_eq!(pw.len(), 64);
        assert!(crate::validate_password(&pw).is_ok());
    }
}
