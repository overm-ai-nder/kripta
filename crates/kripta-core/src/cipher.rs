//! Algoritmi di cifratura VeraCrypt (XTS) singoli e in cascata.
//!
//! In VeraCrypt ogni algoritmo è un elenco di cifrari applicati **in ordine** in cifratura
//! (e in ordine inverso in decifratura), ciascuno in modalità XTS con chiavi proprie:
//!
//! * la chiave derivata dalla password contiene prima le chiavi primarie di tutti i cifrari,
//!   nell'ordine dell'elenco (32 byte ciascuna), poi le chiavi secondarie XTS nello stesso ordine;
//! * le chiavi master nel header seguono lo stesso schema.
//!
//! Il nome VeraCrypt elenca i cifrari dall'ultimo applicato al primo: "AES-Twofish-Serpent"
//! cifra prima con Serpent, poi con Twofish e infine con AES.

use aes::cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, KeyInit};
use serde::{Deserialize, Serialize};
use xts_mode::{get_tweak_default, Xts128};

pub const KEY_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes,
    Serpent,
    Twofish,
}

/// Algoritmi supportati da Kripta (nomi e composizione identici a VeraCrypt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Algorithm {
    #[default]
    #[serde(rename = "AES")]
    Aes,
    #[serde(rename = "Serpent")]
    Serpent,
    #[serde(rename = "Twofish")]
    Twofish,
    #[serde(rename = "AES-Twofish")]
    AesTwofish,
    #[serde(rename = "AES-Twofish-Serpent")]
    AesTwofishSerpent,
    #[serde(rename = "Serpent-AES")]
    SerpentAes,
    #[serde(rename = "Serpent-Twofish-AES")]
    SerpentTwofishAes,
    #[serde(rename = "Twofish-Serpent")]
    TwofishSerpent,
}

impl Algorithm {
    pub const ALL: [Algorithm; 8] = [
        Algorithm::Aes,
        Algorithm::Serpent,
        Algorithm::Twofish,
        Algorithm::AesTwofish,
        Algorithm::AesTwofishSerpent,
        Algorithm::SerpentAes,
        Algorithm::SerpentTwofishAes,
        Algorithm::TwofishSerpent,
    ];

    /// Cifrari nell'ordine di applicazione in cifratura (= ordine delle chiavi).
    pub fn ciphers(self) -> &'static [Cipher] {
        use Cipher::*;
        match self {
            Algorithm::Aes => &[Aes],
            Algorithm::Serpent => &[Serpent],
            Algorithm::Twofish => &[Twofish],
            Algorithm::AesTwofish => &[Twofish, Aes],
            Algorithm::AesTwofishSerpent => &[Serpent, Twofish, Aes],
            Algorithm::SerpentAes => &[Aes, Serpent],
            Algorithm::SerpentTwofishAes => &[Aes, Twofish, Serpent],
            Algorithm::TwofishSerpent => &[Serpent, Twofish],
        }
    }

    /// Nome usato da VeraCrypt (`--encryption=` su Linux/macOS).
    pub fn veracrypt_name(self) -> &'static str {
        match self {
            Algorithm::Aes => "AES",
            Algorithm::Serpent => "Serpent",
            Algorithm::Twofish => "Twofish",
            Algorithm::AesTwofish => "AES-Twofish",
            Algorithm::AesTwofishSerpent => "AES-Twofish-Serpent",
            Algorithm::SerpentAes => "Serpent-AES",
            Algorithm::SerpentTwofishAes => "Serpent-Twofish-AES",
            Algorithm::TwofishSerpent => "Twofish-Serpent",
        }
    }

    /// Codice compatto memorizzato nello slot Kripta.
    pub fn id(self) -> u8 {
        Algorithm::ALL.iter().position(|a| *a == self).unwrap() as u8
    }
    pub fn from_id(id: u8) -> Option<Self> {
        Algorithm::ALL.get(id as usize).copied()
    }

    /// Byte di chiave XTS necessari (primarie + secondarie).
    pub fn xts_key_size(self) -> usize {
        2 * KEY_SIZE * self.ciphers().len()
    }
}

fn xts<C: BlockCipher + BlockEncrypt + BlockDecrypt + KeyInit>(k1: &[u8], k2: &[u8]) -> Xts128<C> {
    Xts128::new(C::new_from_slice(k1).expect("chiave"), C::new_from_slice(k2).expect("chiave"))
}

fn apply(c: Cipher, k1: &[u8], k2: &[u8], data: &mut [u8], unit: u128, encrypt: bool) {
    let tweak = get_tweak_default(unit);
    macro_rules! run {
        ($t:ty) => {{
            let x = xts::<$t>(k1, k2);
            if encrypt {
                x.encrypt_sector(data, tweak)
            } else {
                x.decrypt_sector(data, tweak)
            }
        }};
    }
    match c {
        Cipher::Aes => run!(aes::Aes256),
        Cipher::Serpent => run!(serpent::Serpent),
        Cipher::Twofish => run!(twofish::Twofish),
    }
}

/// Cifra (o decifra) un'unità dati XTS con l'algoritmo e la chiave (`xts_key_size()` byte).
pub fn process(alg: Algorithm, key: &[u8], data: &mut [u8], unit: u128, encrypt: bool) {
    let cs = alg.ciphers();
    let n = cs.len();
    assert!(key.len() >= alg.xts_key_size());
    let order: Vec<usize> = if encrypt { (0..n).collect() } else { (0..n).rev().collect() };
    for i in order {
        let k1 = &key[i * KEY_SIZE..(i + 1) * KEY_SIZE];
        let k2 = &key[(n + i) * KEY_SIZE..(n + i + 1) * KEY_SIZE];
        apply(cs[i], k1, k2, data, unit, encrypt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::generic_array::GenericArray;

    #[test]
    fn roundtrip_all() {
        let key: Vec<u8> = (0..192u32).map(|i| (i * 7 + 3) as u8).collect();
        for a in Algorithm::ALL {
            let mut d = [0x5au8; 448];
            process(a, &key, &mut d, 0, true);
            assert_ne!(d, [0x5au8; 448], "{a:?}");
            process(a, &key, &mut d, 0, false);
            assert_eq!(d, [0x5au8; 448], "{a:?}");
            assert_eq!(Algorithm::from_id(a.id()), Some(a));
        }
    }

    /// Vettori di prova ufficiali dei cifrari a blocco (chiave 256 bit), per escludere errori di
    /// ordine dei byte nelle librerie.
    #[test]
    fn block_cipher_vectors() {
        // Twofish, chiave di zeri, testo di zeri (vettore di Schneier, 256 bit).
        let k = [0u8; 32];
        let mut b = GenericArray::clone_from_slice(&[0u8; 16]);
        twofish::Twofish::new_from_slice(&k).unwrap().encrypt_block(&mut b);
        assert_eq!(hex::encode(b), "57ff739d4dc92c1bd7fc01700cc8216f");
        // Serpent: vettore NESSIE Set 1, vettore 0 (chiave 80 00..00, testo di zeri) per chiavi a 256 bit.
        let mut k = [0u8; 32];
        k[0] = 0x80;
        let mut b = GenericArray::clone_from_slice(&[0u8; 16]);
        serpent::Serpent::new_from_slice(&k).unwrap().encrypt_block(&mut b);
        assert_eq!(hex::encode(b), "a223aa1288463c0e2be38ebd825616c0");
    }
}
