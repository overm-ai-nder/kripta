//! Suddivisione della chiave privata del server in quote (Shamir's Secret Sharing su GF(2^8)).
//!
//! Con soglia `k` su `n` quote, servono almeno `k` quote qualsiasi per ricostruire la chiave;
//! con `k-1` quote non si ricava alcuna informazione. Uso tipico: 2 su 3 (titolare, responsabile IT,
//! busta in cassaforte presso un terzo).
//!
//! Formato testuale di una quota (stampabile, ricopiabile a mano, codificabile in QR):
//! `KRIPTA-SHARE-1-<k>-<n>-<indice>-<impronta>-<dati base32>-<controllo>`
//! * `impronta`: primi 4 byte (hex) dello SHA-256 della chiave pubblica: tutte le quote della stessa
//!   chiave la condividono e la ricostruzione viene verificata confrontandola.
//! * `controllo`: CRC32 (hex) di tutto ciò che precede: rileva errori di trascrizione.

use rand::RngCore;
use sha2::{Digest, Sha256};

const PREFIX: &str = "KRIPTA-SHARE-1";
const B32: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // senza I, O, 0, 1 (ambigui a mano)

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b; // polinomio di AES: x^8 + x^4 + x^3 + x + 1
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    // a^254 = a^-1 in GF(2^8)
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    while e != 0 {
        if e & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub threshold: u8,
    pub total: u8,
    pub index: u8,
    /// Impronta (8 cifre hex) della chiave pubblica corrispondente.
    pub key_id: String,
    pub data: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShareError {
    #[error("quota non riconosciuta")]
    Format,
    #[error("codice di controllo errato: la quota è stata trascritta male")]
    Checksum,
    #[error("le quote appartengono a chiavi diverse o a suddivisioni diverse")]
    Mismatch,
    #[error("servono almeno {0} quote diverse")]
    NotEnough(u8),
    #[error("parametri non validi (soglia 1..=quote, quote 1..=10)")]
    Params,
}

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn b32_decode(s: &str, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.chars() {
        let c = c.to_ascii_uppercase();
        let v = B32.iter().position(|&x| x as char == c)? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    (out.len() >= len).then(|| {
        out.truncate(len);
        out
    })
}

/// Impronta breve della chiave pubblica (8 cifre hex) usata per collegare le quote alla chiave.
pub fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..4]).to_uppercase()
}

/// Divide `secret` in `n` quote con soglia `k`.
pub fn split(secret: &[u8], k: u8, n: u8, key_id: &str) -> Result<Vec<Share>, ShareError> {
    if k == 0 || n == 0 || k > n || n > 10 {
        return Err(ShareError::Params);
    }
    let mut rng = rand::rngs::OsRng;
    let mut shares: Vec<Share> =
        (1..=n).map(|x| Share { threshold: k, total: n, index: x, key_id: key_id.to_string(), data: Vec::with_capacity(secret.len()) }).collect();
    let mut coeffs = vec![0u8; k as usize];
    for &byte in secret {
        coeffs[0] = byte;
        rng.fill_bytes(&mut coeffs[1..]);
        for s in shares.iter_mut() {
            // Valutazione del polinomio (Horner) in x = indice.
            let mut y = 0u8;
            for &c in coeffs.iter().rev() {
                y = gf_mul(y, s.index) ^ c;
            }
            s.data.push(y);
        }
    }
    zeroize::Zeroize::zeroize(&mut coeffs);
    Ok(shares)
}

/// Ricostruisce il segreto da almeno `threshold` quote della stessa suddivisione.
pub fn combine(shares: &[Share]) -> Result<Vec<u8>, ShareError> {
    let first = shares.first().ok_or(ShareError::NotEnough(1))?;
    let mut uniq: Vec<&Share> = vec![];
    for s in shares {
        if s.threshold != first.threshold || s.total != first.total || s.key_id != first.key_id || s.data.len() != first.data.len() {
            return Err(ShareError::Mismatch);
        }
        if !uniq.iter().any(|u| u.index == s.index) {
            uniq.push(s);
        }
    }
    if uniq.len() < first.threshold as usize {
        return Err(ShareError::NotEnough(first.threshold));
    }
    let used = &uniq[..first.threshold as usize];
    let mut out = vec![0u8; first.data.len()];
    for (i, si) in used.iter().enumerate() {
        // Coefficiente di Lagrange in x = 0.
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in used.iter().enumerate() {
            if i != j {
                num = gf_mul(num, sj.index);
                den = gf_mul(den, si.index ^ sj.index);
            }
        }
        let l = gf_mul(num, gf_inv(den));
        for (o, &y) in out.iter_mut().zip(&si.data) {
            *o ^= gf_mul(y, l);
        }
    }
    Ok(out)
}

impl Share {
    fn body(&self) -> String {
        format!("{PREFIX}-{}-{}-{}-{}-{}", self.threshold, self.total, self.index, self.key_id, b32_encode(&self.data))
    }

    /// Testo completo della quota, con codice di controllo.
    pub fn encode(&self) -> String {
        let body = self.body();
        format!("{body}-{:08X}", crc32fast::hash(body.as_bytes()))
    }

    /// Dati in gruppi di 4 caratteri, per la trascrizione a mano.
    pub fn grouped_data(&self) -> String {
        b32_encode(&self.data).as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
    }

    /// Legge una quota (spazi e maiuscole/minuscole non contano; i dati possono essere a gruppi).
    pub fn parse(text: &str) -> Result<Share, ShareError> {
        let clean: String = text.split_whitespace().collect::<Vec<_>>().join("").to_uppercase();
        let rest = clean.strip_prefix(PREFIX).and_then(|r| r.strip_prefix('-')).ok_or(ShareError::Format)?;
        let parts: Vec<&str> = rest.split('-').collect();
        if parts.len() != 6 {
            return Err(ShareError::Format);
        }
        let num = |s: &str| s.parse::<u8>().map_err(|_| ShareError::Format);
        let (k, n, x) = (num(parts[0])?, num(parts[1])?, num(parts[2])?);
        let key_id = parts[3].to_string();
        if k == 0 || k > n || x == 0 || x > n || key_id.len() != 8 {
            return Err(ShareError::Format);
        }
        let len = parts[4].len() * 5 / 8;
        let data = b32_decode(parts[4], len).ok_or(ShareError::Format)?;
        let s = Share { threshold: k, total: n, index: x, key_id, data };
        let crc = u32::from_str_radix(parts[5], 16).map_err(|_| ShareError::Format)?;
        if crc32fast::hash(s.body().as_bytes()) != crc {
            return Err(ShareError::Checksum);
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine() {
        let secret: Vec<u8> = (0..32).map(|i| (i * 37 + 11) as u8).collect();
        let shares = split(&secret, 2, 3, "ABCD1234").unwrap();
        for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            assert_eq!(combine(&[shares[a].clone(), shares[b].clone()]).unwrap(), secret);
        }
        assert_eq!(combine(&[shares[1].clone()]).unwrap_err(), ShareError::NotEnough(2));
        assert_eq!(combine(&[shares[1].clone(), shares[1].clone()]).unwrap_err(), ShareError::NotEnough(2));
        // Una sola quota non coincide con il segreto.
        assert_ne!(shares[0].data, secret);
        // 3 su 5 e copia unica (1 su 1).
        let s5 = split(&secret, 3, 5, "ABCD1234").unwrap();
        assert_eq!(combine(&[s5[4].clone(), s5[0].clone(), s5[2].clone()]).unwrap(), secret);
        assert_eq!(combine(&split(&secret, 1, 1, "ABCD1234").unwrap()).unwrap(), secret);
        assert_eq!(split(&secret, 3, 2, "X").unwrap_err(), ShareError::Params);
    }

    #[test]
    fn text_format() {
        let secret = [7u8; 32];
        let shares = split(&secret, 2, 3, "ABCD1234").unwrap();
        let txt = shares[1].encode();
        assert!(txt.starts_with("KRIPTA-SHARE-1-2-3-2-ABCD1234-"));
        let back = Share::parse(&txt.to_lowercase()).unwrap();
        assert_eq!(back, shares[1]);
        // Trascrizione a gruppi con spazi e a capo.
        let manual = format!("KRIPTA-SHARE-1-2-3-2-ABCD1234-{}-{}", shares[1].grouped_data(), txt.rsplit('-').next().unwrap());
        assert_eq!(Share::parse(&manual.replace(' ', " \n ")).unwrap(), shares[1]);
        // Errore di trascrizione: un carattere dei dati cambiato.
        let mut bad = txt.clone().into_bytes();
        let pos = txt.len() - 12;
        bad[pos] = if bad[pos] == b'A' { b'B' } else { b'A' };
        assert_eq!(Share::parse(&String::from_utf8(bad).unwrap()).unwrap_err(), ShareError::Checksum);
        // Quote di chiavi diverse.
        let other = split(&secret, 2, 3, "FFFF0000").unwrap();
        assert_eq!(combine(&[shares[0].clone(), other[1].clone()]).unwrap_err(), ShareError::Mismatch);
    }
}
