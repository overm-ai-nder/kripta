//! Header di volume compatibile VeraCrypt (volume normale, non di sistema).
//!
//! Layout del header (512 byte):
//!
//! | offset | dim. | contenuto                                              |
//! |--------|------|--------------------------------------------------------|
//! | 0      | 64   | salt (in chiaro)                                       |
//! | 64     | 4    | "VERA"                                (cifrato da qui) |
//! | 68     | 2    | versione header (5)                                    |
//! | 70     | 2    | versione minima del programma (0x010B)                 |
//! | 72     | 4    | CRC32 dei byte 256..511 (chiavi master)                |
//! | 76     | 16   | riservato                                              |
//! | 92     | 8    | dimensione volume nascosto (0)                         |
//! | 100    | 8    | dimensione volume                                      |
//! | 108    | 8    | inizio area cifrata                                    |
//! | 116    | 8    | dimensione area cifrata                                |
//! | 124    | 4    | flag                                                   |
//! | 128    | 4    | dimensione settore                                     |
//! | 132    | 120  | riservato                                              |
//! | 252    | 4    | CRC32 dei byte 64..251                                 |
//! | 256    | 256  | chiavi master                                          |
//!
//! Tutti i campi numerici sono big-endian. I byte 64..511 sono cifrati in XTS (unità dati 0)
//! con l'algoritmo del volume (AES nel profilo Standard, AES-Twofish-Serpent nei profili
//! Elevato e Massimo, vedi `cipher.rs`) usando una chiave derivata con PBKDF2-HMAC-SHA512 dalla
//! password (eventualmente combinata con il keyfile) e dal salt. Il numero di iterazioni dipende
//! dal PIM (`profile.rs`).

use crate::cipher::{self, Algorithm};
use rand::{CryptoRng, RngCore};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const HEADER_SIZE: usize = 512;
pub const SALT_SIZE: usize = 64;
pub const ENCRYPTED_SIZE: usize = HEADER_SIZE - SALT_SIZE; // 448
/// Dimensione di ciascuna area header (principale e di backup).
pub const HEADER_GROUP_SIZE: u64 = 131_072;
/// Offset del header del volume nascosto (non usato da Kripta).
pub const HIDDEN_HEADER_OFFSET: u64 = 65_536;
/// Iterazioni PBKDF2-SHA512 di VeraCrypt per volumi non di sistema con PIM=0.
pub const VERACRYPT_SHA512_ITERATIONS: u32 = 500_000;

const MAGIC: &[u8; 4] = b"VERA";
const HEADER_VERSION: u16 = 5;
const REQUIRED_PROGRAM_VERSION: u16 = 0x010B;

// Offset relativi all'inizio dell'area cifrata (offset assoluto - 64).
const O_MAGIC: usize = 0;
const O_VERSION: usize = 4;
const O_REQ_VERSION: usize = 6;
const O_KEYS_CRC: usize = 8;
const O_HIDDEN_SIZE: usize = 28;
const O_VOLUME_SIZE: usize = 36;
const O_AREA_START: usize = 44;
const O_AREA_SIZE: usize = 52;
const O_FLAGS: usize = 60;
const O_SECTOR_SIZE: usize = 64;
const O_HEADER_CRC: usize = 188;
const O_MASTER_KEYS: usize = 192;
const MASTER_KEYS_SIZE: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum HeaderError {
    #[error("dimensione del dispositivo non valida o troppo piccola")]
    InvalidSize,
    #[error("dimensione del settore non supportata: {0}")]
    InvalidSectorSize(u32),
}

/// Parte decifrata di un header (byte 64..511). Azzera la memoria quando viene rilasciata.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VolumeHeader {
    data: [u8; ENCRYPTED_SIZE],
}

impl std::fmt::Debug for VolumeHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeHeader")
            .field("version", &self.header_version())
            .field("volume_size", &self.volume_size())
            .field("area_start", &self.encrypted_area_start())
            .field("area_size", &self.encrypted_area_size())
            .field("sector_size", &self.sector_size())
            .finish_non_exhaustive()
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

fn derive_key(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Zeroizing<Vec<u8>> {
    let mut dk = Zeroizing::new(vec![0u8; len]);
    pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, dk.as_mut());
    dk
}

impl VolumeHeader {
    /// Crea il header di un nuovo volume normale che occupa l'intero dispositivo
    /// (partizione) di `host_size` byte, con chiavi master casuali.
    pub fn new_normal<R: RngCore + CryptoRng>(
        host_size: u64,
        sector_size: u32,
        rng: &mut R,
    ) -> Result<Self, HeaderError> {
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(HeaderError::InvalidSectorSize(sector_size));
        }
        // Minimo VeraCrypt: 2 aree header + 32 KiB di dati.
        if host_size < 2 * HEADER_GROUP_SIZE + 32 * 1024 || host_size % sector_size as u64 != 0 {
            return Err(HeaderError::InvalidSize);
        }
        let volume_size = host_size - 2 * HEADER_GROUP_SIZE;
        let mut h = VolumeHeader { data: [0u8; ENCRYPTED_SIZE] };
        let d = &mut h.data;
        d[O_MAGIC..O_MAGIC + 4].copy_from_slice(MAGIC);
        d[O_VERSION..O_VERSION + 2].copy_from_slice(&HEADER_VERSION.to_be_bytes());
        d[O_REQ_VERSION..O_REQ_VERSION + 2].copy_from_slice(&REQUIRED_PROGRAM_VERSION.to_be_bytes());
        d[O_HIDDEN_SIZE..O_HIDDEN_SIZE + 8].copy_from_slice(&0u64.to_be_bytes());
        d[O_VOLUME_SIZE..O_VOLUME_SIZE + 8].copy_from_slice(&volume_size.to_be_bytes());
        d[O_AREA_START..O_AREA_START + 8].copy_from_slice(&HEADER_GROUP_SIZE.to_be_bytes());
        d[O_AREA_SIZE..O_AREA_SIZE + 8].copy_from_slice(&volume_size.to_be_bytes());
        d[O_FLAGS..O_FLAGS + 4].copy_from_slice(&0u32.to_be_bytes());
        d[O_SECTOR_SIZE..O_SECTOR_SIZE + 4].copy_from_slice(&sector_size.to_be_bytes());
        // Area chiavi master completamente casuale (le prime 64 byte sono usate
        // da AES-XTS: chiave primaria + chiave secondaria).
        rng.fill_bytes(&mut d[O_MASTER_KEYS..O_MASTER_KEYS + MASTER_KEYS_SIZE]);
        h.update_crcs();
        Ok(h)
    }

    fn update_crcs(&mut self) {
        let kcrc = crc32fast::hash(&self.data[O_MASTER_KEYS..O_MASTER_KEYS + MASTER_KEYS_SIZE]);
        self.data[O_KEYS_CRC..O_KEYS_CRC + 4].copy_from_slice(&kcrc.to_be_bytes());
        let hcrc = crc32fast::hash(&self.data[..O_HEADER_CRC]);
        self.data[O_HEADER_CRC..O_HEADER_CRC + 4].copy_from_slice(&hcrc.to_be_bytes());
    }

    /// Verifica magic e checksum (come fa VeraCrypt per riconoscere una password corretta).
    pub fn is_valid(&self) -> bool {
        &self.data[O_MAGIC..O_MAGIC + 4] == MAGIC
            && be16(&self.data[O_VERSION..]) >= 5
            && crc32fast::hash(&self.data[O_MASTER_KEYS..O_MASTER_KEYS + MASTER_KEYS_SIZE])
                == be32(&self.data[O_KEYS_CRC..])
            && crc32fast::hash(&self.data[..O_HEADER_CRC]) == be32(&self.data[O_HEADER_CRC..])
    }

    pub fn header_version(&self) -> u16 {
        be16(&self.data[O_VERSION..])
    }
    pub fn required_program_version(&self) -> u16 {
        be16(&self.data[O_REQ_VERSION..])
    }
    /// Byte 64..252 del header (campi descrittivi, esclusi CRC e chiavi master).
    pub fn descriptor_bytes(&self) -> &[u8] {
        &self.data[..O_HEADER_CRC]
    }
    pub fn hidden_volume_size(&self) -> u64 {
        be64(&self.data[O_HIDDEN_SIZE..])
    }
    pub fn volume_size(&self) -> u64 {
        be64(&self.data[O_VOLUME_SIZE..])
    }
    pub fn encrypted_area_start(&self) -> u64 {
        be64(&self.data[O_AREA_START..])
    }
    pub fn encrypted_area_size(&self) -> u64 {
        be64(&self.data[O_AREA_SIZE..])
    }
    pub fn sector_size(&self) -> u32 {
        be32(&self.data[O_SECTOR_SIZE..])
    }
    pub fn flags(&self) -> u32 {
        be32(&self.data[O_FLAGS..])
    }

    /// Offset assoluto (nel dispositivo) del header di backup.
    pub fn backup_header_offset(&self) -> u64 {
        self.encrypted_area_start() + self.encrypted_area_size()
    }

    /// Cifra il header con `password` (AES), usando un nuovo salt casuale.
    pub fn encrypt<R: RngCore + CryptoRng>(&self, password: &[u8], iterations: u32, rng: &mut R) -> [u8; HEADER_SIZE] {
        self.encrypt_alg(password, Algorithm::Aes, iterations, rng)
    }

    /// Cifra il header con `password` (già combinata con gli eventuali keyfile), l'algoritmo e
    /// le iterazioni indicati, usando un nuovo salt casuale.
    pub fn encrypt_alg<R: RngCore + CryptoRng>(
        &self,
        password: &[u8],
        alg: Algorithm,
        iterations: u32,
        rng: &mut R,
    ) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        rng.fill_bytes(&mut out[..SALT_SIZE]);
        let dk = derive_key(password, &out[..SALT_SIZE], iterations, alg.xts_key_size());
        out[SALT_SIZE..].copy_from_slice(&self.data);
        cipher::process(alg, &dk, &mut out[SALT_SIZE..], 0, true);
        out
    }

    /// Tenta di decifrare un header AES con `password`. Restituisce `None` se la
    /// password è errata (o se i byte non sono un header Kripta/VeraCrypt AES+SHA-512).
    pub fn decrypt(raw: &[u8], password: &[u8], iterations: u32) -> Option<Self> {
        Self::decrypt_alg(raw, password, Algorithm::Aes, iterations)
    }

    /// Come `decrypt`, con algoritmo e iterazioni indicati.
    pub fn decrypt_alg(raw: &[u8], password: &[u8], alg: Algorithm, iterations: u32) -> Option<Self> {
        if raw.len() < HEADER_SIZE {
            return None;
        }
        let dk = derive_key(password, &raw[..SALT_SIZE], iterations, alg.xts_key_size());
        let mut h = VolumeHeader { data: [0u8; ENCRYPTED_SIZE] };
        h.data.copy_from_slice(&raw[SALT_SIZE..HEADER_SIZE]);
        cipher::process(alg, &dk, &mut h.data, 0, false);
        if h.is_valid() {
            Some(h)
        } else {
            None
        }
    }

    /// Prova tutti gli algoritmi supportati (la derivazione PBKDF2 è eseguita una sola volta),
    /// come fa VeraCrypt quando non conosce l'algoritmo.
    pub fn decrypt_any(raw: &[u8], password: &[u8], iterations: u32) -> Option<(Self, Algorithm)> {
        if raw.len() < HEADER_SIZE {
            return None;
        }
        let dk = derive_key(password, &raw[..SALT_SIZE], iterations, 2 * cipher::KEY_SIZE * 3);
        for alg in Algorithm::ALL {
            let mut h = VolumeHeader { data: [0u8; ENCRYPTED_SIZE] };
            h.data.copy_from_slice(&raw[SALT_SIZE..HEADER_SIZE]);
            // Le chiavi secondarie iniziano dopo le primarie di tutti i cifrari dell'algoritmo.
            let n = alg.ciphers().len() * cipher::KEY_SIZE;
            let mut k = Zeroizing::new(vec![0u8; 2 * n]);
            k[..n].copy_from_slice(&dk[..n]);
            k[n..].copy_from_slice(&dk[n..2 * n]);
            cipher::process(alg, &k, &mut h.data, 0, false);
            if h.is_valid() {
                return Some((h, alg));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn roundtrip_and_wrong_password() {
        let host = 64 * 1024 * 1024u64;
        let h = VolumeHeader::new_normal(host, 512, &mut OsRng).unwrap();
        assert!(h.is_valid());
        assert_eq!(h.volume_size(), host - 262_144);
        assert_eq!(h.encrypted_area_start(), 131_072);
        assert_eq!(h.backup_header_offset(), host - 131_072);
        let raw = h.encrypt(b"Password-Di-Prova-123", 1000, &mut OsRng);
        let d = VolumeHeader::decrypt(&raw, b"Password-Di-Prova-123", 1000).unwrap();
        assert_eq!(d.data, h.data);
        assert!(VolumeHeader::decrypt(&raw, b"sbagliata", 1000).is_none());
        for alg in Algorithm::ALL {
            let raw = h.encrypt_alg(b"pw", alg, 1000, &mut OsRng);
            assert_eq!(VolumeHeader::decrypt_alg(&raw, b"pw", alg, 1000).unwrap().data, h.data);
            let (d, found) = VolumeHeader::decrypt_any(&raw, b"pw", 1000).unwrap();
            assert_eq!((d.data, found), (h.data, alg));
            assert!(VolumeHeader::decrypt_alg(&raw, b"pw", alg, 1001).is_none());
        }
    }

    #[test]
    fn rejects_bad_sizes() {
        assert!(VolumeHeader::new_normal(1000, 512, &mut OsRng).is_err());
        assert!(VolumeHeader::new_normal(64 * 1024 * 1024, 300, &mut OsRng).is_err());
    }
}
