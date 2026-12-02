//! Compatibilità con header reali creati da VeraCrypt.
//!
//! Fixture: primi 512 byte (header principale) e header di backup di un
//! container VeraCrypt AES + SHA-512 da 299 008 byte, password "hashcat"
//! (file di esempio pubblico di hashcat, modalità 13721).

use kripta_core::vcheader::{VolumeHeader, VERACRYPT_SHA512_ITERATIONS};

const PRIMARY: &[u8] = include_bytes!("fixtures/vc_sha512_aes_primary.hdr");
const BACKUP: &[u8] = include_bytes!("fixtures/vc_sha512_aes_backup.hdr");
const HOST_SIZE: u64 = 299_008;

#[test]
fn decrypts_real_veracrypt_header() {
    let h = VolumeHeader::decrypt(PRIMARY, b"hashcat", VERACRYPT_SHA512_ITERATIONS)
        .expect("header VeraCrypt reale non decifrato");
    println!("{h:?} flags={}", h.flags());
    assert_eq!(h.header_version(), 5);
    assert_eq!(h.hidden_volume_size(), 0);
    assert_eq!(h.encrypted_area_start(), 131_072);
    assert_eq!(h.volume_size(), HOST_SIZE - 262_144);
    assert_eq!(h.encrypted_area_size(), HOST_SIZE - 262_144);
    assert_eq!(h.backup_header_offset(), HOST_SIZE - 131_072);
    assert_eq!(h.sector_size(), 512);
    assert!(VolumeHeader::decrypt(PRIMARY, b"wrong", VERACRYPT_SHA512_ITERATIONS).is_none());
}

#[test]
fn backup_header_has_same_content() {
    let p = VolumeHeader::decrypt(PRIMARY, b"hashcat", VERACRYPT_SHA512_ITERATIONS).unwrap();
    let b = VolumeHeader::decrypt(BACKUP, b"hashcat", VERACRYPT_SHA512_ITERATIONS).expect("backup non decifrato");
    assert_eq!(format!("{p:?}"), format!("{b:?}"));
}

#[test]
fn reencrypted_header_keeps_veracrypt_layout() {
    // Equivale a un "cambio password" VeraCrypt: stesso contenuto, nuovo salt e chiave.
    let h = VolumeHeader::decrypt(PRIMARY, b"hashcat", VERACRYPT_SHA512_ITERATIONS).unwrap();
    let raw = h.encrypt(b"Nuova-Password-2026", VERACRYPT_SHA512_ITERATIONS, &mut rand::rngs::OsRng);
    let again = VolumeHeader::decrypt(&raw, b"Nuova-Password-2026", VERACRYPT_SHA512_ITERATIONS).unwrap();
    assert_eq!(format!("{h:?}"), format!("{again:?}"));
}

#[test]
fn new_header_matches_veracrypt_fields() {
    // Un header generato da Kripta deve avere gli stessi campi che VeraCrypt
    // scrive per un volume di pari dimensione.
    let real = VolumeHeader::decrypt(PRIMARY, b"hashcat", VERACRYPT_SHA512_ITERATIONS).unwrap();
    let ours = VolumeHeader::new_normal(HOST_SIZE, 512, &mut rand::rngs::OsRng).unwrap();
    assert_eq!(format!("{real:?}"), format!("{ours:?}"));
    assert_eq!(real.flags(), ours.flags());
    println!("versione minima richiesta: reale={:#06x} kripta={:#06x}", real.required_program_version(), ours.required_program_version());
    // Tutti i campi descrittivi coincidono byte per byte, tranne il CRC delle chiavi (offset 8..12).
    let (r, o) = (real.descriptor_bytes(), ours.descriptor_bytes());
    assert_eq!(r[..8], o[..8]);
    assert_eq!(r[12..], o[12..]);
}
