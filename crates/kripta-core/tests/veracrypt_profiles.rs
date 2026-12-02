//! Compatibilità dei profili Elevato/Massimo con VeraCrypt 1.26.31 reale (Linux): header creati
//! con `veracrypt --create` (cascate, PIM, keyfile), password "Prova-Kripta-2026-Lunga!",
//! container da 1 MiB. Il keyfile è `fixtures/vc_keyfile.bin` (64 byte casuali).

use kripta_core::cipher::Algorithm;
use kripta_core::profile::{apply_keyfiles, pim_iterations};
use kripta_core::vcheader::VolumeHeader;

const PW: &[u8] = b"Prova-Kripta-2026-Lunga!";
const KF: &[u8] = include_bytes!("fixtures/vc_keyfile.bin");
const HOST: u64 = 1024 * 1024;

fn check(primary: &[u8], backup: &[u8], alg: Algorithm, pim: u32, keyfile: bool) {
    let kfs: Vec<&[u8]> = if keyfile { vec![KF] } else { vec![] };
    let pw = apply_keyfiles(PW, &kfs);
    let it = pim_iterations(pim);
    for raw in [primary, backup] {
        let h = VolumeHeader::decrypt_alg(raw, &pw, alg, it).unwrap_or_else(|| panic!("{alg:?} PIM {pim} non decifrato"));
        assert_eq!(h.volume_size(), HOST - 262_144);
        assert_eq!(h.encrypted_area_start(), 131_072);
        let (_, found) = VolumeHeader::decrypt_any(raw, &pw, it).unwrap();
        assert_eq!(found, alg);
    }
    // Senza keyfile, con PIM diverso o con la password sbagliata non si apre.
    if keyfile {
        assert!(VolumeHeader::decrypt_alg(primary, PW, alg, it).is_none());
    }
    assert!(VolumeHeader::decrypt_alg(primary, &pw, alg, pim_iterations(pim + 1)).is_none());
    assert!(VolumeHeader::decrypt_alg(primary, &apply_keyfiles(b"Altra-Password-2026-Lunga", &kfs), alg, it).is_none());
}

macro_rules! fx {
    ($n:literal) => {
        (include_bytes!(concat!("fixtures/vc_", $n, ".hdr")).as_slice(), include_bytes!(concat!("fixtures/vc_", $n, "_backup.hdr")).as_slice())
    };
}

#[test]
fn aes_twofish_serpent_pim5() {
    let (p, b) = fx!("ats_pim5");
    check(p, b, Algorithm::AesTwofishSerpent, 5, false);
}
#[test]
fn serpent_twofish_aes_pim5() {
    let (p, b) = fx!("sta_pim5");
    check(p, b, Algorithm::SerpentTwofishAes, 5, false);
}
#[test]
fn twofish_serpent_pim5() {
    let (p, b) = fx!("ts_pim5");
    check(p, b, Algorithm::TwofishSerpent, 5, false);
}
#[test]
fn aes_keyfile_pim7() {
    let (p, b) = fx!("aes_kf_pim7");
    check(p, b, Algorithm::Aes, 7, true);
}
#[test]
fn massimo_like_pim1000_keyfile() {
    let (p, b) = fx!("ats_kf_pim1000");
    check(p, b, Algorithm::AesTwofishSerpent, 1000, true);
}
