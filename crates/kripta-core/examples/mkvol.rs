//! Crea un container VeraCrypt (solo header, area dati casuale) con i parametri di un profilo
//! Kripta, per la verifica con VeraCrypt reale: `mkvol FILE PROFILO PASSWORD [KEYFILE]`.
use kripta_core::profile::{apply_keyfiles, Profile};
use kripta_core::vcheader::{VolumeHeader, HEADER_GROUP_SIZE};
use rand::{rngs::OsRng, RngCore};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let profile = match a[2].as_str() { "standard" => Profile::Standard, "elevato" => Profile::Elevato, _ => Profile::Massimo };
    let p = profile.params();
    let kf = a.get(4).map(|k| std::fs::read(k).unwrap());
    let kfs: Vec<&[u8]> = kf.iter().map(|k| k.as_slice()).collect();
    let pw = apply_keyfiles(a[3].as_bytes(), &kfs);
    let size = 1024 * 1024u64;
    let mut img = vec![0u8; size as usize];
    OsRng.fill_bytes(&mut img);
    let h = VolumeHeader::new_normal(size, 512, &mut OsRng).unwrap();
    let primary = h.encrypt_alg(&pw, p.algorithm, p.iterations(), &mut OsRng);
    let backup = h.encrypt_alg(&pw, p.algorithm, p.iterations(), &mut OsRng);
    img[..512].copy_from_slice(&primary);
    let off = (size - HEADER_GROUP_SIZE) as usize;
    img[off..off + 512].copy_from_slice(&backup);
    std::fs::write(&a[1], img).unwrap();
    println!("{} {} PIM {} keyfile {}", a[1], p.algorithm.veracrypt_name(), p.pim, kf.is_some());
}
