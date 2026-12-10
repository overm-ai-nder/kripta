//! Nucleo crittografico di Kripta, condiviso tra applicazione desktop e server Help Desk.

pub mod cipher;
pub mod escrow;
pub mod fidoblock;
pub mod orgblock;
pub mod identity;
pub mod policy;
pub mod profile;
pub mod provision;
pub mod ptable;
pub mod recovery;
pub mod shamir;
pub mod update;
pub mod slot;
pub mod vcheader;

pub use recovery::RecoveryKey;
pub use slot::Slot;
pub use vcheader::VolumeHeader;

/// Regole password comuni (ASCII stampabile per la compatibilità VeraCrypt su
/// Windows/macOS/Linux; lunghezza massima VeraCrypt 128 byte).
pub const PASSWORD_MIN_LEN: usize = 12;
pub const PASSWORD_MAX_LEN: usize = 128;

pub fn validate_password(p: &str) -> Result<(), &'static str> {
    if p.len() < PASSWORD_MIN_LEN {
        return Err("⟦err.pw_short⟧");
    }
    if p.len() > PASSWORD_MAX_LEN {
        return Err("⟦err.pw_long⟧");
    }
    if !p.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err("⟦err.pw_ascii⟧");
    }
    let classes = [
        p.bytes().any(|b| b.is_ascii_lowercase()),
        p.bytes().any(|b| b.is_ascii_uppercase()),
        p.bytes().any(|b| b.is_ascii_digit()),
        p.bytes().any(|b| !b.is_ascii_alphanumeric()),
    ];
    if classes.iter().filter(|&&c| c).count() < 3 {
        return Err("⟦err.pw_classes⟧");
    }
    Ok(())
}

/// Esito completo del processo "crea slot di ripristino" a partire dal header del volume.
pub struct RecoveryMaterial {
    pub key: RecoveryKey,
    pub slot: Slot,
}

/// Genera una nuova chiave di ripristino e lo slot che la protegge.
pub fn make_recovery_material(
    header: &VolumeHeader,
    volume_id: uuid::Uuid,
    created_unix: u64,
    profile: profile::Profile,
    params: profile::Params,
) -> RecoveryMaterial {
    let mut rng = rand::rngs::OsRng;
    let key = RecoveryKey::generate(&mut rng);
    let recovery_header = header.encrypt(key.as_secret_bytes(), slot::RECOVERY_ITERATIONS, &mut rng);
    RecoveryMaterial {
        slot: Slot { volume_id, created_unix, recovery_iterations: slot::RECOVERY_ITERATIONS, recovery_header, params, profile },
        key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_rules() {
        assert!(validate_password("corta").is_err());
        assert!(validate_password("tuttominuscolo").is_err());
        assert!(validate_password("Password-Sicura-1").is_ok());
        assert!(validate_password("Pàssword-Sicura-1").is_err());
    }

    #[test]
    fn recovery_flow() {
        let h = VolumeHeader::new_normal(16 * 1024 * 1024, 512, &mut rand::rngs::OsRng).unwrap();
        let id = uuid::Uuid::new_v4();
        let p = profile::Profile::Massimo;
        let m = make_recovery_material(&h, id, 1, p, p.params());
        let parsed = Slot::parse(&m.slot.to_bytes()).unwrap();
        assert_eq!(parsed.volume_id, id);
        assert_eq!((parsed.profile, parsed.params), (p, p.params()));
        // Slot creato prima della fase 4 (byte 36..44 a zero): profilo Standard.
        let mut old = m.slot.to_bytes();
        old[36..44].fill(0);
        let o = Slot::parse(&old).unwrap();
        assert_eq!((o.profile, o.params), (profile::Profile::Standard, profile::Params::STANDARD));
        let key = RecoveryKey::parse(&m.key.formatted()).unwrap();
        let rec = parsed.open_with_recovery_key(&key).unwrap();
        assert_eq!(rec.volume_size(), h.volume_size());
    }
}
