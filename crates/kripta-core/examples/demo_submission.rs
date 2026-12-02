//! Genera una richiesta di deposito di prova (per collaudo del server).
//! Uso: cargo run -p kripta-core --example demo_submission -- <chiave_pubblica_base64>
use kripta_core::escrow::*;
use kripta_core::RecoveryKey;

fn main() {
    let pk = std::env::args().nth(1).expect("chiave pubblica richiesta");
    let pk = parse_public_key(&pk).expect("chiave pubblica non valida");
    let id = uuid::Uuid::new_v4();
    let key = RecoveryKey::generate(&mut rand::rngs::OsRng);
    eprintln!("chiave di ripristino generata: {}", key.formatted());
    let secret = EscrowSecret { version: 1, volume_id: id, recovery_key: key.formatted(), created_unix: 1_700_000_000 };
    let sub = EscrowSubmission {
        metadata: EscrowMetadata {
            volume_id: id,
            created_unix: 1_700_000_000,
            hostname: "PC-COLLAUDO".into(),
            username: "mario.rossi".into(),
            os: "macOS".into(),
            device_label: "SanDisk Ultra".into(),
            device_model: "SanDisk Ultra".into(),
            device_serial: "4C530001".into(),
            device_size: 32_000_000_000,
            app_version: "1.0.0".into(),
        },
        sealed: seal(&secret, &pk).unwrap(),
    };
    println!("{}", serde_json::to_string(&sub).unwrap());
}
