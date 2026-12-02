//! Identità TLS di Kripta: certificati autofirmati per il server e per ogni PC registrato.
//!
//! * **Server:** certificato autofirmato (ECDSA P-256) generato alla configurazione. I client non
//!   usano una CA: confrontano l'impronta SHA-256 del certificato con quella del file di
//!   configurazione (*certificate pinning*). Un'impronta diversa = connessione rifiutata.
//! * **PC (client):** ogni postazione genera la propria coppia di chiavi e un certificato
//!   autofirmato; il server lo associa alla postazione alla registrazione (token) e da quel momento
//!   la riconosce dal certificato presentato nell'handshake TLS (mTLS). Revocare la postazione nel
//!   portale = il certificato non viene più accettato.

use sha2::{Digest, Sha256};

pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
    /// Impronta SHA-256 del certificato (DER), in esadecimale maiuscolo separato da ':'.
    pub fingerprint: String,
}

/// Impronta SHA-256 di un certificato DER nel formato `AB:CD:…` (32 byte).
pub fn fingerprint_der(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Normalizza un'impronta scritta dall'utente (maiuscole/minuscole, con o senza ':' o spazi).
pub fn normalize_fingerprint(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
    if hex.len() != 64 || s.chars().any(|c| !(c.is_ascii_hexdigit() || c == ':' || c == ' ')) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":"))
}

/// Impronta del primo certificato contenuto in un PEM.
pub fn fingerprint_pem(pem: &str) -> Option<String> {
    let p = pem::parse_many(pem).ok()?.into_iter().find(|p| p.tag() == "CERTIFICATE")?;
    Some(fingerprint_der(p.contents()))
}

fn year_from_now(years: i32) -> i32 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    1970 + (now / 31_556_952) as i32 + years
}

fn generate(common_name: &str, names: &[String], years: i32) -> Result<Identity, rcgen::Error> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(names.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, common_name);
    params.distinguished_name.push(rcgen::DnType::OrganizationName, "Kripta");
    params.not_before = rcgen::date_time_ymd(year_from_now(-1), 1, 1);
    params.not_after = rcgen::date_time_ymd(year_from_now(years), 1, 1);
    let cert = params.self_signed(&key)?;
    Ok(Identity { fingerprint: fingerprint_der(cert.der()), cert_pem: cert.pem(), key_pem: key.serialize_pem() })
}

/// Certificato del server Kripta, valido per i nomi/indirizzi indicati (più `localhost`).
pub fn generate_server(names: &[String]) -> Result<Identity, rcgen::Error> {
    let mut all: Vec<String> = names.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    for extra in ["localhost", "127.0.0.1"] {
        if !all.iter().any(|n| n == extra) {
            all.push(extra.into());
        }
    }
    generate("Kripta Server", &all, 15)
}

/// Certificato di una postazione client (identità per la mutua autenticazione TLS).
pub fn generate_device(device_id: &uuid::Uuid) -> Result<Identity, rcgen::Error> {
    generate(&format!("kripta-device-{device_id}"), &[format!("{}.device.kripta", device_id.simple())], 30)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn server_and_device_certs() {
        let s = generate_server(&["kripta.acme.local".into(), "10.0.0.5".into()]).unwrap();
        assert!(s.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(s.key_pem.contains("PRIVATE KEY"));
        assert_eq!(fingerprint_pem(&s.cert_pem).unwrap(), s.fingerprint);
        assert_eq!(s.fingerprint.len(), 95);
        let d = generate_device(&uuid::Uuid::new_v4()).unwrap();
        assert_ne!(d.fingerprint, s.fingerprint);
        assert_eq!(normalize_fingerprint(&s.fingerprint.to_lowercase().replace(':', "")).unwrap(), s.fingerprint);
        assert!(normalize_fingerprint("zz").is_none());
    }
}
