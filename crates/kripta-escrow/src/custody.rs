//! Custodia della chiave privata del server (`private.key`): senza di essa le chiavi di ripristino
//! archiviate e i backup non sono leggibili, quindi va conservata fuori dal server.
//!
//! * **Copia unica** (1 su 1): un foglio con la chiave in chiaro e il QR, da tenere in cassaforte.
//! * **Suddivisa** (es. 2 su 3): `n` fogli, ciascuno inutile da solo; ne servono `k` qualsiasi.
//!
//! L'esportazione è consentita solo dalla console aperta sul server stesso (connessione locale),
//! a un amministratore che reinserisce la password, ed è registrata nel registro di audit.
//! Ricostruzione: `kripta server key restore --share "…" --share "…"`.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kripta_core::shamir::{self, Share};
use serde::Serialize;
use std::path::Path;
use zeroize::Zeroize;

#[derive(Serialize)]
pub struct Sheet {
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub key_id: String,
    /// Testo completo della quota (quello codificato nel QR).
    pub code: String,
    /// Dati a gruppi di 4 caratteri, per la trascrizione a mano.
    pub grouped: String,
    pub checksum: String,
    /// Matrice del QR (righe di moduli: true = scuro).
    pub qr: Vec<Vec<bool>>,
}

#[derive(Serialize)]
pub struct Custody {
    pub organization: String,
    pub created: String,
    pub key_id: String,
    pub public_key: String,
    pub threshold: u8,
    pub total: u8,
    pub sheets: Vec<Sheet>,
}

fn qr_matrix(text: &str) -> Result<Vec<Vec<bool>>> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).context("QR")?;
    let w = code.width();
    let colors = code.to_colors();
    Ok(colors.chunks(w).map(|row| row.iter().map(|c| *c == qrcode::Color::Dark).collect()).collect())
}

/// Prepara i fogli di custodia per la chiave privata in `private_key_file`.
pub fn sheets(private_key_file: &Path, organization: &str, threshold: u8, total: u8) -> Result<Custody> {
    let mut b64 = std::fs::read_to_string(private_key_file).with_context(|| format!("lettura {}", private_key_file.display()))?;
    let sk = kripta_core::escrow::parse_secret_key(&b64)?;
    b64.zeroize();
    let pk = sk.public_key();
    let key_id = shamir::key_id(pk.as_bytes());
    let mut secret = sk.to_bytes().to_vec();
    let shares = shamir::split(&secret, threshold, total, &key_id).map_err(|e| anyhow::anyhow!("{e}"))?;
    secret.zeroize();
    let mut out = vec![];
    for s in shares {
        let code = s.encode();
        out.push(Sheet {
            index: s.index,
            threshold: s.threshold,
            total: s.total,
            key_id: s.key_id.clone(),
            grouped: s.grouped_data(),
            checksum: code.rsplit('-').next().unwrap_or("").to_string(),
            qr: qr_matrix(&code)?,
            code,
        });
    }
    Ok(Custody {
        organization: organization.to_string(),
        created: crate::fmt_date(crate::db::now()),
        key_id,
        public_key: B64.encode(pk.as_bytes()),
        threshold,
        total,
        sheets: out,
    })
}

/// Ricostruisce la chiave privata dalle quote e la verifica (impronta della chiave pubblica).
/// Restituisce (chiave privata base64, chiave pubblica base64).
pub fn restore(share_texts: &[String]) -> Result<(String, String)> {
    let shares: Vec<Share> = share_texts
        .iter()
        .map(|t| Share::parse(t).map_err(|e| anyhow::anyhow!("quota non valida: {e}")))
        .collect::<Result<_>>()?;
    let mut secret = shamir::combine(&shares).map_err(|e| anyhow::anyhow!("{e}"))?;
    let arr: [u8; 32] = secret.as_slice().try_into().context("lunghezza della chiave errata")?;
    secret.zeroize();
    let sk = kripta_core::escrow::SecretKey::from(arr);
    let pk = sk.public_key();
    if shamir::key_id(pk.as_bytes()) != shares[0].key_id {
        bail!("la chiave ricostruita non corrisponde all'impronta delle quote");
    }
    Ok((B64.encode(sk.to_bytes()), B64.encode(pk.as_bytes())))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn qr_svg(m: &[Vec<bool>]) -> String {
    let n = m.len() + 8;
    let mut path = String::new();
    for (y, row) in m.iter().enumerate() {
        for (x, &d) in row.iter().enumerate() {
            if d {
                path.push_str(&format!("M{} {}h1v1h-1z", x + 4, y + 4));
            }
        }
    }
    format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {n} {n}\" width=\"220\" height=\"220\" shape-rendering=\"crispEdges\"><rect width=\"{n}\" height=\"{n}\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>")
}

/// Pagina HTML autonoma da stampare (un foglio per quota). Per i server senza interfaccia.
pub fn html(c: &Custody) -> String {
    let mut pages = String::new();
    for s in &c.sheets {
        let title = if c.total == 1 { "Copia della chiave privata del server".to_string() } else { format!("Quota {} di {}", s.index, s.total) };
        let rule = if c.total == 1 {
            "Questo foglio da solo permette di ricostruire la chiave. Conservarlo in cassaforte.".to_string()
        } else {
            format!("Servono {} quote qualsiasi su {} per ricostruire la chiave. Una quota da sola non rivela nulla.", s.threshold, s.total)
        };
        pages.push_str(&format!(
            "<section><h1>Kripta Server — {title}</h1><p class=meta>{org} · chiave {kid} · creata il {created}</p>\
             <div class=row><div>{qr}</div><div><p><b>{rule}</b></p><p>Custode: ______________________________</p>\
             <p>Data consegna: ______________ Firma: ______________________</p></div></div>\
             <h2>Dati (per la trascrizione a mano)</h2><pre>{grouped}</pre><p>Controllo: <b>{crc}</b> · indice {idx} · soglia {k}/{n}</p>\
             <h2>Testo completo</h2><pre class=code>{code}</pre>\
             <p class=small>Ricostruzione: <code>kripta server key restore --share \"…\" --share \"…\"</code> (oppure <code>kripta-escrow key restore</code>).\
             Conservare lontano dal server e dai backup.</p></section>",
            org = esc(&c.organization),
            kid = esc(&c.key_id),
            created = esc(&c.created),
            qr = qr_svg(&s.qr),
            grouped = esc(&s.grouped),
            crc = esc(&s.checksum),
            idx = s.index,
            k = s.threshold,
            n = s.total,
            code = esc(&s.code),
        ));
    }
    format!(
        "<!doctype html><html lang=it><meta charset=utf-8><title>Kripta — custodia della chiave</title><style>\
         body{{font:14px/1.5 system-ui,sans-serif;color:#111;margin:0}}section{{padding:28px 36px;page-break-after:always}}\
         h1{{font-size:20px;margin:0}}h2{{font-size:14px;margin:18px 0 4px}}.meta{{color:#555;margin:4px 0 16px}}\
         .row{{display:flex;gap:24px;align-items:flex-start}}pre{{font:15px/1.7 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;\
         word-break:break-all;border:1px solid #999;padding:10px;margin:0}}pre.code{{font-size:11px}}.small{{font-size:12px;color:#444}}\
         </style><body>{pages}</body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sheets_and_restore() {
        let dir = std::env::temp_dir().join(format!("kripta-custody-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let (sk, pk) = kripta_core::escrow::generate_keypair();
        let f = dir.join("private.key");
        std::fs::write(&f, &sk).unwrap();
        let c = sheets(&f, "ACME", 2, 3).unwrap();
        assert_eq!(c.sheets.len(), 3);
        assert!(c.sheets[0].qr.len() >= 21);
        let (rsk, rpk) = restore(&[c.sheets[2].code.clone(), c.sheets[0].code.clone()]).unwrap();
        assert_eq!(rsk, sk.trim());
        assert_eq!(rpk, pk);
        assert!(restore(&[c.sheets[1].code.clone()]).is_err());
        assert!(html(&c).contains("Quota 2 di 3"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
