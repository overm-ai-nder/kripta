# Kripta

Applicazione desktop multi-piattaforma (Windows, macOS, Linux) per cifrare in modo guidato chiavette USB e
partizioni, con archiviazione centralizzata delle chiavi di ripristino consultabili solo dall'Help Desk.

* **Motore:** formato VeraCrypt (AES-256-XTS, SHA-512, exFAT): una chiavetta cifrata su un sistema si apre sugli altri.
* **Profili di cifratura (2.0):** Standard (AES), Elevato (cascata AES-Twofish-Serpent, PIM 1000), Massimo (cascata, PIM 2000,
  keyfile); scelti nell'app o imposti dal server. Sblocco automatico delle unità aziendali (online, con cache offline) e scrittura
  consentita solo sulle unità aziendali. Segreti della postazione in file solo root (macOS) / DPAPI / systemd-creds.
* **Chiavette di sicurezza (2.1):** chiavette FIDO2 di qualsiasi marca (YubiKey, Feitian, Token2, Nitrokey, SoloKeys, Google
  Titan…) con `hmac-secret` e PIN o impronta aprono le unità in alternativa alla password (fino a 4 per unità); chiave di
  ripristino anche come QR code. Sul Mac i dischi Time Machine sono riconosciuti e ignorati (criterio aziendale configurabile).
* **Disinstallazione completa e server mobile (2.2):** la disinstallazione (app, NSIS, deb/rpm) cancella ogni configurazione
  della postazione, bloccandosi se restano keyfile mai salvati o chiavi di ripristino non consegnate e chiedendo conferma esplicita
  per i dati del server; pacchetto solo server `kripta-server_<versione>_arm64.deb` per Raspberry Pi (configurazione dal browser
  con codice monouso) e migrazione completa da un server all'altro (`migrate-from`, il vecchio si svuota dopo la verifica).
* **Framework:** Tauri 2 (backend Rust, interfaccia HTML/CSS/JS con lo standard grafico di `Grafica/brand/`).
* **Partizioni:** procedura guidata per suddividere chiavette e dischi esterni (diskpart / diskutil / sfdisk + mkfs).
* **App unica (2.0):** lo stesso pacchetto è **Server**, **Client personale** o **Client aziendale**, scelto al primo avvio o con `kripta setup`.
* **Server:** `kripta-escrow` (Rust, SQLite, TLS integrato) incorporato nell'app: portale Help Desk, gestione grafica di token,
  postazioni e porta, registro di audit. Tutti i sistemi parlano con tutti (server Windows/macOS/Linux, client di qualsiasi sistema).
* **Archivio e backup (2.0):** SQLite integrato, PostgreSQL o SQL Server del cliente; backup giornalieri sigillati con verifica,
  rotazione 7/4/12 e avvisi email verso cartella, S3 o SFTP; custodia della chiave privata del server in quote (Shamir) stampabili.
* **Protezione USB (2.0):** blocco dell'esecuzione automatica e dei dispositivi BadUSB, controllo antivirus rapido all'inserimento
  e dopo lo sblocco (Defender / ClamAV + euristiche); criteri firmati dal server per le postazioni aziendali, scelti dall'utente per l'uso personale.
* **Canale unico (2.0):** una sola porta TLS; certificato del server verificato per impronta; ogni postazione registrata con un
  token e riconosciuta dal proprio certificato (mTLS), revocabile dalla console.
* **Installazione autonoma (1.1):** configurazione aziendale importata da file firmato, VeraCrypt incluso nel pacchetto,
  installato e aggiornato da Kripta con verifica della firma ufficiale.
* **Sempre attivo (1.2):** avvio automatico all'accesso, icona nella barra dei menu / area di notifica, rilevamento continuo delle unità.
* **Lingue:** italiano, inglese, francese, spagnolo, tedesco, russo, arabo, cinese, giapponese; nuove lingue come file XML
  caricati dalle Impostazioni.

Analisi e scelte progettuali: [docs/ARCHITETTURA.md](docs/ARCHITETTURA.md) · Procedure di supporto: [docs/HELPDESK.md](docs/HELPDESK.md)

## Struttura
```
crates/kripta-core     formato header VeraCrypt, slot di ripristino, sigillatura (+ test di compatibilità)
crates/kripta-escrow   server (libreria + binario): TLS, registrazione postazioni, portale Help Desk e amministrazione (portal/)
app/src-tauri          app desktop: dispositivi, I/O raw, VeraCrypt, partizioni, helper privilegiato, comandi
app/ui                 interfaccia (cifratura, partizioni, sblocco, recupero, impostazioni) e asset di Grafica/brand/
app/ui/lang            file di lingua XML (uno per lingua)
docs/manuale           manuali in 9 lingue (src/ → HTML e pdf/), schermate per lingua (img/<lingua>/), lingue XML (lang/)
site                   sito multilingue con i download (build.py → site/out/) e server con contatori (serve.py)
scripts                fetch-veracrypt.py: installer VeraCrypt/FUSE-T da includere nel pacchetto
tools/screenshots      schermate dell'interfaccia in tutte le lingue (Chrome headless)
Grafica/brand/         standard grafico: emblema, wordmark, banner, icona app (vedi README della cartella)
docs/manuale/          manuale utente (HTML → PDF con Chrome headless)
deploy/                configurazioni d'esempio, servizi systemd/launchd, reverse proxy
```

## Build
Prerequisiti: Rust stabile, Node (solo per la CLI di Tauri), su Linux `libwebkit2gtk-4.1-dev` e dipendenze Tauri.
```bash
cargo test -p kripta-core --release          # test crittografici e di compatibilità VeraCrypt
cargo test -p kripta --release engine        # ciclo completo su file (o KRIPTA_TEST_DEVICE=/dev/diskN)
cargo build --release -p kripta-escrow       # server autonomo (nell'app è incorporato come `kripta server …`)
sh scripts/make-server-deb.sh                # pacchetto solo server per Raspberry Pi / Linux arm64 (Docker arm64)
cargo test -p kripta --bin kripta escrow_client   # client ↔ server end-to-end (TLS, registrazione mTLS, deposito, revoca)
python3 scripts/fetch-veracrypt.py           # installer VeraCrypt (+ FUSE-T) inclusi nel pacchetto
cd app/src-tauri && npx @tauri-apps/cli@2 build   # pacchetti: .exe, .dmg/.app, .deb/.rpm/.AppImage
# Windows da macOS: usare scripts/cargo-xwin-clean.sh come runner (toglie i percorsi locali anche dal codice C)
cd app/src-tauri && npx @tauri-apps/cli@2 build --runner "$PWD/../../scripts/cargo-xwin-clean.sh" --target x86_64-pc-windows-msvc
cargo audit                                  # dipendenze; avvisi esaminati e non sfruttabili in .cargo/audit.toml
python3 tools/screenshots/make.py            # schermate in tutte le lingue
python3 tools/screenshots/portal.py          # schermate della console del server (+ controllo errori JavaScript)
python3 docs/manuale/build.py                # manuali HTML + PDF (anche in dist/manuale)
python3 site/build.py                        # sito in site/out/ (aprire site/out/index.html)
python3 site/serve.py                        # sito su http://127.0.0.1:8080 con contatori di download
```

## Distribuzione (IT)
Procedura completa: [docs/HELPDESK.md](docs/HELPDESK.md).
1. **Server:** installare Kripta e scegliere *Server* al primo avvio, oppure `sudo kripta setup --role server --host <nome> --port 443`
   (anche su server senza interfaccia grafica: stesso pacchetto). Raspberry Pi: `kripta-server_<versione>_arm64.deb`, poi
   configurazione dal browser (`https://<raspberry>/`, codice in `/etc/kripta/server/setup-code`), anche importando un server esistente. Chiavi, certificato TLS, database, amministratore e servizio
   di sistema vengono creati automaticamente; nessun reverse proxy necessario.
2. **File di configurazione:** console `https://<server>:<porta>/` › *Token e configurazioni* › *Nuovo token* → `.kripta-config` firmato.
3. **Postazioni:** installer con il file accanto (Windows `.exe`, macOS `.pkg` da `scripts/make-macos-pkg.sh`) o
   `/CONFIG=` per Windows silenzioso; Linux `sudo kripta setup --role client --mode enterprise --config <file>`. Il file viene
   cancellato dopo l'importazione e la postazione si registra presso il server. Uso personale: nessun file, scelta al primo avvio.
3. **Avvio automatico (1.2):** Kripta si avvia all'accesso e resta in ascolto nella barra dei menu (macOS) o nell'area di
   notifica (Windows, Linux). Si registra da solo a ogni avvio (`app/src-tauri/src/autostart.rs`): LaunchAgent utente su macOS,
   attività pianificata «all'accesso» con privilegi massimi su Windows (creata anche dall'installer NSIS,
   `app/src-tauri/installer/windows-hooks.nsh`), `/etc/xdg/autostart/kripta.desktop` dai pacchetti .deb/.rpm su Linux.
   Disattivabile da Impostazioni › Avvio automatico.
4. Facoltativo: helper privilegiato senza richiesta password (`deploy/macos/com.kripta.helper.plist`, `deploy/linux/kripta-helper.service`).
5. **Sito con contatori di download:** `python3 site/serve.py` (servizio: `deploy/site/kripta-site.service`); i download in
   `/download/` sono contati lato server e mostrati sulle pagine (API `GET /api/downloads`). Modulo contatti:
   `POST /api/contact`, inoltro via Resend (`RESEND_API_KEY` nell'ambiente). Piè di pagina, banner cookie e pagine
   Privacy / Cookie / Note legali vengono da `site/site_legal.py` e `site/contact_form.py`, gli stessi moduli degli altri siti bytenooks.

### Aggiornamenti automatici
`site/build.py` scrive `update/kripta.json` (versione, note, dimensione e SHA-256 dei pacchetti) e lo firma con
`kripta-escrow release-sign --key ~/.kripta-release/release.key` (chiave privata dei rilasci, **mai** nel repository; la
chiave pubblica è in `crates/kripta-core/src/update.rs`). Senza la chiave l'elenco non viene pubblicato. Le copie installate
controllano l'elenco ogni giorno (`crates/kripta-escrow/src/update.rs`, `app/src-tauri/src/appupdate.rs`).

### Sito pubblico (Cloudflare Pages)
`https://kripta.bytenooks.com` (progetto Pages `kripta`, anche `kripta.pages.dev`). Pubblicare: `sh site/cloudflare/deploy-cf.sh`
(rigenera il sito, carica su R2 `kripta-downloads` i file oltre 25 MiB, pubblica pagine e Functions).
Functions in `site/cloudflare/functions/`: `/download/*` conta i download (D1 `bytenooks-stats`, `app='kripta'`, solo browser) e
serve i file, `/api/downloads` dà i contatori, `/api/contact` invia via Resend (secret `RESEND_API_KEY`).
Contatori: `npx wrangler d1 execute bytenooks-stats --remote --command "SELECT * FROM downloads WHERE app='kripta'"`.
Scheda sulla homepage: `bytenooks.com/bytenooks-chat-e-file/sito/index.html` (logo `img/kripta.png`).

### Prova locale (sviluppo, con il server autonomo compilato dai sorgenti)
```bash
KRIPTA_ESCROW_PASSWORD='Password-Admin-1' kripta-escrow init --host 127.0.0.1 --port 18443 --org Prova --dir ./srv-test
kripta-escrow --config ./srv-test/kripta-escrow.toml serve       # console: https://127.0.0.1:18443/
# configurazioni 1.x (token statico, HTTP dietro proxy):
kripta-escrow keygen; kripta-escrow token            # creare la configurazione con listen 127.0.0.1:18080, secure_cookies=false
cargo run -p kripta-core --example demo_submission -- <chiave_pubblica> > sub.json
curl -X POST http://127.0.0.1:18080/api/v1/escrow -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' -d @sub.json
KRIPTA_CONFIG=client.toml cargo run -p kripta     # solo build di sviluppo; client.toml con allow_insecure_http = true
```

## Criteri di accettazione
| # | Criterio | Implementazione |
|---|---|---|
| 1 | Cifratura guidata | Wizard in 4 passi: unità → password (regole e robustezza) → conferma con avviso di cancellazione e cancellazione sicura completa facoltativa → avanzamento per fasi con velocità/tempo residuo; la cancellazione sicura si può interrompere (prosegui con la cifratura o annulla) |
| 2 | Protezione dei dati | Volume VeraCrypt AES-256; all'inserimento Kripta (in area di notifica) mostra la richiesta di password, verifica e monta; “Blocca” smonta |
| 3 | Integrazione Help Desk | Chiave generata e sigillata nell'helper, inviata subito; coda persistente con nuovi tentativi; la cifratura non parte se il server non è raggiungibile |
| 4 | Interoperabilità | Formato VeraCrypt standard + exFAT, apribile anche con VeraCrypt su qualunque OS; header verificato contro un volume VeraCrypt reale |
| 5 | Conformità UI | Solo emblema, wordmark e banner del brand (`Grafica/brand/`); icona app = emblema; palette del brand |
| 6 | Partizioni guidate | Modelli rapidi, dimensioni con cursore, file system per OS, opzione “da cifrare” che avvia subito la cifratura |
| 7 | App unica (2.0) | Primo avvio: Server / Client personale / Client aziendale; `kripta setup` per installer e Help Desk |
| 9 | Archivio e backup (2.0) | Tre motori di archivio, backup sigillati e verificati, migrazione tra motori, custodia della chiave in quote |
| 10 | Protezione USB (2.0) | Criteri firmati dal server e bloccati in azienda; autorun, BadUSB, controllo antivirus con avviso, espulsione e segnalazione |
| 11 | Profili e sblocco automatico (2.0) | Header Elevato/Massimo compatibili con VeraCrypt reale; unità aziendali aperte senza password solo su postazioni registrate; sola lettura per le unità non aziendali |
| 8 | Canale unico (2.0) | Una porta TLS, pinning del certificato, mTLS per postazione, token e postazioni revocabili da console, cambio porta con transizione |

## Licenza

Il codice sorgente è pubblicato per permettere a chiunque di verificarlo, ma **non è open source**:
è distribuito con la [PolyForm Strict License 1.0.0](LICENSE), che consente di leggerlo, compilarlo
e usarlo per scopi non commerciali, ma non di modificarlo né di ridistribuirlo.

Le versioni ufficiali scaricate da https://kripta.bytenooks.com (app e Server Kripta) sono invece
gratuite per qualsiasi uso, anche professionale o commerciale, e si possono ridistribuire solo senza
modifiche: vedi [LICENSE-BINARIES.md](LICENSE-BINARIES.md). Le impronte SHA-256 di tutti i file sono in
https://kripta.bytenooks.com/download/kripta/SHA256SUMS.txt. Gli installer di VeraCrypt e FUSE-T inclusi
nei pacchetti restano soggetti alle rispettive licenze.

---

The source code is published so that anyone can verify it, but it is **not open source**: it is
licensed under the [PolyForm Strict License 1.0.0](LICENSE) (read, build and use for noncommercial
purposes; no modifications or redistribution). The official builds are free for any use, including
commercial use — see [LICENSE-BINARIES.md](LICENSE-BINARIES.md).
