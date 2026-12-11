# Kripta — Analisi tecnica e architettura

## 1. Scelta del motore di cifratura

| Criterio | Nativo per OS (BitLocker / APFS / LUKS) | **Unificato: VeraCrypt (scelto)** |
|---|---|---|
| Chiavetta cifrata su un OS leggibile sugli altri | ❌ BitLocker To Go: solo lettura/strumenti di terze parti su macOS/Linux. APFS cifrato: solo macOS. LUKS: solo Linux | ✅ Stesso formato su Windows, macOS, Linux |
| Chiave di ripristino nativa | BitLocker sì; LUKS sì (keyslot); APFS esterno no | Non nativa → **implementata da Kripta** (vedi §3) |
| Algoritmi | AES-XTS | AES-256-XTS, PBKDF2-HMAC-SHA512 (500 000 iterazioni) |
| Codice | 3 integrazioni diverse e tre esperienze diverse | Un solo formato, codice comune in Rust |
| Licenza / audit | Proprietario (BitLocker, APFS) | Open source, sottoposto ad audit indipendenti |

**Decisione:** approccio unificato basato sul **formato volume VeraCrypt** (AES + SHA-512, file system exFAT).
È l'unica opzione che soddisfa il criterio 4 (interoperabilità) senza compromessi, e il limite principale
(assenza di una chiave di ripristino) è stato risolto in modo compatibile.

Requisito sulle postazioni: VeraCrypt (su macOS anche macFUSE o la variante FUSE-T), incluso nel pacchetto di Kripta e installato
o aggiornato da Kripta stesso (§6). Kripta guida l'utente; VeraCrypt è il motore che monta i volumi.

## 2. Componenti

```
┌────────────────── Postazione utente ─────────────────┐      ┌──────── Server aziendale ────────┐
│ Kripta (Tauri: UI web + backend Rust)                │      │ kripta-escrow (Rust/axum+SQLite) │
│  ├─ Wizard, sblocco, recupero, cambio password       │      │  POST /api/v1/escrow  (client)   │
│  ├─ Watcher: rileva l'inserimento e chiede password  │ TLS  │  Portale Help Desk (login, audit)│
│  ├─ Client escrow + coda persistente  ───────────────┼─────►│  DB: chiavi SIGILLATE + audit    │
│  └─ Helper privilegiato (root/admin)                 │      │  Chiave privata X25519           │
│       ├─ I/O raw sul dispositivo                     │      └──────────────────────────────────┘
│       ├─ header VeraCrypt + slot di ripristino       │
│       └─ pilota VeraCrypt (create/mount/dismount)    │
└──────────────────────────────────────────────────────┘
crates/kripta-core: formato header, slot, chiave di ripristino, sigillatura (condiviso client/server)
```

### Privilegi
* **Windows:** l'eseguibile richiede l'elevazione (manifest `requireAdministrator`).
* **macOS / Linux:** l'interfaccia gira come utente. Le operazioni sul disco sono eseguite da un helper:
  1. servizio di sistema opzionale (`kripta --service`, launchd/systemd) → nessuna richiesta di password;
  2. in alternativa elevazione su richiesta (finestra di autorizzazione macOS / `pkexec`). L'helper si ricollega
     all'interfaccia tramite un socket in una cartella `0700` con token monouso.

## 3. Chiave di ripristino compatibile con VeraCrypt

Un volume VeraCrypt ha un'area header di 128 KiB: il header vero occupa i byte 0–511, il resto
(512–65535) è riservato e VeraCrypt non lo legge né lo riscrive. Kripta vi memorizza uno **slot** (offset 512, 1 KiB):

| offset | contenuto |
|---|---|
| 512 | magic `KRIPTA\0\x01`, ID volume (UUID), data, iterazioni |
| 1024 | **copia del header del volume cifrata con la chiave di ripristino** (stesso formato VeraCrypt, salt indipendente) |

* Chiave di ripristino: 48 cifre (8 gruppi da 6, ~159 bit), generata dall'helper privilegiato.
* L'helper la **sigilla** (crypto_box sealed box, X25519 + XSalsa20-Poly1305) con la chiave pubblica del server,
  letta dalla configurazione di sistema (non modificabile dall'utente). Il valore in chiaro non esce mai dall'helper:
  l'interfaccia, i file in coda, la rete e il database vedono solo il contenuto sigillato.
* **Recupero:** l'Help Desk comunica la chiave all'utente → Kripta apre la copia nello slot, scrive un nuovo header
  (principale e di backup) con la nuova password, poi **genera e deposita una nuova chiave** (quella comunicata è bruciata).
  Le chiavi master non cambiano: i dati restano intatti.
* Lo slot rende anche riconoscibile un'unità Kripta senza conoscerne la password.

### Verifiche di compatibilità eseguite
* Decifratura del header principale e di backup di un **container VeraCrypt reale** (fixture pubblica hashcat,
  AES + SHA-512): `crates/kripta-core/tests/veracrypt_compat.rs`.
* Un header generato da Kripta coincide **byte per byte** nei campi descrittivi con quello di VeraCrypt per un volume
  di pari dimensione (versione 5, versione minima 1.11, offset/dimensioni, settore 512, flag).
* Ciclo completo (riempimento casuale, header, slot, recupero, rotazione, cambio password) su file e su un vero
  dispositivo a blocchi (RAM disk macOS, `/dev/rdiskN`).

## 4. Processo di cifratura

1. Verifiche preliminari: configurazione, VeraCrypt presente, **server Help Desk raggiungibile** (altrimenti non si tocca il disco), password conforme.
2. Smontaggio dell'unità (`diskutil unmountDisk` / `umount` / blocco del volume su Windows).
3. Facoltativo (casella nel passo di conferma; proposta predefinita dal `full_wipe` della configurazione aziendale, disattivata nell'uso personale): riempimento con dati casuali ChaCha20 dell'intera unità, avanzamento con velocità e tempo residuo — equivale alla formattazione completa VeraCrypt ed elimina i vecchi dati in chiaro. Interrompibile: l'interfaccia invia sulla stessa connessione la riga `skip` (si prosegue come in modalità rapida) o `abort` (operazione annullata); se l'interfaccia si chiude durante la cancellazione l'operazione viene annullata. Senza cancellazione completa vengono riempite solo le aree header.
4. Creazione del volume:
   * Linux/macOS: `veracrypt --text --non-interactive --stdin --create … --encryption=AES --hash=SHA-512 --filesystem=exFAT --quick` (password su stdin, mai negli argomenti);
   * Windows: `VeraCrypt Format.exe` non supporta da riga di comando la creazione su partizione, quindi Kripta scrive header principale e di backup (formato verificato sopra), monta con `VeraCrypt.exe` e formatta in exFAT.
5. Verifica del header con la password, creazione dello slot di ripristino e verifica di rilettura.
6. Sigillatura e invio della chiave; la richiesta viene prima salvata in coda locale (solo contenuto sigillato) e rimossa dopo la conferma del server. Nuovi tentativi automatici ogni 10 minuti.

## 5. Sicurezza del server Escrow
* Client: **solo deposito** con token di registrazione (confronto a tempo costante sull'hash SHA-256); nessuna API di lettura.
* Il server verifica all'arrivo che il contenuto sigillato corrisponda all'ID volume dichiarato e sia una chiave valida.
* Help Desk: account personali (Argon2id), blocco dopo 5 tentativi, sessione con cookie `HttpOnly; SameSite=Strict; Secure`, header anti-CSRF, CSP restrittiva.
* Visualizzazione di una chiave: motivazione obbligatoria (e numero di ticket), registrata **prima** di restituire la chiave; senza audit nessuna chiave.
* Registro di audit append-only (trigger SQLite), consultabile dal ruolo amministratore.

## 6. Installazione autonoma (versione 1.1)

### Configurazione firmata (`.kripta-config`)
* Il server genera una chiave Ed25519 (`kripta-escrow keygen-sign`) e firma la configurazione client (`sign-config`). Il pacchetto JSON
  contiene `format`, `issued_unix`, `organization`, `config` (TOML), `signer`, `signature`; la firma copre i primi quattro campi con lunghezze esplicite
  (`crates/kripta-core/src/provision.rs`).
* L'utente importa il file dalle Impostazioni. Il processo **privilegiato** ripete tutte le verifiche (`config::install_package`) e scrive
  `kripta.toml`, `provisioning.pub` e una copia del pacchetto nella cartella di sistema, scrivibile solo dagli amministratori.
  `kripta.toml` e `kripta-config.json` contengono il token di registrazione: sono leggibili solo dal servizio
  privilegiato (0600 / ACL SYSTEM+Administrators). L'interfaccia, eseguita come utente, legge
  `kripta.public.toml` (token sostituito da `-`) e `kripta-config.info.json` (organizzazione, data, impronta),
  rigenerati dal servizio all'avvio, a ogni esecuzione elevata e dopo l'importazione (anche per file copiati a mano dall'IT).
* Fiducia nel firmatario: chiavi incorporate nella build (`KRIPTA_PROVISIONING_KEYS`) se presenti; altrimenti fiducia al primo uso con
  conferma dell'impronta da parte dell'utente, e da quel momento solo la stessa chiave. Un pacchetto più vecchio dell'installato viene rifiutato;
  una configurazione distribuita manualmente dall'IT (senza `provisioning.pub`) non è sostituibile.

### VeraCrypt incluso e aggiornato
* `scripts/fetch-veracrypt.py` scarica gli installer ufficiali (MSI Windows x64/ARM64, DMG macOS FUSE-T e macFUSE, pacchetti per le distribuzioni
  Linux più diffuse), la lista `sha256sum.txt` con la firma OpenPGP e, per macOS, FUSE-T (firma Developer ID verificata con `pkgutil`).
  I file `tauri.<os>.conf.json` li includono nel pacchetto come risorsa `veracrypt/`.
* A ogni avvio e poi ogni 24 ore Kripta interroga l'API "latest release" di VeraCrypt (o un mirror, `veracrypt_release_api`) e confronta
  la versione con quella installata (Info.plist su macOS, `--version` su Linux, versione del file su Windows).
* Installazione (`vcsetup.rs`): il processo privilegiato copia l'installer in una cartella privata (0700), verifica la firma OpenPGP della lista
  con la chiave IDRIX incorporata (impronta `5069A233D55A0EEB174A5FC3821ACD02680D16DE`, controllata a runtime) e l'hash del file, poi esegue
  `msiexec /qn ACCEPTLICENSE=YES`, `installer -pkg` (dopo `hdiutil attach`) o `apt-get`/`dnf`/`zypper`. Il processo non si fida di percorsi
  o hash ricevuti dall'interfaccia: con il servizio senza password questo impedisce di usare Kripta per installare software arbitrario come root.
* L'aggiornamento è rifiutato se ci sono volumi sbloccati; su Windows il codice 3010 segnala il riavvio necessario.

### Lingue
* File XML (`app/ui/lang/<codice>.xml`, elemento `<kripta-language>` con `<string id>`), caricati dall'interfaccia con fallback lingua → inglese → italiano.
* Lingue caricate dall'utente: validate dal backend (`languages.rs`: codice, `dir`, solo testo semplice, max 512 KB) e salvate nella cartella dati.
  I testi vengono sempre inseriti con `textContent` (mai HTML): un file di lingua non può eseguire codice.
* Il backend e il processo privilegiato producono marcatori `⟦chiave|argomenti⟧` tradotti dall'interfaccia; menu dell'icona e richiesta di
  autorizzazione di macOS ricevono i testi tradotti tramite `set_ui_strings`. Lingue RTL (arabo): `dir="rtl"` e isolamento LTR di percorsi e dimensioni.
* Schermate di manuali e sito: `tools/screenshots/make.py` (interfaccia reale con backend simulato in Chrome headless).

## 7. Chiavetta cifrata su un computer senza Kripta (valutazione)
| Scenario | Popup della password? | Note |
|---|---|---|
| Kripta installato e configurato | Sì | Comportamento standard. |
| Kripta installato **senza** configurazione aziendale | **Sì** | Il watcher e lo sblocco non richiedono la configurazione; se manca VeraCrypt l'avviso propone "Installa ora" con gli installer inclusi. Non sono possibili cifratura né recupero. |
| Solo VeraCrypt | No (montaggio manuale) | Formato standard: "Seleziona dispositivo" → "Monta". |
| Né Kripta né VeraCrypt | **No** | Nessun sistema operativo moderno esegue programmi da una chiavetta all'inserimento (AutoRun per USB disattivato da Windows 7; mai previsto su macOS/Linux). Windows propone anzi di formattare l'unità non riconosciuta. |

Conclusioni:
* **Un popup automatico su un computer "vergine" non è realizzabile**, per scelta di sicurezza dei sistemi operativi. Inoltre l'apertura di un
  volume richiede comunque diritti di amministratore (driver VeraCrypt / FUSE / device-mapper).
* **Realizzato nella 2.3:** il *kit di apertura* (cap. 15) e il tipo di partizione che impedisce la proposta di formattazione.

## 8. Limiti noti e sviluppi consigliati
* **Interoperabilità:** su macOS VeraCrypt richiede macFUSE/FUSE-T (Kripta installa FUSE-T, che non richiede estensioni del kernel).
* **Windows:** dalla 2.0 l'app gira senza elevazione e usa il servizio `KriptaHelper` (§9.5); da collaudare su postazioni Windows reali.
* **Notifica all'inserimento:** su macOS/Linux leggere il disco raw richiede privilegi; l'app propone lo sblocco per le unità rimovibili senza file system riconosciuto e la conferma avviene nell'helper. Con il servizio installato si può aggiungere il riconoscimento preventivo tramite `probe`.
* **Password:** solo ASCII stampabile (12–128 caratteri) per garantire lo sblocco identico su tutti gli OS.
* **Servizio Linux/macOS:** il socket è accessibile a tutti gli utenti locali (postazioni monoutente); per postazioni condivise limitarlo a un gruppo.
* Su Linux la compilazione dell'app (webkit2gtk) e i test end-to-end con VeraCrypt reale vanno eseguiti sulle postazioni di collaudo: in questo ambiente sono stati verificati build macOS, controllo di tipo Windows (`cargo xwin check`) e i test descritti al §3.
* Il server va pubblicato dietro un reverse proxy TLS; per massima segregazione la chiave privata può risiedere su HSM/KMS.

## 9. Versione 2.0 — app unica, ruoli e canale unico (Fase 1)

Decisioni prese con il committente (novembre 2026) e stato di attuazione.

### 9.1 App unica con ruolo scelto al primo avvio
Un solo pacchetto per sistema operativo contiene client e server (`kripta-escrow` è diventato una libreria incorporata nell'app;
il binario autonomo resta nel codice solo per sviluppo e prove e non è più distribuito: anche sui server senza interfaccia
si installa il pacchetto di Kripta e si usa `kripta setup --role server`). Al primo avvio (o con `kripta setup`):

| Ruolo | Comportamento |
|---|---|
| **Server** | crea chiavi, certificato TLS, database e primo amministratore; si installa come servizio (systemd / LaunchDaemon / servizio Windows `KriptaServer`); l'app mostra stato, impronte e apre la console |
| **Client personale** | nessun server: la chiave di ripristino viene restituita in chiaro dal processo privilegiato e mostrata all'utente, che deve confermarne il salvataggio prima di chiudere |
| **Client aziendale** | richiede il `.kripta-config` firmato; senza configurazione la cifratura non parte |

`role.toml` (cartella di sistema, solo amministratori) è scritto solo dal processo privilegiato. Regole: nessun ruolo → qualsiasi;
personale → aziendale solo importando una configurazione firmata; aziendale → nessun cambiamento dall'interfaccia (impedisce di
tornare al personale per ottenere chiavi in chiaro); client ↔ server solo con `kripta setup --reset` da amministratore.

### 9.2 Canale unico client → server
* **Una porta TCP (443 predefinita), TLS 1.3/1.2 integrato (rustls)**: nessun reverse proxy necessario, identico su tutti i sistemi.
* **Certificate pinning:** il certificato autofirmato del server è riconosciuto dall'impronta SHA-256 scritta nel file di configurazione;
  un certificato diverso viene rifiutato (`err.srv_pin_mismatch`). Nessuna CA da gestire, nessun proxy di intercettazione possibile.
* **mTLS per postazione:** all'importazione il processo privilegiato genera per il PC una coppia di chiavi ECDSA P-256 e un certificato
  (`device-cert.pem`, `device-key.pem`, `device.json` nella cartella di sistema). Al primo contatto il client chiama `POST /api/v1/enroll`
  con il token del file; il server associa l'impronta del certificato alla postazione e consuma un utilizzo del token (in transazione;
  ripetere la registrazione è idempotente). Da quel momento il deposito (`POST /api/v1/escrow`) è accettato solo dal certificato di una
  postazione registrata e non revocata.
* `GET /api/v1/hello` restituisce porta attuale e stato della postazione (`registered`, `unknown`, `revoked`).
* Compatibilità: le configurazioni 1.x (`server_url` + token statico) continuano a funzionare.

### 9.3 Token, postazioni e porta gestiti dalla console (GUI)
Tabelle `tokens` (nome, scadenza, utilizzi massimi, revoca; solo hash SHA-256 del token) e `devices` (ID, impronta del certificato,
host, utente, ultimo contatto, revoca). La console crea il token e restituisce subito il `.kripta-config` firmato con la chiave
Ed25519 del server (`signing.key`): il token in chiaro esiste solo nel file scaricato.

**Cambio porta senza riavvio:** il server apre la nuova porta (errore esplicito se occupata), mantiene la precedente come
`legacy_listen` fino alla scadenza del periodo di transizione e la chiude da solo; configurazione aggiornata con `toml_edit`
(commenti preservati) e regole del firewall aperte/chiuse (netsh, firewalld/ufw). I client memorizzano la porta ricevuta da `hello`
(`endpoint.json`, valido solo per lo stesso host e la stessa impronta) e tornano alla porta del file se quella memorizzata non risponde.

### 9.4 Importazione all'installazione e cancellazione del file
* Windows (NSIS, installazione per tutto il computer): `/CONFIG=`, file accanto all'installer o scelta interattiva; conferma
  dell'impronta del firmatario (`kripta setup --inspect`) o `/FINGERPRINT=` per le installazioni silenziose.
* macOS: `scripts/make-macos-pkg.sh` crea un `.pkg` il cui `postinstall` importa il file presente accanto al pacchetto.
* Linux: `sudo kripta setup --role client --mode enterprise --config <file>` (i pacchetti installano il servizio helper).
* Dopo l'importazione riuscita il file viene **sovrascritto con dati casuali, svuotato, rinominato ed eliminato** (nessun cestino,
  nessuna conferma). Dall'interfaccia la cancellazione avviene come utente, non dal servizio privilegiato. Su SSD/flash la
  sovrascrittura non garantisce la distruzione fisica: per questo il file contiene solo un token a scadenza e con utilizzi limitati,
  revocabile, e nessun segreto duraturo.

### 9.5 Servizio Windows `KriptaHelper`
Manifest `asInvoker`: l'utente non deve essere amministratore. Le operazioni privilegiate passano dalla named pipe
`\\.\pipe\kripta-helper` (SDDL: SYSTEM e Administrators controllo completo, utenti autenticati lettura/scrittura,
`PIPE_REJECT_REMOTE_CLIENTS`), servita dal servizio LocalSystem installato dall'installer (`kripta service install-helper`).
Stesso protocollo JSON del socket Unix. **Da collaudare su Windows reale** (in questo ambiente: `cargo xwin check` superato).

### 9.6 Verifiche eseguite
* Test end-to-end (`escrow_client::tests::enterprise_end_to_end`): server reale in-process con TLS → importazione di una configurazione
  firmata formato 2 → identità della postazione → registrazione mTLS → deposito di una chiave sigillata reale → rifiuto con impronta
  errata → revoca della postazione.
* Prove manuali con `curl` sul server: registrazione senza/con certificato, idempotenza, deposito senza certificato rifiutato, cambio
  porta a caldo con transizione salvata in configurazione, porta occupata, revoca.
* Test unitari: ciclo di vita dei token (scadenza, esaurimento, conflitto, revoca), porta memorizzata, cancellazione sicura,
  generazione dei certificati, lingue complete (9).

### 9.7 Limiti noti della Fase 1
* La chiave del certificato della postazione è leggibile dagli utenti locali (serve all'interfaccia per parlare con il server):
  consente solo di depositare chiavi a nome di quel PC ed è revocabile. Nella Fase 4 (sblocco automatico aziendale, che richiede
  una chiave di valore) passerà nel TPM / Keychain e le chiamate al server verranno fatte dal servizio privilegiato.
* Il certificato del server vale 15 anni; la sostituzione richiede nuovi file di configurazione (rotazione assistita: fase successiva).
* La console è servita con il certificato autofirmato: il browser mostra un avviso al primo accesso. È possibile sostituire
  `tls-cert.pem`/`tls-key.pem` con un certificato aziendale (poi distribuire file con la nuova impronta).

### 9.8 Fasi successive (decise)
| Fase | Contenuto |
|---|---|
| 2 — Server | **completata** (§10) |
| 3 — Postazione | **completata** (§11) |
| 4 — Cifratura | **completata** (§12) |

## 10. Fase 2 — archivio, backup, custodia della chiave (completata)

### 10.1 Archivio delle chiavi su tre motori
`crates/kripta-escrow/src/db.rs`: un solo livello di accesso con **SQLite integrato** (predefinito), **PostgreSQL** e
**Microsoft SQL Server** del cliente (cartella di rete esclusa come archivio principale, per decisione del committente).
* Query scritte una volta con `?`, tradotte in `$n` / `@Pn`; `LIMIT` / `OFFSET … FETCH`, `RETURNING` / `OUTPUT INSERTED`,
  escape coerente dei `LIKE` (anche `[` su SQL Server); schema per dialetto con versione in `meta`.
* Registro di audit append-only su tutti i motori: trigger SQLite, trigger PL/pgSQL (anche contro `TRUNCATE`),
  trigger `INSTEAD OF UPDATE, DELETE` su SQL Server.
* Una connessione per processo dietro mutex asincrono, ricreata se cade; transazioni per la registrazione delle postazioni
  (incremento condizionato del contatore del token: due registrazioni simultanee non superano il limite).
* Connessione cifrata al database del cliente: `require` (predefinito, come `sslmode=require`), `verify` (CA indicata o di sistema),
  `disable`. Password in `db-password` (0600), non nella configurazione.
* Wizard del server: scelta del motore, dati di accesso e **Prova connessione** (crea lo schema e verifica i permessi).
  CLI: `--db postgres|sqlserver --db-host … --db-name … --db-user …` per `init` e `kripta setup --role server`.
* `fornitore crittografico`: il driver di SQL Server porta con sé aws-lc; il processo fissa ring come fornitore predefinito di rustls.
  La compilazione per Windows (`cargo xwin check`) include aws-lc-sys senza problemi.

### 10.2 Backup
`crates/kripta-escrow/src/backup.rs`. Esportazione logica di tutte le tabelle → gzip → **sigillo con la chiave pubblica del server**
(crypto_box). Intestazione in chiaro con data, conteggi, impronta della chiave e SHA-256. Il formato non dipende dal motore:
un backup si ripristina su qualsiasi archivio vuoto, ed è anche il meccanismo di migrazione (`storage migrate`).
* Ciclo: esportazione (transazione di lettura) → sigillo → **apertura di verifica** con la chiave privata → copia → verifica della
  copia (rilettura e hash per la cartella, dimensione per S3 e SFTP) → rotazione → `backup_runs` → audit → email.
* Destinazioni: **cartella** (disco, disco esterno, cartella di rete montata o UNC), **S3 compatibile** (client SigV4 interno: PUT,
  HEAD, LIST con paginazione, DELETE; stile virtual-host o percorso), **SFTP** (client OpenSSH di sistema in batch, chiave ed25519
  dedicata generata dalla console, host memorizzato al primo collegamento in `backup-known-hosts`).
* Rotazione GFS: 7 giornalieri, 4 settimanali, 12 mensili (configurabili); il più recente resta sempre.
* Pianificazione giornaliera all'ora locale scelta; dopo un errore nuovi tentativi ogni ora (fino a 3).
* Avvisi email SMTP (STARTTLS, TLS o relay interno) in caso di errore, facoltativi anche in caso di successo.
* Archivio SQLite integrato: backup attivo di default (cartella `backups` sullo stesso disco, con avviso nella console e nell'app
  finché non si sceglie una destinazione esterna). Database del cliente: backup Kripta disattivato di default (il backup del database
  è a cura del cliente), attivabile come copia aggiuntiva.
* Console › Backup: configurazione, Prova destinazione, Email di prova, Esegui ora, storico. I segreti (S3, SMTP) non vengono mai
  restituiti alla pagina; lasciare il campo vuoto significa «invariato».
* CLI: `backup now | list | verify <file> | restore <file>`; `storage test`; `storage migrate --db …` (copia, confronto dei
  conteggi, aggiornamento di `[storage]`; il vecchio archivio resta intatto).

### 10.3 Custodia della chiave privata
`kripta-core/src/shamir.rs` (Shamir su GF(2^8), polinomio di AES) e `kripta-escrow/src/custody.rs`.
* Copia unica (1 su 1) o quote (2 su 3, 3 su 5). Formato `KRIPTA-SHARE-1-<k>-<n>-<i>-<impronta>-<base32>-<CRC32>`: alfabeto senza
  caratteri ambigui, dati a gruppi di 4 per la trascrizione, CRC per gli errori di battitura, impronta della chiave pubblica per
  verificare la ricostruzione.
* Console › Chiave del server: solo amministratori, **solo da connessione locale** (indirizzo reale del socket, non X-Forwarded-For),
  password reinserita, audit. I fogli (QR disegnato in SVG nella pagina, nessun HTML iniettato) si stampano e poi si rimuovono.
* Server senza interfaccia: `key export --html <file>`. Ricostruzione: `key restore --share … --share … [--out private.key]`.

### 10.4 Verifiche eseguite
* Stessa batteria di test (registrazione, conflitti, revoche, scadenze, audit immodificabile, ricerca con `%`, `_`, `[`, storico
  backup, esportazione/importazione) su **SQLite, PostgreSQL 16 (TLS) e SQL Server 2022** in container.
* Test end-to-end client ↔ server (TLS, mTLS, deposito di una chiave reale, backup sigillato, revoca) sui tre motori.
* Server reale con: backup su cartella, **S3** (Zenko CloudServer, firma verificata: chiave errata → `SignatureDoesNotMatch`),
  **SFTP** (OpenSSH, chiave generata dalla console), email di prova, di successo e di errore (Mailpit), mascheramento dei segreti.
* Custodia 2 su 3 → ricostruzione identica a `private.key`; una quota sola rifiutata. Verifica di un backup, ripristino su
  PostgreSQL, rifiuto su archivio non vuoto, migrazione SQLite → SQL Server.
* Console: schermate di tutte le schede con backend simulato, nessun errore JavaScript (`tools/screenshots/portal.py`).

### 10.5 Limiti noti
* Il backup è tenuto in memoria durante la creazione (adeguato fino a centinaia di migliaia di chiavi; oltre, va reso a flussi).
* I QR dei fogli di custodia sono generati dalla libreria `qrcode` ma non sono stati letti con uno scanner fisico in questa sessione.
* SFTP richiede il client OpenSSH di sistema (incluso in Windows 10/11 e Server 2019+; da installare come funzionalità facoltativa
  su versioni precedenti).
* Le prove su S3 sono state fatte con un server compatibile (Zenko); AWS, Wasabi e simili usano la stessa firma SigV4.

## 11. Fase 3 — protezione USB della postazione (completata)

### 11.1 Criteri
`kripta-core/src/policy.rs`: `block_autorun` (predefinito sì), `block_new_hid` (no), `av_scan` (sì), `av_action` (`warn` | `eject`).
* **Aziendale:** console › *Criteri USB* (sezione `[policy]` del server, con data di emissione). I criteri sono inclusi nei nuovi
  `.kripta-config` e applicati all'importazione; poi le postazioni registrate scaricano da `GET /api/v1/policy` (mTLS) un
  **pacchetto firmato** con la chiave Ed25519 del server, già fidata per la configurazione. Il processo privilegiato verifica firma,
  firmatario e data (rifiuta pacchetti alterati, di altre chiavi o più vecchi) e salva `policy.json` nella cartella di sistema.
  L'interfaccia mostra i criteri bloccati.
* **Personale:** Impostazioni › *Protezione USB*, salvati in `personal-policy.json` dal processo privilegiato (rifiutato se aziendale).
* Il servizio privilegiato (systemd / LaunchDaemon / KriptaHelper) **riapplica i criteri ogni 10 minuti**: le modifiche manuali di un
  amministratore locale vengono annullate. Un amministratore locale resta in grado di fermare il servizio: il blocco è garantito
  sulle postazioni dove l'utente non è amministratore.

### 11.2 Applicazione per sistema (`app/src-tauri/src/protect.rs`)
| Criterio | Windows | Linux | macOS |
|---|---|---|---|
| Blocco esecuzione automatica | `NoDriveTypeAutoRun=0xFF`, `NoAutorun=1` (HKLM Policies\Explorer), `NoAutoplayfornonVolume=1` | dconf GNOME `autorun-never=true`, `automount-open=false` con blocco (`locks`) | non esiste: «non necessario» |
| Blocco nuovi dispositivi di input | `DeviceInstall\Restrictions`: classi HID e Tastiera negate ai **nuovi** dispositivi (non retroattivo, `AllowAdminInstall=1`) | USBGuard: dispositivi presenti consentiti (`generate-policy` alla prima attivazione), archiviazione e hub consentiti, nuovi dispositivi con interfaccia HID bloccati, il resto consentito | gestito da macOS (Assistente Tastiera, «Consenti accessori» su Apple silicon): «gestito dal sistema operativo» |
Kripta scrive solo valori propri (es. `KriptaHID`) e li rimuove disattivando il criterio. Lo stato si legge senza privilegi.

### 11.3 Controllo antivirus rapido (`app/src-tauri/src/scan.rs`)
* Avvio: inserimento di un'unità rimovibile con file system montato (watcher, ogni 3 s) e **dopo lo sblocco** di un'unità Kripta.
* Esplorazione limitata (profondità 6, 50 000 voci, 20 s) che raccoglie solo i file a rischio: eseguibili, script, collegamenti,
  documenti con macro, immagini disco, bundle `.app`, file con intestazione eseguibile anche se rinominati. Nessuna lettura completa
  dell'unità: la velocità di lettura non è penalizzata.
* Euristiche (sempre): `autorun.inf`, `.lnk` nella radice accanto a cartelle nascoste (worm USB), doppie estensioni,
  caratteri di inversione del testo nel nome → **avvisi**.
* Motore sui soli file a rischio → **minacce**: Microsoft Defender (`MpCmdRun -Scan -ScanType 3 -File`, file per file fino a 100,
  altrimenti l'unità intera; Defender mette in quarantena da solo), ClamAV (`clamdscan` se il demone risponde, altrimenti `clamscan
  --file-list`). Senza motore restano le euristiche e l'interfaccia lo dice.
* Minacce: finestra in primo piano con l'elenco; con il criterio `eject` l'unità viene espulsa (non dopo lo sblocco: l'utente sta
  lavorando su quell'unità). Le postazioni aziendali segnalano minacce e avvisi al server (`POST /api/v1/report`): registro di audit
  (`av-detection`, `av-scan`) ed email agli indirizzi degli avvisi.

### 11.4 Verifiche eseguite
* Firma dei criteri: alterazione, data e firmatario (unit test); catena completa nel test end-to-end: criteri dal `.kripta-config`
  in vigore subito, pacchetto firmato dal server installato, rifiuto di pacchetti alterati / di un'altra chiave / più vecchi,
  segnalazione `av-detection` presente nel registro di audit del server.
* Euristiche su una struttura di prova (autorun, doppia estensione, RLO, worm `.lnk`, eseguibile rinominato) e unità pulita silenziosa.
* **ClamAV vero** (container ufficiale con firme aggiornate da freshclam): il file di test EICAR viene rilevato, il file pulito no;
  verificato anche il messaggio d'errore quando il motore non riesce a leggere l'elenco.
* Regole USBGuard e dconf (contenuto e ordine) in unit test; compilazione Windows (`cargo xwin check`).
* Interfaccia: Impostazioni in uso personale e aziendale, finestra delle minacce, scheda Criteri USB della console (schermate, nessun
  errore JavaScript).

### 11.5 Limiti noti
* **Non eseguiti su sistemi reali:** scrittura del registro e Defender su Windows, dconf e USBGuard su Linux (solo macOS qui).
  Vanno collaudati sulle postazioni di prova prima della distribuzione.
* Il blocco BadUSB su Windows nega anche **mouse e cuffie USB nuovi** (sono dispositivi HID): serve l'IT per collegarne di nuovi.
  Un criterio di gruppo aziendale con regole proprie sulle stesse chiavi ha la precedenza e va coordinato.
* USBGuard non viene installato da Kripta: se manca, lo stato è «non disponibile» (installarlo con il gestore pacchetti).
* ClamAV non è incluso nel pacchetto e le firme non sono ancora distribuite dal server: su macOS/Linux va installato
  (`brew install clamav`, `apt install clamav` con freshclam attivo). Un mirror delle firme sul Server Kripta è uno sviluppo possibile.
* Il controllo è aggiuntivo, non sostituisce un antivirus residente; la scansione avviene dopo il montaggio da parte del sistema.

## 12. Fase 4 — profili di cifratura, sblocco automatico, solo unità aziendali (completata)

### 12.1 Profili di cifratura (`kripta-core/src/cipher.rs`, `profile.rs`)
| Profilo | Algoritmo VeraCrypt | Hash | PIM | Iterazioni | Keyfile |
|---|---|---|---|---|---|
| Standard | AES | SHA-512 | 0 | 500 000 | no |
| Elevato | AES-Twofish-Serpent | SHA-512 | 1000 | 1 015 000 | no |
| Massimo | AES-Twofish-Serpent | SHA-512 | 2000 | 2 015 000 | sì (64 byte casuali) |

* Sempre volumi VeraCrypt standard: apribili con VeraCrypt su qualsiasi sistema (con PIM e, per Massimo, keyfile).
* Kripta implementa le cascate XTS come VeraCrypt (Serpent → Twofish → AES in cifratura, chiavi primarie poi secondarie
  nell'ordine dei cifrari), il PIM (`15000 + PIM×1000` per SHA-512 non di sistema) e il mescolamento dei keyfile (pool di 64/128
  byte con CRC-32). Su Linux/macOS il volume è creato da `veracrypt --create --encryption=… --pim=… --keyfiles=…`; su Windows
  Kripta scrive il header da sé, come prima.
* Lo slot di ripristino memorizza algoritmo, PIM, keyfile e profilo (byte 36–43, zero = Standard per gli slot precedenti); la copia
  di ripristino del header resta cifrata in AES con la chiave di 48 cifre.
* **Personale:** profilo scelto in Impostazioni › *Cifratura delle nuove unità*. Nel profilo Massimo il keyfile è custodito
  dall'archivio protetto della postazione e l'utente può salvarne una copia (serve su altri computer; in sblocco Kripta chiede il
  file se non lo trova).
* **Aziendale:** profilo deciso nella console (scheda *Criteri*), distribuito nei criteri firmati e bloccato sulle postazioni.
  Il keyfile è nel blocco organizzazione sigillato: l'utente non lo gestisce.

### 12.2 Blocco organizzazione e sblocco automatico online con cache
* Blocco di 1 KiB all'offset 1536 (zona riservata del header, dopo lo slot): magic `KRIPTAO\x01`, ID della chiave del server
  (SHA-256 della chiave pubblica, 16 byte), flag, contenuto **sigillato per il server** (crypto_box) con ID volume,
  organizzazione, password (solo con lo sblocco automatico) e keyfile (profilo Massimo). `kripta-core/src/orgblock.rs`.
* Criterio `auto_unlock`: le nuove unità ricevono una **password casuale di 64 caratteri** che nessuno conosce.
* Sblocco: la postazione (mTLS, registrata e non revocata) invia ID volume e blocco a `POST /api/v1/unlock`. Il server
  considera aziendale l'unità **solo se ha ricevuto il deposito della sua chiave di ripristino** (un blocco sigillato con la chiave
  pubblica, che chiunque può creare, non basta), apre il blocco, verifica l'ID volume e restituisce password/keyfile.
  Ogni sblocco è nel registro di audit (`auto-unlock`, `unlock-check`, `unlock-unknown`, `unlock-rejected`).
* **Cache offline**: la risposta è conservata nell'archivio protetto per `unlock_cache_days` giorni (predefinito 7; 0 = solo online,
  1 giorno minimo per l'unità appena creata su quella postazione). Postazione revocata → al primo contatto il server rifiuta e la
  cache viene cancellata.
* Su un PC estraneo l'unità è un disco senza file system riconoscibile e illeggibile; recupero solo con la chiave dell'Help Desk.
  Dopo il recupero di un'unità con sblocco automatico Kripta assegna una nuova password casuale e riscrive il blocco.

### 12.3 Scrittura solo sulle unità aziendali (`company_usb_only`)
* Aziendali = unità Kripta della propria organizzazione riconosciute dal server (o dalla cache). Le altre unità Kripta (personali,
  altre aziende) si aprono **in sola lettura** (`--mount-options=ro`, `/m ro`).
* Unità USB non cifrate: **Windows** criterio «Dischi rimovibili: nega accesso in scrittura» (`RemovableStorageDevices\{53f5630d-…}\Deny_Write=1`),
  sospeso da Kripta solo durante la cifratura di una nuova unità aziendale, il recupero/cambio password e il montaggio delle unità
  aziendali; **macOS/Linux** il servizio controlla ogni 3 s e rimonta in sola lettura le unità USB montate in scrittura
  (`diskutil mount readOnly`, `mount -o remount,ro`).

### 12.4 Segreti della postazione e chiamate al server (`app/src-tauri/src/secstore.rs`, `company.rs`)
* La chiave privata mTLS della postazione, la cache dello sblocco e i keyfile sono in un **archivio leggibile solo dal servizio**:
  file 0600 in cartella 0700 di root (macOS; fino alla 2.1.2 Portachiavi di Sistema, abbandonato perché l'ACL lega
  ogni elemento al cdhash della build ad hoc che l'ha creato e un aggiornamento lo rende illeggibile: gli elementi
  ancora leggibili vengono migrati nei file al primo uso), DPAPI ambito macchina + cartella con ACL SYSTEM/Administrators (Windows),
  systemd-creds con TPM2 se presente (Linux; altrimenti file 0600 in cartella 0700). La vecchia `device-key.pem` viene migrata e
  cancellata al primo uso.
* Tutte le chiamate autenticate al server (registrazione, deposito con coda in `<cartella di sistema>/pending`, criteri, segnalazioni,
  sblocco) sono eseguite dal **processo privilegiato**; il servizio si sincronizza ogni 10 minuti e scrive `server-status.json`
  (stato leggibile dall'interfaccia). L'interfaccia verifica solo la raggiungibilità, senza certificato.

### 12.5 Verifiche eseguite
* **VeraCrypt 1.26.31 reale** (container Linux): Kripta apre i header creati da VeraCrypt con AES-Twofish-Serpent, Serpent-Twofish-AES,
  Twofish-Serpent (PIM 5), AES + keyfile (PIM 7) e AES-Twofish-Serpent + keyfile (PIM 1000) — fixture in
  `crates/kripta-core/tests/veracrypt_profiles.rs`; VeraCrypt accetta (`--change`) i volumi Standard, Elevato e Massimo creati da Kripta.
* Vettori ufficiali Twofish e Serpent; ciclo Massimo + blocco organizzazione + recupero con keyfile perso su file.
* Test end-to-end con il server reale in-process: sblocco online, unità sconosciuta non aziendale anche con blocco «falsificato»,
  blocco di un'altra unità rifiutato, audit `auto-unlock`, cache offline, revoca con cancellazione della cache.
* Portachiavi macOS reale (portachiavi temporaneo, stesse funzioni usate per la migrazione dal Portachiavi di Sistema); compilazione Windows (`cargo xwin check`).

### 12.6 Limiti noti
* **Da collaudare su Windows reale:** DPAPI/ACL, criterio `Deny_Write` e la sua sospensione durante le operazioni Kripta
  (durante la cifratura di una nuova unità aziendale la scrittura sulle altre unità USB è temporaneamente consentita).
* La chiave della postazione non è ancora **non esportabile nel TPM** (Windows: DPAPI; Linux: systemd-creds la protegge con il TPM,
  ma viene caricata in memoria dal servizio). Un amministratore locale può comunque leggerla.
* macOS/Linux: tra il montaggio di una chiavetta e il passaggio in sola lettura possono trascorrere fino a 3 secondi.
* Profili Elevato/Massimo: trasferimenti 2–3 volte più lenti; lo sblocco richiede circa 1–4 secondi in più.
* In modalità password (senza sblocco automatico) un utente che conosce la password di un'unità aziendale e ha diritti di scrittura
  raw potrebbe imitarne il blocco su un'altra unità VeraCrypt con la stessa password: per la protezione dalla fuga di dati si
  consiglia di attivare lo sblocco automatico insieme a «solo unità aziendali».

## 13. Versione 2.1 — chiavette di sicurezza FIDO2, QR code, dischi Time Machine

### 13.1 Chiavette FIDO2 in alternativa alla password (`kripta-core/src/fidoblock.rs`, `app/src-tauri/src/fido.rs`)
* Blocco di 4 KiB all'offset **2560** (zona riservata del header VeraCrypt, dopo slot 512 e blocco organizzazione 1536): magic
  `KRIPTAF\x01`, lunghezza, JSON con sale `hmac-secret` dell'unità (32 byte) e fino a **4** voci (ID breve, nome, data, ID credenziale,
  nonce, segreto cifrato). Senza voci la zona è azzerata.
* Credenziale **non residente** (nessuno spazio occupato sulla chiavetta), RP ID `kripta.local`, estensione `hmac-secret`,
  **verifica utente obbligatoria** (PIN o impronta; il solo tocco produce un segreto diverso, `CredRandomWithoutUV`). L'asserzione
  usa la lista delle credenziali dell'unità e un unico sale; si verifica il flag UV della risposta.
* Segreto cifrato = password del volume + keyfile (Massimo) in JSON; chiave `HKDF-SHA256(hmac-secret, salt = ID volume,
  info "kripta-fido-v1")`, **ChaCha20-Poly1305**, dati associati `ID volume || ID credenziale`. Il header VeraCrypt non cambia:
  la password resta valida e l'unità resta apribile con VeraCrypt standard.
* Il dialogo CTAP2 (crate `ctap-hid-fido2`, HID diretto) avviene nel **processo privilegiato**: su Windows l'accesso HID alle
  chiavette FIDO è riservato agli amministratori, su Linux non servono regole udev. Il PIN arriva dall'interfaccia come la password.
* Cambio password e recupero azzerano il blocco (le voci custodiscono la vecchia password); se la password è stata cambiata con
  VeraCrypt, lo sblocco con chiavetta fallisce con `err.fido_stale`.
* Criterio aziendale `allow_security_keys` (predefinito falso): senza, registrazione e sblocco con chiavetta sono rifiutati sulle
  postazioni aziendali. Unità con sblocco automatico: registrazione rifiutata. Uso personale: sempre consentito.
* Compatibilità della firma dei criteri: i nuovi campi (`time_machine`, `allow_security_keys`) sono omessi dal JSON firmato quando
  valgono il predefinito, così i client 2.0.x verificano ancora i criteri firmati da un server 2.1.

### 13.2 QR code della chiave di ripristino
* Uso personale: comando `qr_svg` (crate `qrcode`, SVG generato localmente, correzione M) mostrato accanto alla chiave di 48 cifre.
  Nessuna app dedicata: la fotocamera del telefono passa il testo al gestore di password.

### 13.3 Dischi Time Machine (macOS, `devices/macos.rs`)
* Rilevamento: ruolo APFS `Backup` dei volumi (`diskutil apfs list -plist`, funziona anche con disco bloccato) e, per i dischi
  HFS+, punti di montaggio delle destinazioni locali (`tmutil destinationinfo -X`, solo se c'è un volume esterno non APFS montato).
* Le partizioni APFS esterne prendono nome, montaggio e ruolo dai volumi del contenitore sintetizzato: prima apparivano «senza
  file system» (quindi possibili unità Kripta: richiesta di password all'inserimento) e i loro volumi sfuggivano al controllo
  antivirus e alla sola lettura. La sola lettura su macOS ora lavora per punto di montaggio (`diskutil info <mp>` → identificatore).
* Criterio `time_machine`: `ignore` (predefinito), `ignore_encrypted`, `control`. Un disco Time Machine non è mai cifrabile
  (controllo anche nel processo privilegiato, `err.time_machine`).

### 13.4 Verifiche eseguite
* Disco Time Machine reale (APFS cifrato, USB): rilevato con ruolo Backup e cifratura, non più candidato Kripta.
* Ciclo completo delle chiavette su file con **autenticatore software** (stessa semantica di `hmac-secret`): registrazione con PIN e
  con «impronta», PIN mancante/errato, password errata, chiavetta estranea, entrambe le chiavette aprono password + keyfile, la
  password resta valida, cambio password e azzeramento, slot di ripristino intatto. Firma dei criteri con i nuovi campi.

### 13.5 Limiti noti
* **Nessuna chiavetta fisica collaudata in questo ambiente**: il dialogo CTAP2 reale (YubiKey, Feitian, Token2…) va collaudato su
  macOS, Windows e Linux, comprese le chiavette biometriche (verifica integrata senza PIN) e il ricorso al PIN dopo impronte errate.
* Con più chiavette collegate insieme Kripta chiede di lasciarne una sola.
* Il PIN viaggia verso il processo privilegiato come la password (socket locale / servizio): mai salvato.


## 14. Versione 2.2.4 — aggiornamenti automatici

* **Elenco firmato:** `update/kripta.json` sul sito, firmato Ed25519 (`kripta.json.sig`) con la chiave dei rilasci, la cui parte
  pubblica è incorporata (`kripta_core::update::RELEASE_PUBLIC_KEY`). Si installa solo una versione più recente di quella in uso,
  con dimensione e SHA-256 dell'elenco; nomi di file con percorsi e URL non HTTPS sono rifiutati anche se firmati.
* **Chi installa:** il servizio privilegiato della postazione (`Request::UpdateInstall`) o il servizio del server; download in una
  cartella modificabile solo da root/SYSTEM (su Windows ACL ristrette con icacls, svuotata a ogni download), poi l'installer in un
  processo **separato** dal servizio chiamante, che l'installazione riavvia: job launchd temporaneo (macOS), unità systemd
  transitoria (Linux, fuori dalla sandbox del server), processo staccato `setup.exe /S /UPDATE` (Windows). AppImage: sostituita
  dall'utente stesso. Raspberry Pi installato a mano: si sostituisce solo l'eseguibile.
* **Decisioni:** personale = avviso + un clic, automatico dalle Impostazioni (`client_updates` dei criteri personali); aziendale =
  criterio firmato del server (`notify` / `auto` / `off`, omesso dal JSON se `notify` per la compatibilità della firma); server =
  avviso in console, installazione automatica facoltativa in un'ora scelta (`[updates]` in `kripta-escrow.toml`).
* **macOS:** launchd fissa il cdhash dell'eseguibile al caricamento dei job; con la firma ad hoc ogni versione ha un cdhash diverso,
  quindi lo script postinstall ricarica anche `com.kripta.server` e l'agente `com.kripta.agent` degli utenti collegati.
* **Limiti:** le installazioni su Windows (servizi fermati e riavviati dall'hook NSIS, attività pianificata riavviata) e su Linux
  rpm non sono state provate su sistemi reali; se la chiave dei rilasci va persa le copie installate non accettano più
  aggiornamenti automatici (serve una copia di sicurezza della chiave).

## 15. Versione 2.3 — kit di apertura e partizione non montabile

* **Tipo di partizione** (`kripta-core/src/ptable.rs`, `app/src-tauri/src/hidepart.rs`): la partizione cifrata è marcata GPT
  `8C80F805-93E0-43E7-B8DF-E2E3B8C1BB5F` (GUID di Kripta) o MBR `0xDA`, che nessun sistema monta: Windows non propone più di
  formattarla. Si cambia solo il tipo della voce (tabella GPT principale e di riserva con i CRC32; MBR primaria), senza toccare
  posizione e dati: dopo la cifratura e, per le unità precedenti, alla prima apertura con Kripta 2.3 (prima del montaggio; mai in sola
  lettura). macOS e Linux: scrittura diretta sul disco (offset da `diskutil info` / `/sys/class/block/*/start`); Windows:
  `Set-Partition -GptType` / `-MbrType` (ripiego `diskpart set id=DA override`). L'elenco dei dischi su Windows ora include le
  partizioni «Unknown» con il tipo di Kripta. VeraCrypt apre la partizione come prima (il tipo non conta).
* **Kit di apertura** (`app/src-tauri/src/kit.rs`): opzione al passo 3 della cifratura per le unità rimovibili ≥ 900 MB con una sola
  partizione. Il processo privilegiato scarica prima l'archivio `open-kit` dall'elenco firmato degli aggiornamenti (firma, dimensione,
  SHA-256; copia in cache riusata se identica), poi ripartiziona il disco in GPT: `KRIPTA` FAT32 320 MiB + area cifrata; dopo la
  cifratura estrae l'archivio nella partizione in chiaro (solo percorsi relativi, niente collegamenti). Un errore del kit dopo la
  cifratura non blocca il risultato (`kit_error`): la chiave di ripristino viene comunque mostrata/depositata.
* **Contenuto del kit** (`site/build.py` › `make_kit`, ~140 MB compressi, ~205 MB estratti): `Kripta.exe` (portabile) e
  `veracrypt/` (installer x64 con lista firmata), `Kripta.app`, `LEGGIMI.html` in 9 lingue, `.kripta-kit` (marcatore).
* **Modalità kit:** se l'eseguibile si trova accanto a `.kripta-kit` Kripta non chiede il ruolo, non registra l'avvio automatico,
  mostra solo Sblocca/Blocca e gli avvisi su VeraCrypt; le operazioni privilegiate passano dall'helper elevato su richiesta
  (UAC / richiesta della password del Mac). Chiudere la finestra chiude Kripta solo con le unità bloccate.
* **Aziendale:** criterio firmato `open_kit` (console › Criteri › «Consenti l'apertura fuori dall'azienda», predefinito no; omesso
  dal JSON se falso per la compatibilità della firma). Dalla 2.3.2, con lo sblocco automatico attivo e `open_kit` consentito,
  l'utente sceglie comunque una password alla cifratura (sigillata nel blocco dell'organizzazione come prima): in azienda
  l'unità si apre da sola, altrove con la password e il kit. Recupero e cambio password funzionano allo stesso modo (il cambio
  riscrive il blocco dell'organizzazione). Con `open_kit` disattivato resta la password casuale sconosciuta all'utente.
  Limite: chi conosce la password può sempre aprire l'unità con VeraCrypt.
* **Limiti:** Windows (Set-Partition, elenco con il tipo nuovo, kit da Windows) e Linux non provati su sistemi reali; su un Mac
  altrui il kit richiede di installare VeraCrypt e FUSE-T (diritti di amministratore).
