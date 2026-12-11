# Kripta — Procedure Help Desk

## Installare il server (una volta)
Su un computer sempre acceso (Windows, macOS o Linux: i client di qualsiasi sistema parlano con qualsiasi server).

* **Con interfaccia:** installare Kripta, al primo avvio scegliere **Server** e compilare nome/indirizzo, porta (443 consigliata),
  organizzazione e account amministratore. Kripta crea chiavi, certificato TLS, database e servizio di sistema.
* **Da riga di comando** (anche server senza interfaccia grafica):
  ```bash
  sudo kripta setup --role server --host kripta.azienda.local,10.0.0.5 --port 443 --org "ACME S.p.A." --admin admin
  ```
  Si usa lo stesso pacchetto delle postazioni (`.deb`, `.rpm`, `.pkg`, `.exe`).
* **Raspberry Pi (piccoli uffici, casa):** Raspberry Pi 4/5 con Raspberry Pi OS 64 bit (bookworm o successivo), meglio con SSD USB e
  IP fisso. `sudo apt install ./kripta-server_2.3.2_arm64.deb`, poi da un altro computer `https://<indirizzo-del-raspberry>/`:
  codice di configurazione (`sudo cat /etc/kripta/server/setup-code`), quindi *Nuovo server* o *Importa da un server esistente*.
  Servizio `kripta-server` (`journalctl -u kripta-server`); comandi con `sudo kripta-escrow --config /etc/kripta/server/kripta-escrow.toml …`.
  `apt remove` conserva l'archivio, `apt purge` cancella tutto.
* **Subito dopo:** copiare la chiave privata del server (`private.key`, percorso indicato a fine configurazione) in un luogo sicuro
  e separato. Senza di essa le chiavi archiviate e i backup non sono recuperabili.
* Cartella del server (solo amministratori): Windows `%ProgramData%\Kripta\Server`, macOS `/Library/Application Support/Kripta/Server`,
  Linux `/etc/kripta/server`.

* **Archivio:** database integrato (consigliato) oppure PostgreSQL / SQL Server dell'azienda: nel wizard scegliere il motore,
  inserire server, database, utente e password e premere *Prova connessione* (l'utente deve poter creare tabelle). Da riga di comando:
  `--db postgres --db-host db.azienda.local --db-name kripta --db-user kripta` (password in `KRIPTA_DB_PASSWORD` o richiesta).

## Rete e porta
* **Una sola porta TCP in ingresso** sul server (443 predefinita): HTTPS su TLS 1.3/1.2, servizio postazioni (`/api/v1/…`) e
  console web sulla stessa porta. Nessuna porta UDP, nulla da aprire sulle postazioni: sono sempre loro a collegarsi.
* Certificato autofirmato (15 anni) riconosciuto dalle postazioni per impronta SHA-256, più certificato della postazione (mTLS).
  Il nome usato per raggiungere il server non deve coincidere col certificato; ispezione TLS e reverse proxy che terminano il TLS
  fanno fallire la connessione. Proxy di sistema (`HTTPS_PROXY`) attraversato con CONNECT.
* **Port forwarding:** inoltro TCP sulla stessa porta interna/esterna; come primo `--host` un nome DNS che risolve all'IP pubblico
  da fuori e a quello interno da dentro (split DNS o NAT loopback). Il nome nei `.kripta-config` è `public_host` di
  `kripta-escrow.toml`. Esporre la porta espone anche la console (blocco 5 minuti dopo 5 tentativi falliti): con una VPN già
  disponibile è meglio non esporla.
* Uscite del server (se configurate): PostgreSQL 5432, SQL Server 1433, SMB, S3 (443), SFTP 22, SMTP 587/465.
* Verifica: `curl -k https://<server>:<porta>/api/v1/health` → `{"status":"ok"}`.

## Console di amministrazione
`https://<server>:<porta>/` — al primo accesso il browser segnala il certificato autofirmato: confrontare l'impronta con quella
mostrata dall'app Kripta Server e proseguire.

| Scheda | Chi | Cosa |
|---|---|---|
| Chiavi di ripristino | operatori e amministratori | ricerca e visualizzazione (motivazione obbligatoria, registrata) |
| Postazioni | tutti (revoca ed eliminazione: amministratori) | PC registrati, ultimo contatto, **revoca** (PC smarrito, dipendente uscito), **eliminazione** (con il certificato; dalla 2.3.2) |
| Token e configurazioni | amministratori | **creazione dei file `.kripta-config`**, revoca ed **eliminazione** dei token (dalla 2.3.2) |
| Server | amministratori | impronte, **cambio porta** con periodo di transizione |
| Backup | amministratori | destinazione (cartella, S3, SFTP), orario, rotazione, avvisi email, prove, backup immediato, storico |
| Chiave del server | amministratori, solo dalla console aperta sul server | fogli di custodia della chiave privata (copia unica o quote) |
| Registro di audit | amministratori | tutte le operazioni |

### Creare un file di configurazione
1. *Token e configurazioni › Nuovo token…*: nome (reparto, sede, tecnico), scadenza in giorni, numero massimo di postazioni.
2. **Crea e scarica**: il browser salva `<organizzazione>-<nome>.kripta-config` e mostra l'impronta del firmatario.
   Il server non conserva il token in chiaro: se il file va perso, revocare il token e crearne un altro.
* **Eliminazione** (2.3.2): postazioni (con il certificato) e file di configurazione, revocati o no, si eliminano dalla
  console (*Elimina…*), così non restano nell'elenco. Una postazione eliminata non è più riconosciuta dal server (come dopo
  la revoca) finché non si registra di nuovo con un file valido; le chiavi già depositate restano. Eliminare un file di
  configurazione non tocca le postazioni già registrate. Ogni eliminazione resta nel registro (`device-deleted`, `token-deleted`).
3. Il file contiene indirizzo e porta del server, impronta del certificato, token e chiave pubblica di sigillatura, firmati.

### Cambiare porta
*Server › Porta di rete*: la nuova porta si apre subito (errore se è occupata da un altro servizio), la precedente resta attiva
per il periodo di transizione (predefinito 30 giorni). Ogni postazione, al primo contatto, memorizza la nuova porta. Le postazioni
rimaste spente per tutto il periodo hanno bisogno di un nuovo file di configurazione.

## Criteri di cifratura
Console › *Criteri* › *Cifratura delle unità* (valgono per le unità cifrate da quel momento):
* **Profilo**: Standard (AES, il più veloce), Elevato (cascata AES-Twofish-Serpent, PIM 1000), Massimo (cascata, PIM 2000 e keyfile
  custodito dalla postazione e dal server, invisibile all'utente). Le cascate rendono i trasferimenti 2–3 volte più lenti.
* **Sblocco automatico sui PC aziendali**: le nuove unità hanno una password casuale; su una postazione registrata si aprono da sole
  chiedendola al server, su un PC estraneo restano illeggibili. **Cache offline** in giorni (0 = solo con il server raggiungibile).
  Ogni sblocco compare nel registro di audit (`auto-unlock`). Revocando una postazione nella scheda *Postazioni* lo sblocco viene
  rifiutato e la sua cache cancellata al primo contatto; finché resta offline, la cache vale fino alla scadenza.
* **Scrittura solo sulle unità aziendali**: chiavette e dischi USB non cifrati dall'organizzazione (anche unità Kripta personali o di
  altre aziende) sono in sola lettura. Consigliato insieme allo sblocco automatico.
* **Consenti le chiavette di sicurezza** (disattivato per impostazione predefinita): gli utenti possono registrare chiavette FIDO2
  (YubiKey, Feitian, Token2, Nitrokey, SoloKeys, Google Titan…; servono `hmac-secret` e PIN o impronta) e aprire le unità con la
  chiavetta in alternativa alla password, anche su PC estranei con Kripta. Le unità con sblocco automatico non possono registrarle.
  Cambio password e recupero rimuovono le chiavette registrate. Disattivando il criterio le chiavette già registrate non aprono più
  le unità sulle postazioni aziendali (sui PC personali sì: per escluderlo usare lo sblocco automatico).
* **Dischi Time Machine (solo Mac)**: *ignorati sempre* (predefinito: nessun controllo antivirus, nessuna sola lettura, il backup
  parte subito), *ignorati solo se il backup è cifrato da macOS*, oppure *trattati come le altre unità USB*. Un disco Time Machine
  non è mai selezionabile per la cifratura. Con «scrittura solo sulle unità aziendali» attiva, *ignorati sempre* permette di copiare
  dati su un disco dichiarato come destinazione Time Machine: dove serve, scegliere *solo se cifrati* o *trattati come USB*.
* Unità con sblocco automatico e password dimenticata non esistono: se il server non è raggiungibile e la cache è scaduta, si usa la
  procedura di recupero qui sotto (Kripta assegna poi una nuova password casuale).

## Criteri di protezione USB
Console › *Criteri* › *Protezione USB*: blocco dell'esecuzione automatica, blocco dei nuovi dispositivi di input (BadUSB), controllo antivirus
all'inserimento e azione in caso di minaccia (avvisa / avvisa ed espelli). *Salva e distribuisci*: le postazioni li ricevono firmati
entro circa 10 minuti e li applicano; gli utenti non possono modificarli.
* BadUSB attivo: tastiere e mouse già usati funzionano; per uno nuovo, su Windows installarlo con un account amministratore
  (Gestione dispositivi), su Linux autorizzarlo con `usbguard allow-device <id>` (elenco: `usbguard list-devices`).
* Linux: per il blocco BadUSB installare USBGuard (`apt install usbguard` / `dnf install usbguard`). macOS e Linux: per il motore
  antivirus installare ClamAV con aggiornamento automatico delle firme (freshclam); senza motore restano i controlli sui file sospetti.
* Minacce trovate: registro di audit, azione `av-detection` (computer, utente, unità, file) ed email agli indirizzi degli avvisi.
  Ritirare l'unità e verificare la postazione.

## Backup
1. *Backup*: scegliere la destinazione. Evitare lo stesso disco del server: cartella di rete (`\\nas\backup\kripta`),
   archivio S3 (meglio con Object Lock / versioning) o server SFTP.
2. SFTP: *Genera chiave SSH* e aggiungere la chiave pubblica mostrata a `~/.ssh/authorized_keys` dell'utente sul server SFTP.
3. *Prova destinazione*, poi *Salva*. Configurare gli avvisi email e usare *Email di prova*.
4. *Esegui backup ora* e controllare lo storico. Il backup giornaliero parte all'ora indicata; in caso di errore riprova ogni ora
   (fino a 3 volte) e invia un'email.

I backup sono sigillati con la chiave pubblica del server: si leggono solo con `private.key`. Senza la chiave (o le sue quote)
**i backup sono inutilizzabili**.

## Custodia della chiave privata (una volta, e dopo ogni cambio di custodi)
1. Sul server stesso aprire `https://localhost:<porta>/` › *Chiave del server*.
2. Scegliere *2 su 3* (consigliato), inserire la propria password, *Genera i fogli*, *Stampa*, poi *Ho stampato: rimuovi dalla pagina*.
3. Consegnare i fogli a custodi diversi (es. titolare, responsabile IT, busta sigillata presso un terzo) con firma sul foglio.
* Server senza interfaccia: `kripta server key export --threshold 2 --shares 3 --html fogli.html`, stampare, cancellare il file.

## Ripristino dopo un guasto
1. Installare Kripta su un nuovo computer e configurarlo come server con lo **stesso nome/indirizzo**. Copiare i file della cartella
   del vecchio server se disponibili; in particolare `tls-cert.pem`/`tls-key.pem` e `signing.key` (altrimenti servono nuovi file di
   configurazione per le postazioni).
2. Se `private.key` è perso: `kripta server key restore --share "KRIPTA-SHARE-1-…" --share "KRIPTA-SHARE-1-…" --out private.key`
   e copiarlo nella cartella del server.
3. Su un archivio vuoto: `kripta server backup verify <file.kbk>` e poi `kripta server backup restore <file.kbk>`. Riavviare il servizio.

## Spostare il server su un'altra macchina (es. da Windows 11 a Raspberry Pi)
Il vecchio server deve avere Kripta 2.2+. Le postazioni non vanno toccate: stesso certificato, stessa firma, stesso archivio.
1. Backup del vecchio server (console › *Server*).
2. Sul nuovo server: pagina di configurazione › *Importa da un server esistente* › indirizzo del vecchio (`IP` o `IP:porta`).
3. Confrontare l'impronta con quella della console del vecchio server, poi utente e password di un **amministratore** della console.
4. Il nuovo server scarica e verifica tutto (archivio, postazioni, token, utenti, criteri, audit, chiavi, certificato); solo dopo la
   verifica il vecchio cancella archivio, chiavi e configurazione, rimuove il servizio e si ferma.
5. Spostare l'inoltro della porta sul router (e l'eventuale nome DNS interno) verso il nuovo server.
* Durante il trasferimento (max 30 minuti) il vecchio server rifiuta nuove registrazioni e chiavi (`server_migrating`): le postazioni
  ritentano da sole. In caso di errore prima della verifica il nuovo si azzera e il vecchio riprende a funzionare.
* PostgreSQL / SQL Server del vecchio server confluiscono nel database integrato del nuovo; destinazioni di backup su cartelle della
  vecchia macchina vanno riconfigurate (avviso a fine importazione).
* **Nuovo server invece dello spostamento** (firma e certificato diversi): le postazioni già configurate rifiutano il nuovo file
  (protezione contro i dirottamenti). Su ogni postazione: Impostazioni › *Passa a un altro server…* (sempre con password di
  amministratore / UAC) oppure `sudo kripta setup --replace-config file.kripta-config --fingerprint "<impronta firma>"`. La vecchia
  configurazione resta in `previous-config-<istante>` nella cartella di sistema; bloccato se ci sono chiavi ancora da consegnare.
  Le unità cifrate prima restano con la chiave di ripristino sul vecchio server: se non esiste più, vanno cifrate di nuovo.
* Riga di comando: `sudo kripta server migrate-from 192.168.1.20 --user admin --service` (Raspberry Pi: `sudo kripta-escrow --config … migrate-from …`).

## Aggiornamenti di Kripta (dalla 2.2.4)

* **Server:** console › **Server** › *Aggiornamenti di Kripta*: controllo giornaliero, **Installa ora**, oppure installazione
  automatica in un'ora a scelta (predefinita le 03:00). Il servizio si ferma per circa un minuto; ogni installazione finisce nel
  registro di audit (`update-install`). Da riga di comando: `sudo kripta server update --install`; Raspberry Pi:
  `sudo kripta-escrow --config /etc/kripta/server/kripta-escrow.toml update --install` (`update --auto on --hour 3`).
* **Postazioni:** console › **Criteri** › *Aggiornamenti di Kripta sulle postazioni*: avviso (predefinito, l'utente installa con un
  clic), automatico (il servizio della postazione installa da solo) o disattivato (nessun avviso; l'IT aggiorna con
  `kripta update --install` come amministratore o con la propria distribuzione software).
* Si installano solo pacchetti dell'elenco `https://kripta.bytenooks.com/update/kripta.json` firmato con la chiave dei rilasci
  di Kripta, più recenti della versione in uso e con lo SHA-256 dell'elenco. Le postazioni ancora alla 2.2.3 o precedenti vanno
  aggiornate a mano un'ultima volta.
* **Versione nella console** (*Postazioni*): dalla 2.3.1 si aggiorna a ogni contatto della postazione (al più tardi ogni
  10 minuti). Con client o server più vecchi resta quella della registrazione, anche dopo un aggiornamento.

## Chiavette su computer senza Kripta (dalla 2.3)

* La partizione cifrata ha un tipo che Windows/macOS/Linux non montano: i computer senza Kripta **non propongono più di
  formattarla**. Le chiavette cifrate prima della 2.3 si correggono da sole alla prima apertura con Kripta 2.3.
* **Kit di apertura:** alla cifratura (chiavetta con una sola partizione, ≥ 1 GB) Kripta aggiunge un'area in chiaro «KRIPTA» con
  Kripta per Windows e Mac: sul computer senza Kripta si avvia `Kripta.exe` / `Kripta.app`, si inserisce la password (servono i
  diritti di amministratore). Sulle postazioni aziendali solo con console › Criteri › *Consenti l'apertura fuori dall'azienda*
  (predefinito no) e mai con lo sblocco automatico.

## Disinstallare Kripta
La disinstallazione cancella **tutta** la configurazione della postazione (tutti gli utenti, identità, keyfile, cache, criteri USB,
servizi, avvio automatico): una reinstallazione riparte da zero. Unità cifrate e VeraCrypt restano.
* Da Impostazioni › *Disinstalla Kripta…* (tutti i sistemi; sul Mac rimuove anche l'app), Windows *Impostazioni › App*, Linux
  `apt remove kripta` / `dnf remove kripta`.
* Si blocca se ci sono keyfile di unità personali mai salvati (la finestra offre *Salva il keyfile…*) o chiavi di ripristino non
  ancora consegnate al server. Se il computer ospita il server, i dati del server si cancellano solo con conferma esplicita.
* Silenziosa, senza domande e dati del server compresi: `uninstall.exe /S`, `apt remove`, `sudo kripta uninstall --purge --yes --force`.
  Controllo preventivo: `sudo kripta uninstall --check` (codice di uscita: 1 server, 2 keyfile, 4 chiavi in coda).
* Mac: i segreti della postazione sono in `/Library/Application Support/Kripta/secrets` (non più nel Portachiavi di Sistema).

## Cambiare archivio (es. da database integrato a SQL Server)
Arrestare il servizio, poi `kripta server storage migrate --db sqlserver --db-host … --db-name … --db-user …`: copia tutti i dati,
confronta i conteggi e aggiorna la configurazione. Il vecchio archivio resta intatto. Riavviare il servizio.

## Installare Kripta sulle postazioni aziendali
Il file `.kripta-config` viene importato durante l'installazione e poi **cancellato** (sovrascrittura e rimozione, senza cestino).

* **Windows:** mettere il file nella stessa cartella dell'installer e avviarlo, oppure scegliere il file quando l'installer lo chiede.
  L'installer mostra organizzazione, server e impronta del firmatario da confermare. Installazione silenziosa:
  `Kripta_2.3.2_x64-setup.exe /S /CONFIG=C:\percorso\acme.kripta-config /FINGERPRINT="348E 1CBD …"`.
* **macOS:** mettere il file nella stessa cartella di `Kripta-2.3.2.pkg` (anche via MDM) e installare il pacchetto.
  Registro: `/Library/Logs/Kripta/install.log`.
* **Linux:** installare il pacchetto, poi `sudo kripta setup --role client --mode enterprise --config acme.kripta-config`
  (chiede conferma dell'impronta; `--fingerprint "…"` o `--yes` per gli script).
* **Senza file all'installazione:** al primo avvio Kripta chiede *Client aziendale* e il file.

Dopo l'importazione la postazione si registra presso il server (se raggiungibile, altrimenti al primo avvio) e compare in *Postazioni*.
Verifica: `kripta setup --status`.

## Utente che ha dimenticato la password
1. L'utente apre Kripta, collega l'unità e sceglie **Sblocca → Ho dimenticato la password**.
   La finestra mostra il nome del computer e dell'unità; con “mostra” anche l'identificativo del volume.
2. **Verificare l'identità** dell'utente secondo la policy aziendale.
3. Nella console cercare per nome utente, computer, modello/numero di serie o ID volume. Se ci sono più righe per lo stesso volume,
   usare la **più recente** (ogni recupero genera una nuova chiave).
4. Premere **Chiave…**, indicare numero di ticket e motivazione, quindi **Mostra chiave**. L'operazione è registrata.
5. Dettare all'utente le 48 cifre. L'utente le inserisce, sceglie una nuova password e preme **Reimposta password**.
6. Kripta genera automaticamente una nuova chiave di ripristino e la deposita: la chiave dettata non è più valida.

## Messaggi frequenti sulle postazioni
| Messaggio | Causa | Azione |
|---|---|---|
| Token scaduto / esaurito / non valido | file usato oltre i limiti o token revocato | creare un nuovo token e reimportare il file |
| Postazione revocata | revocata nella console | nuovo file di configurazione (nuova registrazione) |
| Il certificato del server non corrisponde | certificato del server cambiato o intercettazione | verificare il server; se il certificato è stato rigenerato, distribuire nuovi file |
| Server non raggiungibile e nessuna autorizzazione valida in cache | unità con sblocco automatico, postazione offline oltre la cache | ricollegare la postazione alla rete aziendale, oppure recupero con la chiave |
| Il server non riconosce questa unità come aziendale | deposito della chiave non arrivato al server o unità di un'altra organizzazione | dalla postazione che l'ha cifrata: Impostazioni › invia ora; altrimenti verificare nella console |
| L'unità è stata aperta in sola lettura | criterio «solo unità aziendali» e unità non dell'organizzazione | comportamento voluto |
| Servizio Kripta Helper non attivo (Windows) | servizio fermo o disinstallato | `sc start KriptaHelper` oppure reinstallare Kripta |

## Uso personale
Senza server: profilo di cifratura scelto in Impostazioni › *Cifratura delle nuove unità*; nel profilo Massimo l'utente deve salvare
una copia del keyfile per aprire l'unità su altri computer. La chiave di ripristino viene mostrata all'utente alla fine della cifratura e solo lui la custodisce. L'Help Desk non
può recuperarla. Un PC personale può passare all'uso aziendale importando un `.kripta-config`; il contrario non è consentito.

## Comandi di amministrazione del server
```bash
kripta server user-add mario.bianchi          # operatore
kripta server user-add anna.verdi admin       # amministratore
kripta server user-disable mario.bianchi
kripta server service install|uninstall       # servizio di sistema del server
```
Configurazioni 1.x (`server_url` + token statico) restano accettate: `kripta server keygen`, `kripta server token`,
`kripta server keygen-sign`, `kripta server sign-config` come prima.
