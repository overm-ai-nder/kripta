# -*- coding: utf-8 -*-
"""Piè di pagina, banner e preferenze cookie, pagine Privacy / Cookie / Note legali dei siti bytenooks.

Uso tipico (da build.py di ogni sito):
    import site_legal as SL
    cfg = SL.Site(app='MarkAI', version='2.1.0', langs=[...], home=lambda l: '/', mail_subject='MarkAI',
                  fonts_google='Inter, JetBrains Mono', counter=True, app_privacy={...}, marks='...', fonts='...')
    SL.footer(cfg, lang, base)        → HTML del piè di pagina (come Obskura) con rimando a bytenooks.com
    SL.consent_html(lang, cookie_href)→ banner + finestra «Preferenze cookie» (script: consent.js)
    SL.privacy(cfg, lang) / SL.cookie(cfg, lang) / SL.legal(cfg, lang) → contenuto delle pagine

Testi: generici in 9 lingue (T); le parti specifiche di ogni app arrivano da cfg.
"""
from html import escape as e
from urllib.parse import quote

MAIL = 'contatti@bytenooks.com'
UPDATED_ISO = '2026-11-22'

T = {
'it': dict(
  back='← Torna a {app}', version='© 2026 {app} · Versione {version} · Gratuito', noversion='© 2026 {app}',
  f_aria='Informazioni legali', f_contacts='Contatti', f_privacy='Privacy', f_cookie='Cookie', f_legal='Note legali', f_prefs='Preferenze cookie',
  bn='Un’app di ByteNooks', bn_all='Tutte le app su bytenooks.com',
  ck_aria='Informativa sui cookie',
  ck_text='<b>Rispettiamo la tua privacy.</b> Questo sito non usa cookie di profilazione né strumenti di statistica o pubblicità: salva solo, nel tuo browser, la scelta che fai qui. Puoi cambiarla quando vuoi da «Preferenze cookie». Dettagli nella <a href="{href}">cookie policy</a>.',
  ck_all='Accetta tutti', ck_nec='Solo necessari', ck_custom='Personalizza', ck_title='Preferenze cookie',
  ck_necT='<b>Necessari</b> (sempre attivi)', ck_necP='Memoria tecnica del browser per ricordare questa scelta. Nessun dato inviato a terzi.',
  ck_statT='<b>Statistiche</b>', ck_statP='Al momento il sito non usa alcuno strumento di statistica: questa opzione non attiva nulla.',
  ck_mktT='<b>Marketing</b>', ck_mktP='Al momento il sito non usa pubblicità né tracciamento: questa opzione non attiva nulla.',
  ck_cancel='Annulla', ck_save='Salva le scelte',
  updated='Ultimo aggiornamento: 2 dicembre 2026',
  pv_title='Informativa sulla privacy',
  pv_intro='Questa informativa descrive come vengono trattati i dati personali di chi visita il sito di {app}, ai sensi del Regolamento (UE) 2016/679 («GDPR») e del D.lgs. 196/2003.',
  pv_h1='1. Titolare del trattamento',
  pv_p1='Il sito è curato a titolo personale e non commerciale {who}, che firma con lo pseudonimo <b>overminder</b>. Per qualsiasi richiesta sulla privacy scrivi a {mail}.',
  pv_h2='2. Dati raccolti dal sito',
  pv_static='Il sito è composto da pagine statiche. Non ci sono registrazioni, newsletter, strumenti di statistica, pubblicità o contenuti incorporati da terzi (video, mappe, social).',
  pv_host='<b>Dati di navigazione.</b> Il sito{files} è ospitato da Cloudflare, Inc. Come ogni servizio di hosting, per motivi di sicurezza e funzionamento Cloudflare registra l’indirizzo IP dei visitatori e alcuni dati tecnici della richiesta (data e ora, pagina o file, browser). Questi dati sono trattati da Cloudflare secondo la propria <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">informativa sulla privacy</a> e non vengono usati dal gestore del sito per statistiche o profilazione. La base giuridica è il legittimo interesse a rendere il sito disponibile e sicuro (art. 6.1.f GDPR).',
  pv_files=' con i file da scaricare',
  pv_fonts_self='<b>Caratteri tipografici.</b> Il sito usa i caratteri già presenti sul tuo dispositivo o serviti dal sito stesso, senza richieste a servizi esterni.',
  pv_fonts_google='<b>Caratteri tipografici.</b> I caratteri {fonts} sono caricati da Google Fonts (Google Ireland Ltd.): per scaricarli il browser invia a Google l’indirizzo IP e i dati tecnici della richiesta. Google dichiara di non usare questi dati per profilare gli utenti (<a href="https://policies.google.com/privacy" rel="noopener">informativa di Google</a>). La base giuridica è il legittimo interesse a mostrare il sito con una grafica leggibile (art. 6.1.f GDPR).',
  pv_counter='<b>Contatore dei download.</b> Il sito conta quante volte viene scaricato ogni file, solo come numero totale anonimo: non salva indirizzi IP né altri dati su chi scarica.',
  pv_local='<b>Preferenze.</b> {lang}La scelta fatta nel banner dei cookie è salvata solo nel tuo browser (memoria locale) e non viene trasmessa a nessuno. Vedi la <a href="{href}">cookie policy</a>.',
  pv_local_lang='La lingua scelta per il sito e la ',
  pv_form='<b>Modulo di contatto.</b> Se usi il modulo della sezione Contatti, l’indirizzo email, l’argomento, l’oggetto, il messaggio e l’eventuale allegato vengono inoltrati per email allo sviluppatore tramite il servizio di invio Resend (Resend Inc., Stati Uniti) e non vengono salvati sul sito. Servono solo a risponderti e restano nella casella di posta dello sviluppatore per il tempo necessario a gestire la richiesta. La base giuridica è la tua richiesta (art. 6.1.b GDPR).',
  pv_h3='3. L’applicazione {app}',
  pv_h4='4. Trasferimenti fuori dall’UE',
  pv_p6='Cloudflare{google} e Resend possono trattare dati negli Stati Uniti. Aderiscono all’EU-U.S. Data Privacy Framework o adottano le clausole contrattuali standard approvate dalla Commissione europea.',
  pv_google=', Google',
  pv_h5='5. Conservazione',
  pv_p7='I dati di navigazione sono conservati dal fornitore di hosting per il tempo indicato nella sua informativa. Le email ricevute dal modulo restano nella casella dello sviluppatore per il tempo necessario a rispondere. Le preferenze restano nel tuo browser finché non le cancelli.',
  pv_h6='6. I tuoi diritti',
  pv_p8='Puoi chiedere accesso, rettifica, cancellazione, limitazione od opposizione al trattamento scrivendo a {mail}, e puoi presentare reclamo al Garante per la protezione dei dati personali (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) o all’autorità di controllo del tuo Paese.',
  ckp_title='Cookie policy',
  ckp_intro='I cookie e le tecnologie simili (come la memoria locale del browser) sono piccoli dati che un sito salva sul tuo dispositivo. Questa pagina spiega quali usa il sito di {app}, secondo le Linee guida del Garante privacy del 10 giugno 2021.',
  ckp_h1='Cosa usa questo sito', th_name='Nome', th_type='Tipo', th_purpose='Scopo', th_duration='Durata',
  ck_type='Tecnico (memoria locale)', ck_purpose='Ricordare la scelta fatta nel banner sui cookie', ck_purpose_lang='Ricordare la lingua scelta per il sito', ck_duration='Fino a quando la cancelli',
  ckp_p1='Non usiamo cookie di profilazione, di statistica o di terze parti. Le categorie «Statistiche» e «Marketing» nelle preferenze sono predisposte per il futuro ma oggi <b>non attivano nulla</b>: se in futuro venissero introdotti strumenti di questo tipo, verranno attivati solo con il tuo consenso esplicito e questa pagina sarà aggiornata.',
  ckp_p2='Il servizio di hosting (Cloudflare) non imposta cookie di profilazione sulle pagine di questo sito.{google}',
  ckp_google=' Google Fonts, da cui arrivano i caratteri tipografici, non imposta cookie.',
  ckp_h2='Come gestire le preferenze', ckp_p3='Puoi rivedere la scelta in qualsiasi momento: {prefs}. Puoi anche cancellare i dati del sito dalle impostazioni del browser.', ckp_prefs='apri le preferenze cookie',
  ckp_h3='Contatti', ckp_p4='overminder, {whonom} — {mail}. Vedi anche l’<a href="{href}">informativa sulla privacy</a>.',
  lg_title='Note legali', lg_h1='Chi gestisce il sito',
  lg_p1='Questo sito è un progetto personale e <b>non commerciale</b>, curato {who}, che firma con lo pseudonimo <b>overminder</b>. Il sito non vende prodotti o servizi e non contiene pubblicità.',
  lg_p2='Contatti: {mail}', lg_h2='Natura del sito',
  lg_p3='Il sito non è una testata giornalistica e viene aggiornato senza periodicità; non costituisce quindi prodotto editoriale ai sensi della Legge 62/2001. I contenuti hanno scopo esclusivamente informativo su {app}.',
  lg_h_lic='Uso del software',
  lg_p_lic='{app} è distribuito gratuitamente e può essere scaricato e usato da chiunque. Il software è fornito «così com’è», senza garanzie di alcun tipo: lo sviluppatore non risponde di danni derivanti dal suo uso, nei limiti consentiti dalla legge. Usa solo le copie scaricate da questo sito.',
  lg_h_marks='Marchi',
  lg_p_marks='{marks} e gli altri nomi citati sono marchi dei rispettivi proprietari. Sono menzionati solo per indicare la compatibilità; {app} non è affiliato né approvato da questi soggetti.',
  lg_h_links='Contenuti, traduzioni e collegamenti',
  lg_p_links='Le informazioni del sito sono fornite in buona fede e possono contenere imprecisioni o non essere aggiornate. Le versioni in altre lingue sono traduzioni: in caso di differenze prevale il testo italiano. I collegamenti verso siti di terzi sono forniti per comodità: il gestore non ne controlla i contenuti e non ne è responsabile.',
  lg_p_rights='Testi, immagini e grafica del sito sono di overminder. Per segnalazioni, richieste di rimozione o violazioni scrivi a {mail}.',
  lg_h_fonts='Caratteri e risorse grafiche', who_app='dallo sviluppatore di {app}', who_nom='sviluppatore di {app}'),

'en': dict(
  back='← Back to {app}', version='© 2026 {app} · Version {version} · Free', noversion='© 2026 {app}',
  f_aria='Legal information', f_contacts='Contact', f_privacy='Privacy', f_cookie='Cookies', f_legal='Legal notice', f_prefs='Cookie preferences',
  bn='A ByteNooks app', bn_all='All apps at bytenooks.com',
  ck_aria='Cookie notice',
  ck_text='<b>We respect your privacy.</b> This site uses no profiling cookies, analytics or advertising: it only stores, in your browser, the choice you make here. You can change it at any time from “Cookie preferences”. Details in the <a href="{href}">cookie policy</a>.',
  ck_all='Accept all', ck_nec='Necessary only', ck_custom='Customise', ck_title='Cookie preferences',
  ck_necT='<b>Necessary</b> (always on)', ck_necP='Technical browser storage to remember this choice. No data is sent to third parties.',
  ck_statT='<b>Statistics</b>', ck_statP='The site currently uses no analytics tool: this option does not enable anything.',
  ck_mktT='<b>Marketing</b>', ck_mktP='The site currently uses no advertising or tracking: this option does not enable anything.',
  ck_cancel='Cancel', ck_save='Save choices',
  updated='Last updated: 2 December 2026',
  pv_title='Privacy policy',
  pv_intro='This policy explains how the personal data of visitors to the {app} website are processed, under Regulation (EU) 2016/679 (“GDPR”) and Italian Legislative Decree 196/2003.',
  pv_h1='1. Data controller',
  pv_p1='The site is run on a personal, non-commercial basis by {who}, who signs with the pseudonym <b>overminder</b>. For any privacy request write to {mail}.',
  pv_h2='2. Data collected by the site',
  pv_static='The site consists of static pages. There are no registrations, newsletters, analytics tools, advertising or embedded third-party content (videos, maps, social media).',
  pv_host='<b>Browsing data.</b> The site{files} is hosted by Cloudflare, Inc. Like any hosting service, for security and operational reasons Cloudflare logs visitors’ IP addresses and some technical request data (date and time, page or file, browser). This data is processed by Cloudflare under its own <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">privacy policy</a> and is not used by the site operator for statistics or profiling. The legal basis is the legitimate interest in keeping the site available and secure (Art. 6(1)(f) GDPR).',
  pv_files=', including the downloadable files,',
  pv_fonts_self='<b>Fonts.</b> The site uses fonts already on your device or served by the site itself, with no requests to external services.',
  pv_fonts_google='<b>Fonts.</b> The {fonts} fonts are loaded from Google Fonts (Google Ireland Ltd.): to download them your browser sends Google your IP address and technical request data. Google states that it does not use this data to profile users (<a href="https://policies.google.com/privacy" rel="noopener">Google privacy policy</a>). The legal basis is the legitimate interest in displaying the site legibly (Art. 6(1)(f) GDPR).',
  pv_counter='<b>Download counter.</b> The site counts how many times each file is downloaded, only as an anonymous total: no IP addresses or other data about who downloads are stored.',
  pv_local='<b>Preferences.</b> {lang}The choice made in the cookie banner is stored only in your browser (local storage) and is not sent to anyone. See the <a href="{href}">cookie policy</a>.',
  pv_local_lang='The language you choose for the site and t',
  pv_form='<b>Contact form.</b> If you use the form in the Contact section, your email address, topic, subject, message and any attachment are forwarded by email to the developer through the Resend sending service (Resend Inc., United States) and are not stored on the site. They are used only to reply to you and remain in the developer’s mailbox for as long as needed to handle the request. The legal basis is your request (Art. 6(1)(b) GDPR).',
  pv_h3='3. The {app} application',
  pv_h4='4. Transfers outside the EU',
  pv_p6='Cloudflare{google} and Resend may process data in the United States. They participate in the EU-U.S. Data Privacy Framework or use the standard contractual clauses approved by the European Commission.',
  pv_google=', Google',
  pv_h5='5. Retention',
  pv_p7='Browsing data is kept by the hosting provider for the period stated in its policy. Emails received through the form stay in the developer’s mailbox for as long as needed to reply. Preferences stay in your browser until you delete them.',
  pv_h6='6. Your rights',
  pv_p8='You can request access, rectification, erasure, restriction or objection by writing to {mail}, and you can lodge a complaint with the Italian Data Protection Authority (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) or the supervisory authority of your country.',
  ckp_title='Cookie policy',
  ckp_intro='Cookies and similar technologies (such as the browser’s local storage) are small pieces of data a site saves on your device. This page explains which ones the {app} website uses, following the Italian Data Protection Authority guidelines of 10 June 2021.',
  ckp_h1='What this site uses', th_name='Name', th_type='Type', th_purpose='Purpose', th_duration='Duration',
  ck_type='Technical (local storage)', ck_purpose='Remember the choice made in the cookie banner', ck_purpose_lang='Remember the language chosen for the site', ck_duration='Until you delete it',
  ckp_p1='We use no profiling, analytics or third-party cookies. The “Statistics” and “Marketing” categories in the preferences are prepared for the future but today <b>do not enable anything</b>: if such tools are ever introduced, they will be enabled only with your explicit consent and this page will be updated.',
  ckp_p2='The hosting service (Cloudflare) sets no profiling cookies on the pages of this site.{google}',
  ckp_google=' Google Fonts, which serves the fonts, sets no cookies.',
  ckp_h2='How to manage your preferences', ckp_p3='You can review your choice at any time: {prefs}. You can also delete the site data from your browser settings.', ckp_prefs='open the cookie preferences',
  ckp_h3='Contact', ckp_p4='overminder, {whonom} — {mail}. See also the <a href="{href}">privacy policy</a>.',
  lg_title='Legal notice', lg_h1='Who runs the site',
  lg_p1='This site is a personal, <b>non-commercial</b> project run by {who}, who signs with the pseudonym <b>overminder</b>. The site sells no products or services and contains no advertising.',
  lg_p2='Contact: {mail}', lg_h2='Nature of the site',
  lg_p3='The site is not a news publication and is updated irregularly; it is therefore not an editorial product under Italian Law 62/2001. Its content is purely informative about {app}.',
  lg_h_lic='Use of the software',
  lg_p_lic='{app} is distributed free of charge and anyone may download and use it. The software is provided “as is”, without warranties of any kind: to the extent permitted by law, the developer is not liable for damage arising from its use. Only use copies downloaded from this site.',
  lg_h_marks='Trademarks',
  lg_p_marks='{marks} and the other names mentioned are trademarks of their respective owners. They are mentioned only to indicate compatibility; {app} is not affiliated with or endorsed by them.',
  lg_h_links='Content, translations and links',
  lg_p_links='The information on this site is provided in good faith and may be inaccurate or out of date. Versions in other languages are translations: in case of differences the Italian text prevails. Links to third-party sites are provided for convenience: the operator does not control their content and is not responsible for it.',
  lg_p_rights='Texts, images and graphics on the site belong to overminder. For reports, removal requests or infringements write to {mail}.',
  lg_h_fonts='Fonts and graphic resources', who_app='the developer of {app}', who_nom='developer of {app}'),

'de': dict(
  back='← Zurück zu {app}', version='© 2026 {app} · Version {version} · Kostenlos', noversion='© 2026 {app}',
  f_aria='Rechtliche Hinweise', f_contacts='Kontakt', f_privacy='Datenschutz', f_cookie='Cookies', f_legal='Impressum', f_prefs='Cookie-Einstellungen',
  bn='Eine App von ByteNooks', bn_all='Alle Apps auf bytenooks.com',
  ck_aria='Cookie-Hinweis',
  ck_text='<b>Wir respektieren deine Privatsphäre.</b> Diese Website verwendet keine Profiling-Cookies, keine Statistik- und keine Werbewerkzeuge: Sie speichert in deinem Browser nur die Wahl, die du hier triffst. Du kannst sie jederzeit unter „Cookie-Einstellungen“ ändern. Details in der <a href="{href}">Cookie-Richtlinie</a>.',
  ck_all='Alle akzeptieren', ck_nec='Nur notwendige', ck_custom='Anpassen', ck_title='Cookie-Einstellungen',
  ck_necT='<b>Notwendig</b> (immer aktiv)', ck_necP='Technischer Browserspeicher, um diese Wahl zu merken. Keine Daten an Dritte.',
  ck_statT='<b>Statistik</b>', ck_statP='Die Website nutzt derzeit kein Statistikwerkzeug: Diese Option aktiviert nichts.',
  ck_mktT='<b>Marketing</b>', ck_mktP='Die Website nutzt derzeit weder Werbung noch Tracking: Diese Option aktiviert nichts.',
  ck_cancel='Abbrechen', ck_save='Auswahl speichern',
  updated='Zuletzt aktualisiert: 2. Dezember 2026',
  pv_title='Datenschutzerklärung',
  pv_intro='Diese Erklärung beschreibt, wie personenbezogene Daten der Besucher der Website von {app} gemäß der Verordnung (EU) 2016/679 („DSGVO“) und dem italienischen Gesetzesdekret 196/2003 verarbeitet werden.',
  pv_h1='1. Verantwortlicher',
  pv_p1='Die Website wird privat und nicht kommerziell von {who} betrieben, der unter dem Pseudonym <b>overminder</b> auftritt. Für Datenschutzanfragen schreib an {mail}.',
  pv_h2='2. Von der Website erhobene Daten',
  pv_static='Die Website besteht aus statischen Seiten. Es gibt keine Registrierung, keinen Newsletter, keine Statistikwerkzeuge, keine Werbung und keine eingebetteten Inhalte Dritter (Videos, Karten, soziale Netzwerke).',
  pv_host='<b>Nutzungsdaten.</b> Die Website{files} wird von Cloudflare, Inc. gehostet. Wie jeder Hosting-Dienst protokolliert Cloudflare aus Sicherheits- und Betriebsgründen die IP-Adresse der Besucher und einige technische Daten der Anfrage (Datum und Uhrzeit, Seite oder Datei, Browser). Diese Daten verarbeitet Cloudflare gemäß seiner eigenen <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">Datenschutzerklärung</a>; der Betreiber nutzt sie nicht für Statistik oder Profiling. Rechtsgrundlage ist das berechtigte Interesse an einer verfügbaren und sicheren Website (Art. 6 Abs. 1 lit. f DSGVO).',
  pv_files=' samt den herunterladbaren Dateien',
  pv_fonts_self='<b>Schriften.</b> Die Website verwendet Schriften, die bereits auf deinem Gerät vorhanden sind oder von der Website selbst geliefert werden, ohne Anfragen an externe Dienste.',
  pv_fonts_google='<b>Schriften.</b> Die Schriften {fonts} werden von Google Fonts (Google Ireland Ltd.) geladen: Dazu übermittelt dein Browser Google die IP-Adresse und technische Daten der Anfrage. Google erklärt, diese Daten nicht zum Profiling zu verwenden (<a href="https://policies.google.com/privacy" rel="noopener">Datenschutzerklärung von Google</a>). Rechtsgrundlage ist das berechtigte Interesse an einer gut lesbaren Darstellung (Art. 6 Abs. 1 lit. f DSGVO).',
  pv_counter='<b>Download-Zähler.</b> Die Website zählt, wie oft jede Datei heruntergeladen wird, nur als anonyme Gesamtzahl: Es werden keine IP-Adressen oder anderen Daten über die Herunterladenden gespeichert.',
  pv_local='<b>Einstellungen.</b> {lang}Die Wahl im Cookie-Banner wird nur in deinem Browser (lokaler Speicher) gespeichert und an niemanden übermittelt. Siehe die <a href="{href}">Cookie-Richtlinie</a>.',
  pv_local_lang='Die gewählte Sprache der Website und d',
  pv_form='<b>Kontaktformular.</b> Wenn du das Formular im Bereich Kontakt nutzt, werden E-Mail-Adresse, Thema, Betreff, Nachricht und ein eventueller Anhang über den Versanddienst Resend (Resend Inc., USA) per E-Mail an den Entwickler weitergeleitet und nicht auf der Website gespeichert. Sie dienen nur der Antwort und bleiben so lange im Postfach des Entwicklers, wie es zur Bearbeitung nötig ist. Rechtsgrundlage ist deine Anfrage (Art. 6 Abs. 1 lit. b DSGVO).',
  pv_h3='3. Die Anwendung {app}',
  pv_h4='4. Übermittlungen außerhalb der EU',
  pv_p6='Cloudflare{google} und Resend können Daten in den USA verarbeiten. Sie nehmen am EU-U.S. Data Privacy Framework teil oder verwenden die von der Europäischen Kommission genehmigten Standardvertragsklauseln.',
  pv_google=', Google',
  pv_h5='5. Speicherdauer',
  pv_p7='Nutzungsdaten speichert der Hosting-Anbieter so lange, wie in seiner Erklärung angegeben. E-Mails aus dem Formular bleiben so lange im Postfach des Entwicklers, wie es für die Antwort nötig ist. Einstellungen bleiben in deinem Browser, bis du sie löschst.',
  pv_h6='6. Deine Rechte',
  pv_p8='Du kannst Auskunft, Berichtigung, Löschung, Einschränkung oder Widerspruch verlangen, indem du an {mail} schreibst, und dich bei der italienischen Datenschutzbehörde (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) oder der Aufsichtsbehörde deines Landes beschweren.',
  ckp_title='Cookie-Richtlinie',
  ckp_intro='Cookies und ähnliche Technologien (etwa der lokale Speicher des Browsers) sind kleine Daten, die eine Website auf deinem Gerät ablegt. Diese Seite erklärt, welche die Website von {app} verwendet, gemäß den Leitlinien der italienischen Datenschutzbehörde vom 10. Juni 2021.',
  ckp_h1='Was diese Website verwendet', th_name='Name', th_type='Art', th_purpose='Zweck', th_duration='Dauer',
  ck_type='Technisch (lokaler Speicher)', ck_purpose='Die Wahl im Cookie-Banner merken', ck_purpose_lang='Die gewählte Sprache der Website merken', ck_duration='Bis du ihn löschst',
  ckp_p1='Wir verwenden keine Profiling-, Statistik- oder Drittanbieter-Cookies. Die Kategorien „Statistik“ und „Marketing“ sind für die Zukunft vorbereitet, <b>aktivieren derzeit aber nichts</b>: Sollten solche Werkzeuge eingeführt werden, werden sie nur mit deiner ausdrücklichen Einwilligung aktiviert und diese Seite wird aktualisiert.',
  ckp_p2='Der Hosting-Dienst (Cloudflare) setzt auf den Seiten dieser Website keine Profiling-Cookies.{google}',
  ckp_google=' Google Fonts, von dem die Schriften stammen, setzt keine Cookies.',
  ckp_h2='Einstellungen verwalten', ckp_p3='Du kannst deine Wahl jederzeit ändern: {prefs}. Du kannst die Website-Daten auch in den Browsereinstellungen löschen.', ckp_prefs='Cookie-Einstellungen öffnen',
  ckp_h3='Kontakt', ckp_p4='overminder, {whonom} — {mail}. Siehe auch die <a href="{href}">Datenschutzerklärung</a>.',
  lg_title='Impressum', lg_h1='Wer die Website betreibt',
  lg_p1='Diese Website ist ein privates, <b>nicht kommerzielles</b> Projekt von {who}, der unter dem Pseudonym <b>overminder</b> auftritt. Die Website verkauft keine Produkte oder Dienste und enthält keine Werbung.',
  lg_p2='Kontakt: {mail}', lg_h2='Art der Website',
  lg_p3='Die Website ist keine journalistische Publikation und wird unregelmäßig aktualisiert; sie ist daher kein redaktionelles Produkt im Sinne des italienischen Gesetzes 62/2001. Die Inhalte dienen ausschließlich der Information über {app}.',
  lg_h_lic='Nutzung der Software',
  lg_p_lic='{app} wird kostenlos verteilt und darf von allen heruntergeladen und genutzt werden. Die Software wird „wie besehen“ ohne jegliche Gewährleistung bereitgestellt: Soweit gesetzlich zulässig, haftet der Entwickler nicht für Schäden aus ihrer Nutzung. Verwende nur Kopien von dieser Website.',
  lg_h_marks='Marken',
  lg_p_marks='{marks} und die anderen genannten Namen sind Marken ihrer jeweiligen Inhaber. Sie werden nur zur Angabe der Kompatibilität genannt; {app} ist mit ihnen weder verbunden noch von ihnen unterstützt.',
  lg_h_links='Inhalte, Übersetzungen und Links',
  lg_p_links='Die Informationen werden nach bestem Wissen bereitgestellt und können ungenau oder veraltet sein. Fassungen in anderen Sprachen sind Übersetzungen: Bei Abweichungen gilt der italienische Text. Links zu Websites Dritter dienen der Bequemlichkeit: Der Betreiber kontrolliert deren Inhalte nicht und haftet nicht dafür.',
  lg_p_rights='Texte, Bilder und Grafiken der Website gehören overminder. Für Hinweise, Löschanfragen oder Rechtsverletzungen schreib an {mail}.',
  lg_h_fonts='Schriften und Grafiken', who_app='dem Entwickler von {app}', who_nom='Entwickler von {app}'),

'es': dict(
  back='← Volver a {app}', version='© 2026 {app} · Versión {version} · Gratuito', noversion='© 2026 {app}',
  f_aria='Información legal', f_contacts='Contacto', f_privacy='Privacidad', f_cookie='Cookies', f_legal='Aviso legal', f_prefs='Preferencias de cookies',
  bn='Una app de ByteNooks', bn_all='Todas las apps en bytenooks.com',
  ck_aria='Aviso de cookies',
  ck_text='<b>Respetamos tu privacidad.</b> Este sitio no usa cookies de perfilado ni herramientas de estadística o publicidad: solo guarda, en tu navegador, la elección que hagas aquí. Puedes cambiarla cuando quieras desde «Preferencias de cookies». Detalles en la <a href="{href}">política de cookies</a>.',
  ck_all='Aceptar todas', ck_nec='Solo necesarias', ck_custom='Personalizar', ck_title='Preferencias de cookies',
  ck_necT='<b>Necesarias</b> (siempre activas)', ck_necP='Memoria técnica del navegador para recordar esta elección. No se envían datos a terceros.',
  ck_statT='<b>Estadísticas</b>', ck_statP='Por ahora el sitio no usa ninguna herramienta de estadística: esta opción no activa nada.',
  ck_mktT='<b>Marketing</b>', ck_mktP='Por ahora el sitio no usa publicidad ni seguimiento: esta opción no activa nada.',
  ck_cancel='Cancelar', ck_save='Guardar elección',
  updated='Última actualización: 2 de diciembre de 2026',
  pv_title='Política de privacidad',
  pv_intro='Esta política describe cómo se tratan los datos personales de quienes visitan el sitio de {app}, conforme al Reglamento (UE) 2016/679 («RGPD») y al Decreto Legislativo italiano 196/2003.',
  pv_h1='1. Responsable del tratamiento',
  pv_p1='El sitio lo gestiona a título personal y sin fines comerciales {who}, que firma con el seudónimo <b>overminder</b>. Para cualquier solicitud sobre privacidad escribe a {mail}.',
  pv_h2='2. Datos recogidos por el sitio',
  pv_static='El sitio está formado por páginas estáticas. No hay registros, boletines, herramientas de estadística, publicidad ni contenidos incrustados de terceros (vídeos, mapas, redes sociales).',
  pv_host='<b>Datos de navegación.</b> El sitio{files} está alojado en Cloudflare, Inc. Como todo servicio de alojamiento, por motivos de seguridad y funcionamiento Cloudflare registra la dirección IP de los visitantes y algunos datos técnicos de la solicitud (fecha y hora, página o archivo, navegador). Cloudflare trata estos datos según su propia <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">política de privacidad</a> y el gestor del sitio no los usa para estadísticas ni perfilado. La base jurídica es el interés legítimo en mantener el sitio disponible y seguro (art. 6.1.f RGPD).',
  pv_files=', con los archivos descargables,',
  pv_fonts_self='<b>Tipografías.</b> El sitio usa las tipografías ya presentes en tu dispositivo o servidas por el propio sitio, sin solicitudes a servicios externos.',
  pv_fonts_google='<b>Tipografías.</b> Las tipografías {fonts} se cargan desde Google Fonts (Google Ireland Ltd.): para descargarlas el navegador envía a Google la dirección IP y los datos técnicos de la solicitud. Google declara que no usa estos datos para perfilar a los usuarios (<a href="https://policies.google.com/privacy" rel="noopener">política de Google</a>). La base jurídica es el interés legítimo en mostrar el sitio de forma legible (art. 6.1.f RGPD).',
  pv_counter='<b>Contador de descargas.</b> El sitio cuenta cuántas veces se descarga cada archivo, solo como total anónimo: no guarda direcciones IP ni otros datos de quien descarga.',
  pv_local='<b>Preferencias.</b> {lang}La elección hecha en el aviso de cookies se guarda solo en tu navegador (almacenamiento local) y no se transmite a nadie. Consulta la <a href="{href}">política de cookies</a>.',
  pv_local_lang='El idioma elegido para el sitio y l',
  pv_form='<b>Formulario de contacto.</b> Si usas el formulario de la sección Contacto, tu correo, el tema, el asunto, el mensaje y el posible adjunto se envían por correo al desarrollador mediante el servicio Resend (Resend Inc., Estados Unidos) y no se guardan en el sitio. Solo sirven para responderte y permanecen en el buzón del desarrollador el tiempo necesario para gestionar la solicitud. La base jurídica es tu solicitud (art. 6.1.b RGPD).',
  pv_h3='3. La aplicación {app}',
  pv_h4='4. Transferencias fuera de la UE',
  pv_p6='Cloudflare{google} y Resend pueden tratar datos en Estados Unidos. Participan en el EU-U.S. Data Privacy Framework o aplican las cláusulas contractuales tipo aprobadas por la Comisión Europea.',
  pv_google=', Google',
  pv_h5='5. Conservación',
  pv_p7='Los datos de navegación los conserva el proveedor de alojamiento durante el plazo indicado en su política. Los correos recibidos por el formulario permanecen en el buzón del desarrollador el tiempo necesario para responder. Las preferencias quedan en tu navegador hasta que las borres.',
  pv_h6='6. Tus derechos',
  pv_p8='Puedes solicitar acceso, rectificación, supresión, limitación u oposición escribiendo a {mail}, y presentar una reclamación ante la autoridad italiana de protección de datos (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) o la autoridad de control de tu país.',
  ckp_title='Política de cookies',
  ckp_intro='Las cookies y tecnologías similares (como el almacenamiento local del navegador) son pequeños datos que un sitio guarda en tu dispositivo. Esta página explica cuáles usa el sitio de {app}, según las directrices de la autoridad italiana de protección de datos del 10 de junio de 2021.',
  ckp_h1='Qué usa este sitio', th_name='Nombre', th_type='Tipo', th_purpose='Finalidad', th_duration='Duración',
  ck_type='Técnico (almacenamiento local)', ck_purpose='Recordar la elección hecha en el aviso de cookies', ck_purpose_lang='Recordar el idioma elegido para el sitio', ck_duration='Hasta que lo borres',
  ckp_p1='No usamos cookies de perfilado, de estadística ni de terceros. Las categorías «Estadísticas» y «Marketing» están preparadas para el futuro pero hoy <b>no activan nada</b>: si alguna vez se introducen herramientas de este tipo, se activarán solo con tu consentimiento explícito y esta página se actualizará.',
  ckp_p2='El servicio de alojamiento (Cloudflare) no instala cookies de perfilado en las páginas de este sitio.{google}',
  ckp_google=' Google Fonts, que sirve las tipografías, no instala cookies.',
  ckp_h2='Cómo gestionar tus preferencias', ckp_p3='Puedes revisar tu elección en cualquier momento: {prefs}. También puedes borrar los datos del sitio desde la configuración del navegador.', ckp_prefs='abrir las preferencias de cookies',
  ckp_h3='Contacto', ckp_p4='overminder, {whonom} — {mail}. Consulta también la <a href="{href}">política de privacidad</a>.',
  lg_title='Aviso legal', lg_h1='Quién gestiona el sitio',
  lg_p1='Este sitio es un proyecto personal y <b>no comercial</b>, gestionado por {who}, que firma con el seudónimo <b>overminder</b>. El sitio no vende productos ni servicios y no contiene publicidad.',
  lg_p2='Contacto: {mail}', lg_h2='Naturaleza del sitio',
  lg_p3='El sitio no es un medio periodístico y se actualiza sin periodicidad; por tanto no es un producto editorial según la Ley italiana 62/2001. Sus contenidos son exclusivamente informativos sobre {app}.',
  lg_h_lic='Uso del software',
  lg_p_lic='{app} se distribuye gratuitamente y cualquiera puede descargarlo y usarlo. El software se ofrece «tal cual», sin garantías de ningún tipo: en la medida permitida por la ley, el desarrollador no responde de los daños derivados de su uso. Usa solo copias descargadas de este sitio.',
  lg_h_marks='Marcas',
  lg_p_marks='{marks} y los demás nombres citados son marcas de sus respectivos propietarios. Se mencionan solo para indicar la compatibilidad; {app} no está afiliado a ellos ni cuenta con su aprobación.',
  lg_h_links='Contenidos, traducciones y enlaces',
  lg_p_links='La información del sitio se ofrece de buena fe y puede contener imprecisiones o no estar actualizada. Las versiones en otros idiomas son traducciones: en caso de diferencias prevalece el texto italiano. Los enlaces a sitios de terceros se ofrecen por comodidad: el gestor no controla sus contenidos ni es responsable de ellos.',
  lg_p_rights='Los textos, imágenes y gráficos del sitio pertenecen a overminder. Para avisos, solicitudes de retirada o infracciones escribe a {mail}.',
  lg_h_fonts='Tipografías y recursos gráficos', who_app='el desarrollador de {app}', who_nom='desarrollador de {app}'),

'fr': dict(
  back='← Retour à {app}', version='© 2026 {app} · Version {version} · Gratuit', noversion='© 2026 {app}',
  f_aria='Informations légales', f_contacts='Contact', f_privacy='Confidentialité', f_cookie='Cookies', f_legal='Mentions légales', f_prefs='Préférences cookies',
  bn='Une app ByteNooks', bn_all='Toutes les apps sur bytenooks.com',
  ck_aria='Information sur les cookies',
  ck_text='<b>Nous respectons votre vie privée.</b> Ce site n’utilise ni cookies de profilage ni outils de statistiques ou de publicité : il enregistre seulement, dans votre navigateur, le choix que vous faites ici. Vous pouvez le modifier à tout moment depuis « Préférences cookies ». Détails dans la <a href="{href}">politique relative aux cookies</a>.',
  ck_all='Tout accepter', ck_nec='Nécessaires uniquement', ck_custom='Personnaliser', ck_title='Préférences cookies',
  ck_necT='<b>Nécessaires</b> (toujours actifs)', ck_necP='Mémoire technique du navigateur pour retenir ce choix. Aucune donnée envoyée à des tiers.',
  ck_statT='<b>Statistiques</b>', ck_statP='Le site n’utilise actuellement aucun outil de statistiques : cette option n’active rien.',
  ck_mktT='<b>Marketing</b>', ck_mktP='Le site n’utilise actuellement ni publicité ni suivi : cette option n’active rien.',
  ck_cancel='Annuler', ck_save='Enregistrer mes choix',
  updated='Dernière mise à jour : 2 décembre 2026',
  pv_title='Politique de confidentialité',
  pv_intro='Cette politique décrit comment sont traitées les données personnelles des visiteurs du site de {app}, conformément au Règlement (UE) 2016/679 (« RGPD ») et au décret législatif italien 196/2003.',
  pv_h1='1. Responsable du traitement',
  pv_p1='Le site est géré à titre personnel et non commercial par {who}, qui signe sous le pseudonyme <b>overminder</b>. Pour toute demande relative à la vie privée, écrivez à {mail}.',
  pv_h2='2. Données collectées par le site',
  pv_static='Le site est composé de pages statiques. Il n’y a ni inscription, ni newsletter, ni outil de statistiques, ni publicité, ni contenu tiers intégré (vidéos, cartes, réseaux sociaux).',
  pv_host='<b>Données de navigation.</b> Le site{files} est hébergé par Cloudflare, Inc. Comme tout hébergeur, pour des raisons de sécurité et de fonctionnement, Cloudflare enregistre l’adresse IP des visiteurs et certaines données techniques de la requête (date et heure, page ou fichier, navigateur). Ces données sont traitées par Cloudflare selon sa propre <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">politique de confidentialité</a> et ne sont pas utilisées par l’éditeur du site à des fins de statistiques ou de profilage. La base juridique est l’intérêt légitime à maintenir le site disponible et sûr (art. 6.1.f RGPD).',
  pv_files=', avec les fichiers à télécharger,',
  pv_fonts_self='<b>Polices de caractères.</b> Le site utilise les polices déjà présentes sur votre appareil ou servies par le site lui-même, sans requête vers des services externes.',
  pv_fonts_google='<b>Polices de caractères.</b> Les polices {fonts} sont chargées depuis Google Fonts (Google Ireland Ltd.) : pour les télécharger, votre navigateur transmet à Google votre adresse IP et les données techniques de la requête. Google déclare ne pas utiliser ces données pour profiler les utilisateurs (<a href="https://policies.google.com/privacy" rel="noopener">politique de Google</a>). La base juridique est l’intérêt légitime à afficher le site de façon lisible (art. 6.1.f RGPD).',
  pv_counter='<b>Compteur de téléchargements.</b> Le site compte combien de fois chaque fichier est téléchargé, uniquement sous forme de total anonyme : aucune adresse IP ni autre donnée sur les personnes qui téléchargent n’est enregistrée.',
  pv_local='<b>Préférences.</b> {lang}Le choix fait dans le bandeau cookies est enregistré uniquement dans votre navigateur (stockage local) et n’est transmis à personne. Voir la <a href="{href}">politique relative aux cookies</a>.',
  pv_local_lang='La langue choisie pour le site et l',
  pv_form='<b>Formulaire de contact.</b> Si vous utilisez le formulaire de la section Contact, votre adresse e-mail, le sujet, l’objet, le message et l’éventuelle pièce jointe sont transmis par e-mail au développeur via le service d’envoi Resend (Resend Inc., États-Unis) et ne sont pas enregistrés sur le site. Ils servent uniquement à vous répondre et restent dans la boîte du développeur le temps nécessaire au traitement de la demande. La base juridique est votre demande (art. 6.1.b RGPD).',
  pv_h3='3. L’application {app}',
  pv_h4='4. Transferts hors de l’UE',
  pv_p6='Cloudflare{google} et Resend peuvent traiter des données aux États-Unis. Ils adhèrent à l’EU-U.S. Data Privacy Framework ou appliquent les clauses contractuelles types approuvées par la Commission européenne.',
  pv_google=', Google',
  pv_h5='5. Conservation',
  pv_p7='Les données de navigation sont conservées par l’hébergeur pendant la durée indiquée dans sa politique. Les e-mails reçus via le formulaire restent dans la boîte du développeur le temps nécessaire pour répondre. Les préférences restent dans votre navigateur jusqu’à ce que vous les supprimiez.',
  pv_h6='6. Vos droits',
  pv_p8='Vous pouvez demander l’accès, la rectification, l’effacement, la limitation ou vous opposer au traitement en écrivant à {mail}, et introduire une réclamation auprès de l’autorité italienne de protection des données (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) ou de l’autorité de contrôle de votre pays.',
  ckp_title='Politique relative aux cookies',
  ckp_intro='Les cookies et technologies similaires (comme le stockage local du navigateur) sont de petites données qu’un site enregistre sur votre appareil. Cette page explique lesquels utilise le site de {app}, conformément aux lignes directrices de l’autorité italienne de protection des données du 10 juin 2021.',
  ckp_h1='Ce que ce site utilise', th_name='Nom', th_type='Type', th_purpose='Finalité', th_duration='Durée',
  ck_type='Technique (stockage local)', ck_purpose='Retenir le choix fait dans le bandeau cookies', ck_purpose_lang='Retenir la langue choisie pour le site', ck_duration='Jusqu’à sa suppression',
  ckp_p1='Nous n’utilisons ni cookies de profilage, ni cookies de statistiques, ni cookies tiers. Les catégories « Statistiques » et « Marketing » sont prévues pour l’avenir mais <b>n’activent rien</b> aujourd’hui : si de tels outils étaient introduits, ils ne seraient activés qu’avec votre consentement explicite et cette page serait mise à jour.',
  ckp_p2='L’hébergeur (Cloudflare) ne dépose aucun cookie de profilage sur les pages de ce site.{google}',
  ckp_google=' Google Fonts, qui fournit les polices, ne dépose pas de cookies.',
  ckp_h2='Gérer vos préférences', ckp_p3='Vous pouvez revoir votre choix à tout moment : {prefs}. Vous pouvez aussi supprimer les données du site dans les réglages du navigateur.', ckp_prefs='ouvrir les préférences cookies',
  ckp_h3='Contact', ckp_p4='overminder, {whonom} — {mail}. Voir aussi la <a href="{href}">politique de confidentialité</a>.',
  lg_title='Mentions légales', lg_h1='Qui gère le site',
  lg_p1='Ce site est un projet personnel et <b>non commercial</b>, géré par {who}, qui signe sous le pseudonyme <b>overminder</b>. Le site ne vend ni produits ni services et ne contient pas de publicité.',
  lg_p2='Contact : {mail}', lg_h2='Nature du site',
  lg_p3='Le site n’est pas un organe de presse et est mis à jour sans périodicité ; il ne constitue donc pas un produit éditorial au sens de la loi italienne 62/2001. Son contenu est purement informatif sur {app}.',
  lg_h_lic='Utilisation du logiciel',
  lg_p_lic='{app} est distribué gratuitement et chacun peut le télécharger et l’utiliser. Le logiciel est fourni « tel quel », sans garantie d’aucune sorte : dans les limites permises par la loi, le développeur n’est pas responsable des dommages liés à son utilisation. N’utilisez que des copies téléchargées depuis ce site.',
  lg_h_marks='Marques',
  lg_p_marks='{marks} et les autres noms cités sont des marques de leurs propriétaires respectifs. Ils ne sont mentionnés que pour indiquer la compatibilité ; {app} n’est ni affilié à ces sociétés ni approuvé par elles.',
  lg_h_links='Contenus, traductions et liens',
  lg_p_links='Les informations du site sont fournies de bonne foi et peuvent être imprécises ou dépassées. Les versions dans d’autres langues sont des traductions : en cas de divergence, le texte italien prévaut. Les liens vers des sites tiers sont fournis pour votre commodité : l’éditeur n’en contrôle pas le contenu et n’en est pas responsable.',
  lg_p_rights='Les textes, images et graphismes du site appartiennent à overminder. Pour tout signalement, demande de retrait ou violation, écrivez à {mail}.',
  lg_h_fonts='Polices et ressources graphiques', who_app='le développeur de {app}', who_nom='développeur de {app}'),

'ru': dict(
  back='← Назад к {app}', version='© 2026 {app} · Версия {version} · Бесплатно', noversion='© 2026 {app}',
  f_aria='Правовая информация', f_contacts='Контакты', f_privacy='Конфиденциальность', f_cookie='Cookie', f_legal='Правовая информация', f_prefs='Настройки cookie',
  bn='Приложение ByteNooks', bn_all='Все приложения на bytenooks.com',
  ck_aria='Уведомление о cookie',
  ck_text='<b>Мы уважаем вашу конфиденциальность.</b> Сайт не использует профилирующие cookie, инструменты статистики или рекламы: в вашем браузере сохраняется только выбор, сделанный здесь. Его можно изменить в любой момент в разделе «Настройки cookie». Подробнее — в <a href="{href}">политике cookie</a>.',
  ck_all='Принять все', ck_nec='Только необходимые', ck_custom='Настроить', ck_title='Настройки cookie',
  ck_necT='<b>Необходимые</b> (всегда включены)', ck_necP='Техническое хранилище браузера, чтобы запомнить этот выбор. Данные третьим лицам не передаются.',
  ck_statT='<b>Статистика</b>', ck_statP='Сейчас сайт не использует инструменты статистики: эта опция ничего не включает.',
  ck_mktT='<b>Маркетинг</b>', ck_mktP='Сейчас сайт не использует рекламу и отслеживание: эта опция ничего не включает.',
  ck_cancel='Отмена', ck_save='Сохранить выбор',
  updated='Последнее обновление: 2 декабря 2026 г.',
  pv_title='Политика конфиденциальности',
  pv_intro='Эта политика описывает, как обрабатываются персональные данные посетителей сайта {app} в соответствии с Регламентом (ЕС) 2016/679 («GDPR») и законодательным декретом Италии 196/2003.',
  pv_h1='1. Оператор данных',
  pv_p1='Сайт ведёт в личном некоммерческом качестве {who}, подписывающийся псевдонимом <b>overminder</b>. По любым вопросам конфиденциальности пишите на {mail}.',
  pv_h2='2. Какие данные собирает сайт',
  pv_static='Сайт состоит из статических страниц. Здесь нет регистрации, рассылок, инструментов статистики, рекламы и встроенного контента третьих сторон (видео, карты, соцсети).',
  pv_host='<b>Данные о посещении.</b> Сайт{files} размещён у Cloudflare, Inc. Как и любой хостинг, по соображениям безопасности и работоспособности Cloudflare записывает IP-адреса посетителей и некоторые технические данные запроса (дата и время, страница или файл, браузер). Эти данные Cloudflare обрабатывает согласно своей <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">политике конфиденциальности</a>; владелец сайта не использует их для статистики или профилирования. Правовое основание — законный интерес в доступности и безопасности сайта (ст. 6(1)(f) GDPR).',
  pv_files=' вместе с файлами для загрузки',
  pv_fonts_self='<b>Шрифты.</b> Сайт использует шрифты, уже имеющиеся на вашем устройстве или предоставляемые самим сайтом, без запросов к внешним сервисам.',
  pv_fonts_google='<b>Шрифты.</b> Шрифты {fonts} загружаются из Google Fonts (Google Ireland Ltd.): для этого браузер передаёт Google IP-адрес и технические данные запроса. Google заявляет, что не использует эти данные для профилирования (<a href="https://policies.google.com/privacy" rel="noopener">политика Google</a>). Правовое основание — законный интерес в удобочитаемом оформлении сайта (ст. 6(1)(f) GDPR).',
  pv_counter='<b>Счётчик загрузок.</b> Сайт считает, сколько раз скачан каждый файл, только в виде анонимного общего числа: IP-адреса и другие данные о скачивающих не сохраняются.',
  pv_local='<b>Настройки.</b> {lang}Выбор в баннере cookie сохраняется только в вашем браузере (локальное хранилище) и никому не передаётся. См. <a href="{href}">политику cookie</a>.',
  pv_local_lang='Выбранный язык сайта и ',
  pv_form='<b>Форма обратной связи.</b> Если вы пользуетесь формой в разделе «Контакты», ваш e-mail, тема, заголовок, сообщение и вложение пересылаются разработчику по электронной почте через сервис Resend (Resend Inc., США) и не сохраняются на сайте. Они нужны только для ответа и хранятся в почтовом ящике разработчика столько, сколько требуется для обработки запроса. Правовое основание — ваш запрос (ст. 6(1)(b) GDPR).',
  pv_h3='3. Приложение {app}',
  pv_h4='4. Передача данных за пределы ЕС',
  pv_p6='Cloudflare{google} и Resend могут обрабатывать данные в США. Они участвуют в EU-U.S. Data Privacy Framework или применяют стандартные договорные положения, утверждённые Европейской комиссией.',
  pv_google=', Google',
  pv_h5='5. Сроки хранения',
  pv_p7='Данные о посещении хранятся хостинг-провайдером в течение срока, указанного в его политике. Письма из формы остаются в ящике разработчика столько, сколько нужно для ответа. Настройки остаются в вашем браузере, пока вы их не удалите.',
  pv_h6='6. Ваши права',
  pv_p8='Вы можете запросить доступ, исправление, удаление, ограничение обработки или возразить против неё, написав на {mail}, а также подать жалобу в итальянский орган по защите данных (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) или надзорный орган своей страны.',
  ckp_title='Политика cookie',
  ckp_intro='Cookie и похожие технологии (например, локальное хранилище браузера) — это небольшие данные, которые сайт сохраняет на вашем устройстве. Здесь объясняется, какие из них использует сайт {app}, согласно рекомендациям итальянского органа по защите данных от 10 июня 2021 г.',
  ckp_h1='Что использует сайт', th_name='Имя', th_type='Тип', th_purpose='Назначение', th_duration='Срок',
  ck_type='Технический (локальное хранилище)', ck_purpose='Запомнить выбор в баннере cookie', ck_purpose_lang='Запомнить выбранный язык сайта', ck_duration='Пока вы не удалите',
  ckp_p1='Мы не используем профилирующие, статистические и сторонние cookie. Категории «Статистика» и «Маркетинг» подготовлены на будущее, но сейчас <b>ничего не включают</b>: если такие инструменты появятся, они будут включаться только с вашего явного согласия, а эта страница будет обновлена.',
  ckp_p2='Хостинг (Cloudflare) не устанавливает профилирующих cookie на страницах сайта.{google}',
  ckp_google=' Google Fonts, откуда загружаются шрифты, не устанавливает cookie.',
  ckp_h2='Как управлять настройками', ckp_p3='Вы можете изменить выбор в любой момент: {prefs}. Также можно удалить данные сайта в настройках браузера.', ckp_prefs='открыть настройки cookie',
  ckp_h3='Контакты', ckp_p4='overminder, {whonom} — {mail}. См. также <a href="{href}">политику конфиденциальности</a>.',
  lg_title='Правовая информация', lg_h1='Кто ведёт сайт',
  lg_p1='Этот сайт — личный <b>некоммерческий</b> проект, который ведёт {who} под псевдонимом <b>overminder</b>. Сайт не продаёт товары или услуги и не содержит рекламы.',
  lg_p2='Контакты: {mail}', lg_h2='Характер сайта',
  lg_p3='Сайт не является СМИ и обновляется нерегулярно, поэтому не считается редакционным продуктом по итальянскому закону 62/2001. Материалы носят исключительно информационный характер о {app}.',
  lg_h_lic='Использование программы',
  lg_p_lic='{app} распространяется бесплатно; скачивать и использовать его может любой. Программа предоставляется «как есть», без каких-либо гарантий: в пределах, допустимых законом, разработчик не отвечает за ущерб от её использования. Используйте только копии, скачанные с этого сайта.',
  lg_h_marks='Товарные знаки',
  lg_p_marks='{marks} и другие упомянутые названия — товарные знаки соответствующих владельцев. Они упомянуты только для указания совместимости; {app} не связан с ними и не одобрен ими.',
  lg_h_links='Материалы, переводы и ссылки',
  lg_p_links='Информация на сайте предоставляется добросовестно и может быть неточной или устаревшей. Версии на других языках — переводы: при расхождениях действует итальянский текст. Ссылки на сторонние сайты даны для удобства: владелец не контролирует их содержание и не отвечает за него.',
  lg_p_rights='Тексты, изображения и графика сайта принадлежат overminder. По вопросам нарушений и удаления материалов пишите на {mail}.',
  lg_h_fonts='Шрифты и графические ресурсы', who_app='разработчик {app}', who_nom='разработчик {app}'),

'zh': dict(
  back='← 返回 {app}', version='© 2026 {app} · 版本 {version} · 免费', noversion='© 2026 {app}',
  f_aria='法律信息', f_contacts='联系', f_privacy='隐私', f_cookie='Cookie', f_legal='法律声明', f_prefs='Cookie 偏好',
  bn='ByteNooks 出品', bn_all='在 bytenooks.com 查看全部应用',
  ck_aria='Cookie 通知',
  ck_text='<b>我们尊重你的隐私。</b>本网站不使用画像 Cookie，也不使用统计或广告工具：只在你的浏览器中保存你在这里所做的选择。你可以随时在“Cookie 偏好”中更改。详情见 <a href="{href}">Cookie 政策</a>。',
  ck_all='全部接受', ck_nec='仅必要', ck_custom='自定义', ck_title='Cookie 偏好',
  ck_necT='<b>必要</b>（始终启用）', ck_necP='浏览器的技术存储，用于记住此选择。不向第三方发送任何数据。',
  ck_statT='<b>统计</b>', ck_statP='网站目前不使用任何统计工具：此选项不会启用任何功能。',
  ck_mktT='<b>营销</b>', ck_mktP='网站目前不使用广告或跟踪：此选项不会启用任何功能。',
  ck_cancel='取消', ck_save='保存选择',
  updated='最后更新：2026 年 12 月 2 日',
  pv_title='隐私政策',
  pv_intro='本政策根据欧盟第 2016/679 号条例（“GDPR”）和意大利第 196/2003 号法令，说明如何处理 {app} 网站访问者的个人数据。',
  pv_h1='1. 数据控制者',
  pv_p1='本网站由 {who} 以个人、非商业方式维护，署名为 <b>overminder</b>。如有任何隐私方面的请求，请写信至 {mail}。',
  pv_h2='2. 网站收集的数据',
  pv_static='本网站由静态页面组成。没有注册、新闻邮件、统计工具、广告，也没有嵌入第三方内容（视频、地图、社交媒体）。',
  pv_host='<b>浏览数据。</b>本网站{files}托管于 Cloudflare, Inc.。与所有托管服务一样，出于安全和运行原因，Cloudflare 会记录访问者的 IP 地址和部分请求技术数据（日期时间、页面或文件、浏览器）。这些数据由 Cloudflare 按照其<a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">隐私政策</a>处理，网站运营者不会将其用于统计或画像。法律依据为保持网站可用和安全的正当利益（GDPR 第 6.1.f 条）。',
  pv_files='及可下载文件',
  pv_fonts_self='<b>字体。</b>本网站使用你设备上已有的字体或由网站自身提供的字体，不向外部服务发出请求。',
  pv_fonts_google='<b>字体。</b>{fonts} 字体从 Google Fonts（Google Ireland Ltd.）加载：下载时浏览器会向 Google 发送 IP 地址和请求的技术数据。Google 声明不会将这些数据用于用户画像（<a href="https://policies.google.com/privacy" rel="noopener">Google 隐私政策</a>）。法律依据为以清晰易读的方式展示网站的正当利益（GDPR 第 6.1.f 条）。',
  pv_counter='<b>下载计数。</b>网站只以匿名总数统计每个文件的下载次数：不保存 IP 地址或下载者的其他数据。',
  pv_local='<b>偏好设置。</b>{lang}你在 Cookie 横幅中的选择只保存在你的浏览器中（本地存储），不会传送给任何人。参见 <a href="{href}">Cookie 政策</a>。',
  pv_local_lang='你为网站选择的语言和',
  pv_form='<b>联系表单。</b>如果你使用“联系”部分的表单，你的电子邮件、主题、标题、留言及附件会通过邮件服务 Resend（Resend Inc.，美国）转发给开发者，不会保存在网站上。这些信息仅用于回复你，并在处理请求所需的时间内保留在开发者的邮箱中。法律依据为你的请求（GDPR 第 6.1.b 条）。',
  pv_h3='3. {app} 应用',
  pv_h4='4. 欧盟以外的数据传输',
  pv_p6='Cloudflare{google}和 Resend 可能在美国处理数据。它们参与欧美数据隐私框架（EU-U.S. Data Privacy Framework），或采用欧盟委员会批准的标准合同条款。',
  pv_google='、Google ',
  pv_h5='5. 保存期限',
  pv_p7='浏览数据由托管服务商按其政策规定的期限保存。通过表单收到的邮件在回复所需的时间内保留在开发者邮箱中。偏好设置保留在你的浏览器中，直到你删除。',
  pv_h6='6. 你的权利',
  pv_p8='你可以写信至 {mail}，要求访问、更正、删除、限制处理或反对处理，也可以向意大利数据保护机构（<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>）或你所在国家的监管机构投诉。',
  ckp_title='Cookie 政策',
  ckp_intro='Cookie 及类似技术（如浏览器的本地存储）是网站保存在你设备上的少量数据。本页根据意大利数据保护机构 2021 年 6 月 10 日的指南，说明 {app} 网站使用了哪些。',
  ckp_h1='本网站使用的内容', th_name='名称', th_type='类型', th_purpose='用途', th_duration='期限',
  ck_type='技术性（本地存储）', ck_purpose='记住你在 Cookie 横幅中的选择', ck_purpose_lang='记住你为网站选择的语言', ck_duration='直到你删除',
  ckp_p1='我们不使用画像、统计或第三方 Cookie。偏好中的“统计”和“营销”类别是为将来预留的，目前<b>不会启用任何功能</b>：如果将来引入此类工具，只会在获得你明确同意后启用，并会更新本页。',
  ckp_p2='托管服务（Cloudflare）不会在本网站页面上设置画像 Cookie。{google}',
  ckp_google='提供字体的 Google Fonts 不设置 Cookie。',
  ckp_h2='如何管理偏好', ckp_p3='你可以随时更改选择：{prefs}。也可以在浏览器设置中删除本网站的数据。', ckp_prefs='打开 Cookie 偏好',
  ckp_h3='联系', ckp_p4='overminder，{whonom} — {mail}。另见<a href="{href}">隐私政策</a>。',
  lg_title='法律声明', lg_h1='网站运营者',
  lg_p1='本网站是由 {who}（署名 <b>overminder</b>）维护的个人<b>非商业</b>项目。网站不销售任何产品或服务，也不含广告。',
  lg_p2='联系：{mail}', lg_h2='网站性质',
  lg_p3='本网站不是新闻出版物，更新不定期，因此不属于意大利第 62/2001 号法律所指的编辑产品。内容仅用于介绍 {app}。',
  lg_h_lic='软件使用',
  lg_p_lic='{app} 免费分发，任何人都可以下载和使用。软件按“现状”提供，不附带任何形式的保证：在法律允许的范围内，开发者对使用软件造成的损害不承担责任。请只使用从本网站下载的副本。',
  lg_h_marks='商标',
  lg_p_marks='{marks}及文中提到的其他名称均为其各自所有者的商标。提及它们仅为说明兼容性；{app} 与这些公司无关联，也未获其认可。',
  lg_h_links='内容、翻译和链接',
  lg_p_links='网站信息本着诚信提供，可能存在不准确或过时之处。其他语言版本为翻译：如有差异，以意大利语文本为准。指向第三方网站的链接仅为方便提供：运营者不控制其内容，也不对其负责。',
  lg_p_rights='网站的文字、图片和图形归 overminder 所有。如需举报、要求删除或报告侵权，请写信至 {mail}。',
  lg_h_fonts='字体和图形资源', who_app='{app} 的开发者', who_nom='{app} 的开发者'),

'ja': dict(
  back='← {app} に戻る', version='© 2026 {app} · バージョン {version} · 無料', noversion='© 2026 {app}',
  f_aria='法的情報', f_contacts='お問い合わせ', f_privacy='プライバシー', f_cookie='Cookie', f_legal='法的事項', f_prefs='Cookie 設定',
  bn='ByteNooks のアプリ', bn_all='すべてのアプリは bytenooks.com へ',
  ck_aria='Cookie に関するお知らせ',
  ck_text='<b>プライバシーを尊重します。</b>このサイトはプロファイリング用 Cookie、統計・広告ツールを使用しません。ここでの選択だけをブラウザーに保存します。「Cookie 設定」からいつでも変更できます。詳しくは <a href="{href}">Cookie ポリシー</a>をご覧ください。',
  ck_all='すべて許可', ck_nec='必須のみ', ck_custom='カスタマイズ', ck_title='Cookie 設定',
  ck_necT='<b>必須</b>（常に有効）', ck_necP='この選択を記憶するためのブラウザーの技術的な保存領域。第三者にデータは送信されません。',
  ck_statT='<b>統計</b>', ck_statP='現在このサイトは統計ツールを使用していません。このオプションでは何も有効になりません。',
  ck_mktT='<b>マーケティング</b>', ck_mktP='現在このサイトは広告やトラッキングを使用していません。このオプションでは何も有効になりません。',
  ck_cancel='キャンセル', ck_save='選択を保存',
  updated='最終更新：2026 年 12 月 2 日',
  pv_title='プライバシーポリシー',
  pv_intro='本ポリシーは、規則（EU）2016/679（「GDPR」）およびイタリア立法令 196/2003 に基づき、{app} のサイト訪問者の個人データの取り扱いを説明します。',
  pv_h1='1. 管理者',
  pv_p1='このサイトは {who}（ペンネーム <b>overminder</b>）が個人として非営利で運営しています。プライバシーに関するご要望は {mail} までご連絡ください。',
  pv_h2='2. サイトが収集するデータ',
  pv_static='このサイトは静的なページで構成されています。登録、ニュースレター、統計ツール、広告、第三者の埋め込みコンテンツ（動画、地図、SNS）はありません。',
  pv_host='<b>閲覧データ。</b>このサイト{files}は Cloudflare, Inc. がホストしています。他のホスティングサービスと同様、セキュリティと運用のため、Cloudflare は訪問者の IP アドレスとリクエストの技術情報（日時、ページまたはファイル、ブラウザー）を記録します。これらは Cloudflare の<a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">プライバシーポリシー</a>に従って処理され、サイト運営者が統計やプロファイリングに使うことはありません。法的根拠は、サイトを利用可能かつ安全に保つ正当な利益（GDPR 第 6 条 1 項 f）です。',
  pv_files='とダウンロード用ファイル',
  pv_fonts_self='<b>フォント。</b>このサイトは端末にあるフォント、またはサイト自体が提供するフォントを使用し、外部サービスへのリクエストは行いません。',
  pv_fonts_google='<b>フォント。</b>{fonts} フォントは Google Fonts（Google Ireland Ltd.）から読み込まれます。その際、ブラウザーは IP アドレスとリクエストの技術情報を Google に送信します。Google はこれらのデータをプロファイリングに使用しないと表明しています（<a href="https://policies.google.com/privacy" rel="noopener">Google のプライバシーポリシー</a>）。法的根拠は、サイトを読みやすく表示する正当な利益（GDPR 第 6 条 1 項 f）です。',
  pv_counter='<b>ダウンロード数。</b>サイトは各ファイルのダウンロード回数を匿名の合計としてのみ数えます。IP アドレスやダウンロードした人のデータは保存しません。',
  pv_local='<b>設定。</b>{lang}Cookie バナーでの選択はブラウザー（ローカルストレージ）にのみ保存され、誰にも送信されません。<a href="{href}">Cookie ポリシー</a>をご覧ください。',
  pv_local_lang='サイトで選んだ言語と',
  pv_form='<b>お問い合わせフォーム。</b>「お問い合わせ」のフォームを使うと、メールアドレス、内容、件名、メッセージ、添付ファイルが送信サービス Resend（Resend Inc.、米国）経由で開発者にメール転送され、サイトには保存されません。返信のためだけに使われ、対応に必要な期間、開発者のメールボックスに残ります。法的根拠はお客様の依頼（GDPR 第 6 条 1 項 b）です。',
  pv_h3='3. {app} アプリ',
  pv_h4='4. EU 域外への移転',
  pv_p6='Cloudflare{google}と Resend は米国でデータを処理する場合があります。これらの企業は EU-U.S. Data Privacy Framework に参加しているか、欧州委員会が承認した標準契約条項を採用しています。',
  pv_google='、Google ',
  pv_h5='5. 保存期間',
  pv_p7='閲覧データはホスティング事業者のポリシーに定める期間保存されます。フォームで受け取ったメールは返信に必要な期間、開発者のメールボックスに残ります。設定は削除するまでブラウザーに残ります。',
  pv_h6='6. お客様の権利',
  pv_p8='{mail} に連絡して、アクセス、訂正、削除、処理の制限または異議を求めることができます。また、イタリアのデータ保護機関（<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>）またはお住まいの国の監督機関に苦情を申し立てることができます。',
  ckp_title='Cookie ポリシー',
  ckp_intro='Cookie と類似の技術（ブラウザーのローカルストレージなど）は、サイトが端末に保存する小さなデータです。このページでは、2021 年 6 月 10 日付のイタリアデータ保護機関のガイドラインに従い、{app} のサイトが使用するものを説明します。',
  ckp_h1='このサイトが使用するもの', th_name='名前', th_type='種類', th_purpose='目的', th_duration='期間',
  ck_type='技術的（ローカルストレージ）', ck_purpose='Cookie バナーでの選択を記憶する', ck_purpose_lang='サイトで選んだ言語を記憶する', ck_duration='削除するまで',
  ckp_p1='プロファイリング用、統計用、第三者の Cookie は使用しません。設定の「統計」「マーケティング」は将来に備えたもので、現在は<b>何も有効にしません</b>。将来こうしたツールを導入する場合は、明示的な同意がある場合のみ有効にし、このページを更新します。',
  ckp_p2='ホスティングサービス（Cloudflare）は、このサイトのページにプロファイリング用 Cookie を設定しません。{google}',
  ckp_google='フォントを提供する Google Fonts は Cookie を設定しません。',
  ckp_h2='設定の管理', ckp_p3='選択はいつでも見直せます：{prefs}。ブラウザーの設定からサイトのデータを削除することもできます。', ckp_prefs='Cookie 設定を開く',
  ckp_h3='お問い合わせ', ckp_p4='overminder、{whonom} — {mail}。<a href="{href}">プライバシーポリシー</a>もご覧ください。',
  lg_title='法的事項', lg_h1='サイトの運営者',
  lg_p1='このサイトは {who}（ペンネーム <b>overminder</b>）が運営する個人の<b>非営利</b>プロジェクトです。製品やサービスの販売は行わず、広告もありません。',
  lg_p2='お問い合わせ：{mail}', lg_h2='サイトの性格',
  lg_p3='このサイトは報道機関ではなく、不定期に更新されるため、イタリア法 62/2001 にいう編集物には当たりません。内容は {app} についての情報提供のみを目的としています。',
  lg_h_lic='ソフトウェアの利用',
  lg_p_lic='{app} は無料で配布しており、誰でもダウンロードして使用できます。ソフトウェアは「現状のまま」提供され、いかなる保証もありません。法律で認められる範囲で、開発者は使用により生じた損害について責任を負いません。このサイトからダウンロードしたものだけをお使いください。',
  lg_h_marks='商標',
  lg_p_marks='{marks}およびその他の名称は、各社の商標です。互換性を示すためにのみ記載しており、{app} はこれらの企業と提携しておらず、承認も受けていません。',
  lg_h_links='内容、翻訳、リンク',
  lg_p_links='サイトの情報は誠実に提供していますが、不正確または古い場合があります。他言語版は翻訳であり、相違がある場合はイタリア語版が優先します。第三者サイトへのリンクは便宜のためのもので、運営者はその内容を管理しておらず、責任を負いません。',
  lg_p_rights='サイトの文章、画像、グラフィックは overminder に帰属します。報告、削除依頼、権利侵害については {mail} までご連絡ください。',
  lg_h_fonts='フォントとグラフィック素材', who_app='{app} の開発者', who_nom='{app} の開発者'),

'ar': dict(
  back='→ العودة إلى {app}', version='© 2026 {app} · الإصدار {version} · مجاني', noversion='© 2026 {app}',
  f_aria='معلومات قانونية', f_contacts='اتصل بنا', f_privacy='الخصوصية', f_cookie='ملفات تعريف الارتباط', f_legal='إشعار قانوني', f_prefs='تفضيلات ملفات تعريف الارتباط',
  bn='تطبيق من ByteNooks', bn_all='جميع التطبيقات على bytenooks.com',
  ck_aria='إشعار ملفات تعريف الارتباط',
  ck_text='<b>نحترم خصوصيتك.</b> لا يستخدم هذا الموقع ملفات تعريف ارتباط للتنميط ولا أدوات إحصاء أو إعلان: يحفظ في متصفحك فقط الاختيار الذي تقوم به هنا. يمكنك تغييره في أي وقت من «تفضيلات ملفات تعريف الارتباط». التفاصيل في <a href="{href}">سياسة ملفات تعريف الارتباط</a>.',
  ck_all='قبول الكل', ck_nec='الضرورية فقط', ck_custom='تخصيص', ck_title='تفضيلات ملفات تعريف الارتباط',
  ck_necT='<b>ضرورية</b> (مفعّلة دائمًا)', ck_necP='تخزين تقني في المتصفح لتذكّر هذا الاختيار. لا تُرسل أي بيانات إلى أطراف ثالثة.',
  ck_statT='<b>الإحصاءات</b>', ck_statP='لا يستخدم الموقع حاليًا أي أداة إحصاء: هذا الخيار لا يفعّل شيئًا.',
  ck_mktT='<b>التسويق</b>', ck_mktP='لا يستخدم الموقع حاليًا الإعلانات أو التتبع: هذا الخيار لا يفعّل شيئًا.',
  ck_cancel='إلغاء', ck_save='حفظ الاختيارات',
  updated='آخر تحديث: 2 ديسمبر 2026',
  pv_title='سياسة الخصوصية',
  pv_intro='توضح هذه السياسة كيفية معالجة البيانات الشخصية لزوار موقع {app} وفقًا للائحة (الاتحاد الأوروبي) 2016/679 («اللائحة العامة لحماية البيانات») والمرسوم التشريعي الإيطالي 196/2003.',
  pv_h1='1. المسؤول عن المعالجة',
  pv_p1='يدير الموقع بصفة شخصية وغير تجارية {who}، ويوقّع باسم مستعار هو <b>overminder</b>. لأي طلب يتعلق بالخصوصية اكتب إلى {mail}.',
  pv_h2='2. البيانات التي يجمعها الموقع',
  pv_static='يتكون الموقع من صفحات ثابتة. لا توجد تسجيلات أو نشرات بريدية أو أدوات إحصاء أو إعلانات أو محتوى مضمّن من أطراف ثالثة (فيديو أو خرائط أو شبكات اجتماعية).',
  pv_host='<b>بيانات التصفح.</b> يستضيف Cloudflare, Inc. الموقع{files}. وكأي خدمة استضافة، تسجّل Cloudflare لأسباب أمنية وتشغيلية عنوان IP للزوار وبعض البيانات التقنية للطلب (التاريخ والوقت والصفحة أو الملف والمتصفح). تعالج Cloudflare هذه البيانات وفق <a href="https://www.cloudflare.com/privacypolicy/" rel="noopener">سياسة الخصوصية</a> الخاصة بها، ولا يستخدمها مشغّل الموقع للإحصاء أو التنميط. الأساس القانوني هو المصلحة المشروعة في إبقاء الموقع متاحًا وآمنًا (المادة 6.1.و من اللائحة).',
  pv_files=' مع الملفات القابلة للتنزيل',
  pv_fonts_self='<b>الخطوط.</b> يستخدم الموقع الخطوط الموجودة على جهازك أو التي يقدّمها الموقع نفسه، دون طلبات إلى خدمات خارجية.',
  pv_fonts_google='<b>الخطوط.</b> تُحمَّل خطوط {fonts} من Google Fonts (Google Ireland Ltd.): ولتنزيلها يرسل المتصفح إلى Google عنوان IP والبيانات التقنية للطلب. تعلن Google أنها لا تستخدم هذه البيانات لتنميط المستخدمين (<a href="https://policies.google.com/privacy" rel="noopener">سياسة Google</a>). الأساس القانوني هو المصلحة المشروعة في عرض الموقع بشكل مقروء (المادة 6.1.و من اللائحة).',
  pv_counter='<b>عدّاد التنزيلات.</b> يحسب الموقع عدد مرات تنزيل كل ملف كرقم إجمالي مجهول فقط: لا يحفظ عناوين IP ولا أي بيانات أخرى عمّن ينزّل.',
  pv_local='<b>التفضيلات.</b> {lang}يُحفظ الاختيار في شريط ملفات تعريف الارتباط في متصفحك فقط (التخزين المحلي) ولا يُرسل إلى أحد. راجع <a href="{href}">سياسة ملفات تعريف الارتباط</a>.',
  pv_local_lang='اللغة المختارة للموقع و',
  pv_form='<b>نموذج الاتصال.</b> إذا استخدمت النموذج في قسم «اتصل بنا»، يُرسل بريدك الإلكتروني والموضوع والعنوان والرسالة والمرفق إن وُجد بالبريد إلى المطوّر عبر خدمة الإرسال Resend (Resend Inc.، الولايات المتحدة) ولا تُحفظ على الموقع. تُستخدم فقط للرد عليك وتبقى في صندوق بريد المطوّر المدة اللازمة لمعالجة الطلب. الأساس القانوني هو طلبك (المادة 6.1.ب من اللائحة).',
  pv_h3='3. تطبيق {app}',
  pv_h4='4. النقل خارج الاتحاد الأوروبي',
  pv_p6='قد تعالج Cloudflare{google} وResend البيانات في الولايات المتحدة. وهي مشاركة في إطار خصوصية البيانات بين الاتحاد الأوروبي والولايات المتحدة أو تعتمد البنود التعاقدية القياسية التي وافقت عليها المفوضية الأوروبية.',
  pv_google=' وGoogle',
  pv_h5='5. مدة الحفظ',
  pv_p7='يحتفظ مزوّد الاستضافة ببيانات التصفح المدة المذكورة في سياسته. تبقى الرسائل الواردة عبر النموذج في صندوق المطوّر المدة اللازمة للرد. وتبقى التفضيلات في متصفحك حتى تحذفها.',
  pv_h6='6. حقوقك',
  pv_p8='يمكنك طلب الوصول أو التصحيح أو المحو أو تقييد المعالجة أو الاعتراض عليها بالكتابة إلى {mail}، ويمكنك تقديم شكوى إلى هيئة حماية البيانات الإيطالية (<a href="https://www.garanteprivacy.it" rel="noopener">garanteprivacy.it</a>) أو إلى سلطة الرقابة في بلدك.',
  ckp_title='سياسة ملفات تعريف الارتباط',
  ckp_intro='ملفات تعريف الارتباط والتقنيات المشابهة (مثل التخزين المحلي للمتصفح) بيانات صغيرة يحفظها الموقع على جهازك. توضح هذه الصفحة ما يستخدمه موقع {app} منها، وفق إرشادات هيئة حماية البيانات الإيطالية الصادرة في 10 يونيو 2021.',
  ckp_h1='ما يستخدمه هذا الموقع', th_name='الاسم', th_type='النوع', th_purpose='الغرض', th_duration='المدة',
  ck_type='تقني (تخزين محلي)', ck_purpose='تذكّر الاختيار في شريط ملفات تعريف الارتباط', ck_purpose_lang='تذكّر اللغة المختارة للموقع', ck_duration='حتى تحذفه',
  ckp_p1='لا نستخدم ملفات تعريف ارتباط للتنميط أو الإحصاء أو من أطراف ثالثة. فئتا «الإحصاءات» و«التسويق» معدّتان للمستقبل لكنهما اليوم <b>لا تفعّلان شيئًا</b>: وإذا أُدخلت أدوات من هذا النوع مستقبلًا فلن تُفعَّل إلا بموافقتك الصريحة وستُحدَّث هذه الصفحة.',
  ckp_p2='لا تضع خدمة الاستضافة (Cloudflare) ملفات تعريف ارتباط للتنميط على صفحات هذا الموقع.{google}',
  ckp_google=' ولا تضع Google Fonts، التي توفّر الخطوط، ملفات تعريف ارتباط.',
  ckp_h2='كيفية إدارة التفضيلات', ckp_p3='يمكنك مراجعة اختيارك في أي وقت: {prefs}. ويمكنك أيضًا حذف بيانات الموقع من إعدادات المتصفح.', ckp_prefs='افتح تفضيلات ملفات تعريف الارتباط',
  ckp_h3='اتصل بنا', ckp_p4='overminder، {whonom} — {mail}. راجع أيضًا <a href="{href}">سياسة الخصوصية</a>.',
  lg_title='إشعار قانوني', lg_h1='من يدير الموقع',
  lg_p1='هذا الموقع مشروع شخصي <b>غير تجاري</b> يديره {who}، ويوقّع باسم مستعار هو <b>overminder</b>. لا يبيع الموقع منتجات أو خدمات ولا يحتوي على إعلانات.',
  lg_p2='الاتصال: {mail}', lg_h2='طبيعة الموقع',
  lg_p3='الموقع ليس منشورًا صحفيًا ويُحدَّث دون انتظام؛ لذا لا يُعد منتجًا تحريريًا بموجب القانون الإيطالي 62/2001. محتواه للتعريف بـ {app} فقط.',
  lg_h_lic='استخدام البرنامج',
  lg_p_lic='يُوزَّع {app} مجانًا ويمكن لأي شخص تنزيله واستخدامه. يُقدَّم البرنامج «كما هو» دون أي ضمانات: وفي الحدود التي يسمح بها القانون لا يتحمّل المطوّر مسؤولية الأضرار الناتجة عن استخدامه. استخدم فقط النسخ المنزّلة من هذا الموقع.',
  lg_h_marks='العلامات التجارية',
  lg_p_marks='{marks} وغيرها من الأسماء المذكورة علامات تجارية لأصحابها. تُذكر فقط للإشارة إلى التوافق؛ ولا يرتبط {app} بهذه الجهات ولا يحظى بموافقتها.',
  lg_h_links='المحتوى والترجمات والروابط',
  lg_p_links='تُقدَّم معلومات الموقع بحسن نية وقد تكون غير دقيقة أو قديمة. النسخ بلغات أخرى ترجمات: وعند الاختلاف يسود النص الإيطالي. تُقدَّم الروابط إلى مواقع الأطراف الثالثة للتيسير: ولا يتحكم المشغّل في محتواها ولا يتحمّل مسؤوليته.',
  lg_p_rights='نصوص الموقع وصوره ورسومه ملك لـ overminder. للإبلاغ أو طلب الإزالة أو الإبلاغ عن انتهاك اكتب إلى {mail}.',
  lg_h_fonts='الخطوط والموارد الرسومية', who_app='مطوّر {app}', who_nom='مطوّر {app}'),
}

BN_LOGO = ('<svg viewBox="0 0 64 64" width="22" height="22" aria-hidden="true"><defs><linearGradient id="bn-g" x1="0" y1="0" x2="1" y2="1">'
           '<stop offset="0" stop-color="#22e4ff"/><stop offset=".55" stop-color="#8b5cf6"/><stop offset="1" stop-color="#ff4fd8"/></linearGradient></defs>'
           '<rect x="3" y="3" width="58" height="58" rx="15" fill="#0a0f2c" stroke="url(#bn-g)" stroke-width="3"/>'
           '<text x="32" y="43" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="27" text-anchor="middle" fill="url(#bn-g)" letter-spacing="-1">BN</text></svg>')


class Site:
    """Dati specifici del sito/app."""
    def __init__(self, app, version=None, mail_subject=None, who=None, files=True, counter=False, fonts_google=None,
                 lang_storage=None, app_privacy=None, who_nom=None, marks=None, fonts=None, bytenooks_link=True, extra_legal=None, license=None):
        self.app = app
        self.version = version
        self.subject = mail_subject or app
        self.who = who                      # {lang: testo} se non è «lo sviluppatore di {app}»
        self.who_nom = who_nom
        self.files = files                  # il sito offre file da scaricare
        self.counter = counter              # contatore anonimo dei download
        self.fonts_google = fonts_google    # es. 'Inter e JetBrains Mono' (None = nessun font esterno)
        self.lang_storage = lang_storage    # chiave localStorage della lingua (None = nessuna)
        self.app_privacy = app_privacy or {}  # {lang: paragrafo HTML sull'app}
        self.marks = marks                  # 'Loupedeck, Stream Deck, …' (None = nessun paragrafo)
        self.fonts = fonts or {}            # {lang: paragrafo HTML sui caratteri/risorse} (vuoto = nessuno)
        self.bytenooks_link = bytenooks_link
        self.extra_legal = extra_legal or {}  # {lang: [(titolo, paragrafo)]}
        self.license = license or {}          # {lang: (titolo, paragrafo HTML)} al posto di «Uso del software»


def t(lang):
    return T[lang]


def mail_link(cfg):
    return f'<a href="mailto:{MAIL}?subject={quote(f"[{cfg.subject}] - ")}">{MAIL}</a>'


def who(cfg, lang):
    return (cfg.who or {}).get(lang) or T[lang]['who_app'].format(app=cfg.app)


def who_nom(cfg, lang):
    return (cfg.who_nom or {}).get(lang) or T[lang]['who_nom'].format(app=cfg.app)


def footer(cfg, lang, contact_href, privacy_href, cookie_href, legal_href):
    s = T[lang]
    ver = s['version'].format(app=e(cfg.app), version=f'<span data-version>{e(cfg.version)}</span>') if cfg.version else s['noversion'].format(app=e(cfg.app))
    bn = (f'<a class="bn-link" href="https://bytenooks.com/" title="{e(s["bn_all"])}">{BN_LOGO}<span>{e(s["bn"])}</span></a>'
          if cfg.bytenooks_link else '')
    return f'''<footer class="bn-footer">
  <div class="bn-footer-in">
    <div class="bn-footer-id">
      <div class="bn-wordmark">{e(cfg.app.upper())}</div>
      <div class="bn-footer-ver">{ver}</div>
      {bn}
    </div>
    <nav class="bn-footer-nav" aria-label="{e(s["f_aria"])}">
      <a href="{contact_href}">{e(s["f_contacts"])}</a>
      <a href="{privacy_href}">{e(s["f_privacy"])}</a>
      <a href="{cookie_href}">{e(s["f_cookie"])}</a>
      <a href="{legal_href}">{e(s["f_legal"])}</a>
      <button type="button" class="bn-linkbtn" data-consent="prefs">{e(s["f_prefs"])}</button>
    </nav>
  </div>
</footer>'''


def consent_html(lang, cookie_href):
    s = T[lang]
    return f'''<div class="bn-cookie" id="cookie-banner" role="region" aria-label="{e(s["ck_aria"])}" hidden>
  <p>{s["ck_text"].format(href=cookie_href)}</p>
  <div class="bn-actions">
    <button type="button" class="bn-btn bn-primary" data-consent="all">{e(s["ck_all"])}</button>
    <button type="button" class="bn-btn" data-consent="necessary">{e(s["ck_nec"])}</button>
    <button type="button" class="bn-btn" data-consent="prefs">{e(s["ck_custom"])}</button>
  </div>
</div>
<div class="bn-modal" id="cookie-modal" role="dialog" aria-modal="true" aria-labelledby="cookie-title" hidden>
  <div class="bn-box">
    <h2 id="cookie-title">{e(s["ck_title"])}</h2>
    <label class="bn-pref"><input type="checkbox" data-cat="necessary" checked disabled><span>{s["ck_necT"]}<small>{e(s["ck_necP"])}</small></span></label>
    <label class="bn-pref"><input type="checkbox" data-cat="statistics"><span>{s["ck_statT"]}<small>{e(s["ck_statP"])}</small></span></label>
    <label class="bn-pref"><input type="checkbox" data-cat="marketing"><span>{s["ck_mktT"]}<small>{e(s["ck_mktP"])}</small></span></label>
    <div class="bn-actions">
      <button type="button" class="bn-btn" data-consent="close">{e(s["ck_cancel"])}</button>
      <button type="button" class="bn-btn bn-primary" data-consent="save">{e(s["ck_save"])}</button>
    </div>
  </div>
</div>'''


def _h(tag, txt):
    return f'<{tag}>{txt}</{tag}>'


def _fix(cfg, html):
    # «J.T.S..» → «J.T.S.» quando il nome finisce con il punto
    return html.replace(cfg.app + '.', cfg.app) if cfg.app.endswith('.') else html


def privacy(cfg, lang, cookie_href):
    return _fix(cfg, _privacy(cfg, lang, cookie_href))


def cookie(cfg, lang, privacy_href):
    return _fix(cfg, _cookie(cfg, lang, privacy_href))


def legal(cfg, lang):
    return _fix(cfg, _legal(cfg, lang))


def _privacy(cfg, lang, cookie_href):
    s = T[lang]
    m = mail_link(cfg)
    out = [_h('h1', e(s['pv_title'])), f'<p class="bn-updated">{e(s["updated"])}</p>', _h('p', s['pv_intro'].format(app=e(cfg.app))),
           _h('h2', s['pv_h1']), _h('p', s['pv_p1'].format(who=who(cfg, lang), mail=m)),
           _h('h2', s['pv_h2']), _h('p', s['pv_static']),
           _h('p', s['pv_host'].format(files=s['pv_files'] if cfg.files else '')),
           _h('p', s['pv_fonts_google'].format(fonts=cfg.fonts_google) if cfg.fonts_google else s['pv_fonts_self'])]
    if cfg.counter:
        out.append(_h('p', s['pv_counter']))
    out.append(_h('p', s['pv_local'].format(lang=s['pv_local_lang'] if cfg.lang_storage else '', href=cookie_href)))
    out.append(_h('p', s['pv_form']))
    n = 3
    if cfg.app_privacy.get(lang):
        out += [_h('h2', s['pv_h3'].format(app=e(cfg.app))), _h('p', cfg.app_privacy[lang])]
        n = 4
    renum = lambda h, k: h.replace(h.split('.')[0], str(k), 1) if h[:1].isdigit() else h
    out += [_h('h2', renum(s['pv_h4'], n)), _h('p', s['pv_p6'].format(google=s['pv_google'] if cfg.fonts_google else '')),
            _h('h2', renum(s['pv_h5'], n + 1)), _h('p', s['pv_p7']),
            _h('h2', renum(s['pv_h6'], n + 2)), _h('p', s['pv_p8'].format(mail=m))]
    return '\n'.join(out)


def _cookie(cfg, lang, privacy_href):
    s = T[lang]
    rows = [('bn-consent', s['ck_purpose'])]
    if cfg.lang_storage:
        rows.append((cfg.lang_storage, s['ck_purpose_lang']))
    table = (f'<div class="bn-table"><table><thead><tr><th>{e(s["th_name"])}</th><th>{e(s["th_type"])}</th><th>{e(s["th_purpose"])}</th><th>{e(s["th_duration"])}</th></tr></thead><tbody>'
             + ''.join(f'<tr><td><code>{e(k)}</code></td><td>{e(s["ck_type"])}</td><td>{e(p)}</td><td>{e(s["ck_duration"])}</td></tr>' for k, p in rows)
             + '</tbody></table></div>')
    prefs = f'<button type="button" class="bn-linkbtn" data-consent="prefs">{e(s["ckp_prefs"])}</button>'
    return '\n'.join([
        _h('h1', e(s['ckp_title'])), f'<p class="bn-updated">{e(s["updated"])}</p>', _h('p', s['ckp_intro'].format(app=e(cfg.app))),
        _h('h2', s['ckp_h1']), table, _h('p', s['ckp_p1']),
        _h('p', s['ckp_p2'].format(google=s['ckp_google'] if cfg.fonts_google else '')),
        _h('h2', s['ckp_h2']), _h('p', s['ckp_p3'].format(prefs=prefs)),
        _h('h2', s['ckp_h3']), _h('p', s['ckp_p4'].format(whonom=who_nom(cfg, lang), mail=mail_link(cfg), href=privacy_href))])


def _legal(cfg, lang):
    s = T[lang]
    m = mail_link(cfg)
    out = [_h('h1', e(s['lg_title'])), f'<p class="bn-updated">{e(s["updated"])}</p>',
           _h('h2', s['lg_h1']), _h('p', s['lg_p1'].format(who=who(cfg, lang))), _h('p', s['lg_p2'].format(mail=m)),
           _h('h2', s['lg_h2']), _h('p', s['lg_p3'].format(app=e(cfg.app)))]
    if cfg.license.get(lang):
        out += [_h('h2', e(cfg.license[lang][0])), _h('p', cfg.license[lang][1])]
    elif cfg.files:
        out += [_h('h2', s['lg_h_lic']), _h('p', s['lg_p_lic'].format(app=e(cfg.app)))]
    for title, para in cfg.extra_legal.get(lang, []):
        out += [_h('h2', title), _h('p', para)]
    if cfg.marks:
        out += [_h('h2', s['lg_h_marks']), _h('p', s['lg_p_marks'].format(marks=e(cfg.marks), app=e(cfg.app)))]
    out += [_h('h2', s['lg_h_links']), _h('p', s['lg_p_links']), _h('p', s['lg_p_rights'].format(mail=m))]
    if cfg.fonts.get(lang):
        out += [_h('h2', s['lg_h_fonts']), _h('p', cfg.fonts[lang])]
    return '\n'.join(out)


CSS = '''
/* piè di pagina, cookie e pagine legali (uguali su tutti i siti bytenooks; colori dalle variabili --cf-*) */
footer.bn-footer { border-top: 1px solid var(--cf-border); padding: 30px 0; margin: 0; color: var(--cf-muted); background: var(--bn-footer-bg, transparent); font-size: 15px; text-align: start; position: relative; z-index: 1; }
.bn-footer-in { max-width: 1120px; margin: 0 auto; padding: 0 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 18px 32px; }
.bn-wordmark { font-weight: 800; letter-spacing: .22em; color: var(--cf-accent); font-size: 14px; text-shadow: 0 0 12px color-mix(in srgb, var(--cf-accent) 45%, transparent); }
.bn-footer-ver { margin-top: 6px; }
.bn-link { display: inline-flex; align-items: center; gap: 8px; margin-top: 10px; color: var(--cf-muted); text-decoration: none; font-size: 13px; }
.bn-link:hover { color: var(--cf-text); }
.bn-footer-nav { display: flex; flex-wrap: wrap; gap: 8px 24px; }
.bn-footer-nav a, .bn-linkbtn { color: var(--cf-muted); text-decoration: none; }
.bn-footer-nav a:hover, .bn-linkbtn:hover { color: var(--cf-text); }
.bn-linkbtn { font: inherit; background: none; border: 0; padding: 0; cursor: pointer; text-decoration: underline; text-underline-offset: 2px; }
.bn-footer-nav .bn-linkbtn { text-decoration: none; }
.bn-cookie { position: fixed; z-index: 50; left: 16px; right: 16px; bottom: 16px; max-width: 760px; margin: 0 auto; padding: 18px 20px; border-radius: 14px; border: 1px solid var(--cf-border); background: var(--cf-panel, var(--cf-input)); color: var(--cf-text); box-shadow: 0 12px 40px rgba(0,0,0,.35); font-size: 15px; }
.bn-cookie p { margin: 0 0 12px; }
.bn-cookie a { color: var(--cf-accent); }
.bn-cookie[hidden], .bn-modal[hidden] { display: none; }
.bn-actions { display: flex; flex-wrap: wrap; gap: 10px; justify-content: flex-end; }
.bn-btn { font: inherit; font-size: 14px; font-weight: 600; cursor: pointer; border-radius: 9px; padding: 8px 16px; border: 1px solid var(--cf-border); background: transparent; color: var(--cf-text); }
.bn-btn.bn-primary { background: var(--cf-accent); color: var(--cf-on-accent); border-color: var(--cf-accent); }
.bn-modal { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 16px; background: rgba(0,0,0,.55); }
.bn-box { width: 100%; max-width: 520px; max-height: calc(100vh - 32px); overflow: auto; padding: 24px; border-radius: 16px; border: 1px solid var(--cf-border); background: var(--cf-panel, var(--cf-input)); color: var(--cf-text); }
.bn-box h2 { margin: 0 0 14px; font-size: 20px; }
.bn-pref { display: flex; gap: 12px; align-items: flex-start; padding: 12px 0; border-top: 1px solid var(--cf-border); }
.bn-pref small { display: block; color: var(--cf-muted); font-size: 13px; margin-top: 2px; }
.bn-pref input { margin-top: 5px; accent-color: var(--cf-accent); }
.bn-box .bn-actions { margin-top: 14px; }
.bn-doc { max-width: 820px; margin: 0 auto; padding: 40px 20px 60px; color: var(--cf-text); line-height: 1.65; position: relative; z-index: 1; }
.bn-doc h1 { font-size: clamp(28px, 4vw, 38px); margin: 0 0 6px; line-height: 1.2; }
.bn-doc h2 { font-size: 20px; margin: 30px 0 8px; }
.bn-doc p { margin: 0 0 12px; }
.bn-doc a { color: var(--cf-accent); }
.bn-updated { color: var(--cf-muted); font-size: 14px; }
.bn-langs { color: var(--cf-muted); font-size: 14px; margin: 0 0 18px; }
.bn-langs a { color: var(--cf-muted); }
.bn-table { overflow-x: auto; margin: 6px 0 14px; }
.bn-table table { border-collapse: collapse; width: 100%; font-size: 14px; }
.bn-table th, .bn-table td { text-align: start; padding: 8px 10px; border-bottom: 1px solid var(--cf-border); vertical-align: top; }
.bn-docbar { max-width: 820px; margin: 0 auto; padding: 18px 20px 0; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; position: relative; z-index: 1; }
.bn-docbar a { color: var(--cf-muted); text-decoration: none; }
.bn-docbar a:hover { color: var(--cf-text); }
.bn-docbar .bn-home { display: inline-flex; align-items: center; gap: 10px; font-weight: 800; color: var(--cf-text); }
.bn-docbar .bn-home img { width: 30px; height: 30px; border-radius: 8px; }
@media (max-width: 640px) { .bn-footer-in { flex-direction: column; align-items: flex-start; } .bn-actions { justify-content: stretch; } .bn-btn { flex: 1; } }
'''


def doc_page(*, lang, rtl, title, css_links, home_href, app, icon, back_label, langs_line, body, footer_html, consent, scripts, head_extra=''):
    """Pagina completa (privacy / cookie / note legali) con lo stile del sito."""
    return f'''<!doctype html>
<html lang="{lang}" dir="{"rtl" if rtl else "ltr"}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} – {e(app)}</title>
<meta name="robots" content="noindex, follow">
{css_links}
{head_extra}
</head>
<body class="bn-docpage">
<div class="bn-docbar"><a class="bn-home" href="{home_href}"><img src="{icon}" alt="">{e(app)}</a><a href="{home_href}">{e(back_label)}</a></div>
<main class="bn-doc">
{langs_line}
{body}
</main>
{footer_html}
{consent}
{scripts}
</body>
</html>
'''
