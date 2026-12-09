#!/bin/sh
# Kripta — prima della rimozione del pacchetto.
#  * Aggiornamento (deb: "upgrade"; rpm: $1 = 1): si ferma solo il servizio, configurazione e dati restano.
#  * Rimozione (deb: "remove"/"purge"; rpm: $1 = 0): disinstallazione completa, senza domande, come le
#    disinstallazioni silenziose: criteri USB, servizi, configurazione, segreti, dati del server e dati
#    dell'app di tutti gli utenti. Una nuova installazione riparte da zero.
case "$1" in
  remove|purge|0)
    /usr/bin/kripta uninstall --purge --yes --force --delete-server-data >/dev/null 2>&1 || true
    ;;
  *)
    /usr/bin/kripta service uninstall-helper >/dev/null 2>&1 || true
    ;;
esac
exit 0
