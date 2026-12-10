#!/bin/sh
# Kripta: servizio privilegiato (operazioni sui dischi senza password amministratore).
# La configurazione aziendale si importa con: sudo kripta setup --role client --mode enterprise --config <file>
/usr/bin/kripta service install-helper >/dev/null 2>&1 || true
# Aggiornamento di un PC nel ruolo Server: il servizio del server riparte con il nuovo eseguibile.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl try-restart kripta-server.service >/dev/null 2>&1 || true
fi
exit 0
