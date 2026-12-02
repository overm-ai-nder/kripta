#!/bin/sh
# Kripta: servizio privilegiato (operazioni sui dischi senza password amministratore).
# La configurazione aziendale si importa con: sudo kripta setup --role client --mode enterprise --config <file>
/usr/bin/kripta service install-helper >/dev/null 2>&1 || true
exit 0
