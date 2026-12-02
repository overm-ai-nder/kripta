; Kripta — hook dell'installer NSIS (Tauri 2). Installazione per tutto il computer (perMachine).
;
; Dopo la copia dei file:
;  1. avvio automatico all'accesso nell'area di notifica (attività pianificata);
;  2. servizio "Kripta Helper": l'app gira senza diritti di amministratore e le operazioni sui
;     dischi passano dal servizio;
;  3. configurazione aziendale, nell'ordine:
;       /CONFIG=<file.kripta-config> sulla riga di comando (anche con /S, installazione silenziosa),
;       un file *.kripta-config nella stessa cartella dell'installer,
;       altrimenti (installazione interattiva) l'installer chiede se importarne uno.
;     Prima dell'importazione viene mostrata l'impronta del firmatario da confermare (oppure
;     /FINGERPRINT="XXXX XXXX …" per le installazioni silenziose). Dopo l'importazione il file
;     viene cancellato. Senza file, Kripta chiede al primo avvio: Server, Client personale o aziendale.

!include FileFunc.nsh
!include LogicLib.nsh

!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec 'schtasks /Create /F /TN "Kripta" /TR "\"$INSTDIR\kripta.exe\" --background" /SC ONLOGON /RL HIGHEST /IT'
  Pop $0
  nsExec::Exec '"$INSTDIR\kripta.exe" service install-helper'
  Pop $0

  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/CONFIG=" $R1
  ${If} ${Errors}
    StrCpy $R1 ""
    FindFirst $R2 $R3 "$EXEDIR\*.kripta-config"
    ${If} $R3 != ""
      StrCpy $R1 "$EXEDIR\$R3"
    ${EndIf}
    FindClose $R2
  ${EndIf}
  ${If} $R1 == ""
  ${AndIfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION "Installazione aziendale: vuoi importare ora il file di configurazione (.kripta-config) ricevuto dall'Help Desk?$\n$\nScegli No per un'installazione personale, per un server o per importarlo al primo avvio." IDNO kripta_cfg_done
    nsDialogs::SelectFileDialog open "" "Configurazione Kripta (*.kripta-config)|*.kripta-config"
    Pop $R1
  ${EndIf}

  ${If} $R1 != ""
    ClearErrors
    ${GetOptions} $R0 "/FINGERPRINT=" $R4
    ${If} ${Errors}
      StrCpy $R4 ""
    ${EndIf}
    ${If} $R4 == ""
    ${AndIfNot} ${Silent}
      nsExec::ExecToStack '"$INSTDIR\kripta.exe" setup --inspect "$R1"'
      Pop $0
      Pop $R5
      ${If} $0 != 0
        MessageBox MB_ICONEXCLAMATION "File di configurazione non valido:$\n$R5$\n$\nPotrai importarne uno al primo avvio di Kripta."
        Goto kripta_cfg_done
      ${EndIf}
      MessageBox MB_YESNO|MB_ICONQUESTION "$R5$\nL'impronta del firmatario corrisponde a quella comunicata dall'Help Desk?" IDNO kripta_cfg_done
    ${EndIf}
    nsExec::ExecToStack '"$INSTDIR\kripta.exe" setup --role client --mode enterprise --config "$R1" --yes --fingerprint "$R4"'
    Pop $0
    Pop $R5
    ${IfNot} ${Silent}
      ${If} $0 != 0
        MessageBox MB_ICONEXCLAMATION "Importazione della configurazione non riuscita:$\n$R5$\n$\nPotrai importarla al primo avvio di Kripta."
      ${Else}
        MessageBox MB_ICONINFORMATION "$R5"
      ${EndIf}
    ${EndIf}
  ${EndIf}
  kripta_cfg_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'schtasks /Delete /TN "Kripta" /F'
  Pop $0
  nsExec::Exec '"$INSTDIR\kripta.exe" service uninstall-helper'
  Pop $0
  nsExec::Exec '"$INSTDIR\kripta.exe" server service uninstall'
  Pop $0
!macroend
