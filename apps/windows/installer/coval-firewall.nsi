; Coval v5.0 NSIS Firewall & Deployment Rules
; Ensures inbound discovery & mTLS transport work on BOTH Private and Public Wi-Fi (Profile=Any).

!define COVAL_APP_NAME "Coval"
!define COVAL_EXE_PATH "$INSTDIR\Coval.App.exe"
!define COVAL_RULE_NAME "Coval Multi-Device Sync (Inbound)"

Section "FirewallRules"
    ; Remove stale rule if reinstalling
    nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="${COVAL_RULE_NAME}"'
    ; Add inbound allow rule across Domain, Private, and Public profiles (profile=any)
    nsExec::ExecToLog 'netsh advfirewall firewall add rule name="${COVAL_RULE_NAME}" dir=in action=allow program="${COVAL_EXE_PATH}" enable=yes profile=any protocol=any'
SectionEnd

Section "Uninstall"
    nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="${COVAL_RULE_NAME}"'
SectionEnd
