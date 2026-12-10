#!/bin/sh
# Read-only security settings check (no admin rights needed). Prints a JSON list; changes nothing.
sep=''
add() { printf '%s{"id":"%s","status":"%s","detail":"%s"}' "$sep" "$1" "$2" "$3"; sep=','; }
check() { # id, command output, pattern for good, pattern for bad, good text, bad text
  case "$2" in *"$3"*) add "$1" ok "$5" ;; *"$4"*) add "$1" bad "$6" ;; *) add "$1" unknown "" ;; esac
}
printf '['
check firewall "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" "enabled" "disabled" "On" "Firewall is off"
check disk_encryption "$(fdesetup status 2>/dev/null)" "FileVault is On" "FileVault is Off" "FileVault on" "FileVault off"
check gatekeeper "$(spctl --status 2>&1)" "assessments enabled" "assessments disabled" "On" "Gatekeeper is off"
check sip "$(csrutil status 2>/dev/null)" "status: enabled" "status: disabled" "On" "System Integrity Protection is off"
case "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null)" in
  1) add auto_update ok "Automatic update checks on" ;; 0) add auto_update bad "Automatic update checks off" ;; *) add auto_update unknown "" ;;
esac
printf ']'
