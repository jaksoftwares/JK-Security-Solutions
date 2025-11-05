#!/bin/bash
# injectiontest.sh - JK DigitalSecurity Lab (Terminal-first Edition)
# Purpose: interactive, terminal-driven Wi-Fi injection tester for Kali Linux
# Requirements: aircrack-ng, iwconfig, rfkill, timeout, awk, sed, grep

set -euo pipefail
IFS=$'\n\t'

# ----- Configuration -----
SCAN_DURATION=12
INJECTION_TIMEOUT=12
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$SCRIPT_DIR"
REPORT_DIR="$SCRIPT_DIR/reports"
DEFAULT_IFACE="wlan0"
MON_SUFFIX="mon"
CONCURRENCY_DEFAULT=4
HTML_TEMPLATE="$REPORT_DIR/report_summary.html"

mkdir -p "$REPORT_DIR"

# ----- Helpers -----
require_root(){ [[ $EUID -eq 0 ]] || { echo "[!] Run with sudo"; exit 1; } }

check_deps(){
  local deps=(airmon-ng airodump-ng aireplay-ng iwconfig rfkill timeout awk sed grep)
  local miss=()
  for d in "${deps[@]}"; do command -v "$d" >/dev/null 2>&1 || miss+=("$d"); done
  if [ ${#miss[@]} -ne 0 ]; then
    echo "[!] Missing deps: ${miss[*]}"
    echo "Install via: sudo apt update && sudo apt install aircrack-ng"
    exit 1
  fi
}

cleanup(){
  echo -e "\n[+] Cleaning up..."
  airmon-ng stop "${MON_IFACE:-}" >/dev/null 2>&1 || true
  systemctl start NetworkManager >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ----- Monitor Mode -----
start_monitor(){
  read -rp "Enter managed interface (default: $DEFAULT_IFACE): " IFACE_MANAGED
  IFACE_MANAGED=${IFACE_MANAGED:-$DEFAULT_IFACE}
  MON_IFACE="${IFACE_MANAGED}${MON_SUFFIX}"
  echo "[+] Stopping NetworkManager and enabling monitor mode on $IFACE_MANAGED..."
  airmon-ng check kill >/dev/null 2>&1 || true
  if ! airmon-ng start "$IFACE_MANAGED" >/dev/null 2>&1; then
    echo "[!] Failed to start monitor mode on $IFACE_MANAGED"; exit 1
  fi
  sleep 1
  echo "[+] Monitor interface: $MON_IFACE"
}

stop_monitor(){
  echo "[+] Stopping monitor mode and restoring NetworkManager..."
  airmon-ng stop "${MON_IFACE:-}" >/dev/null 2>&1 || true
  systemctl start NetworkManager >/dev/null 2>&1 || true
}

# ----- Scanning -----
scan_networks(){
  echo "[+] Scanning for APs on ${MON_IFACE:-<unset>} for $SCAN_DURATION seconds..."
  rm -f "$WORKDIR"/scan* 2>/dev/null || true
  airodump-ng --output-format csv -w "$WORKDIR/scan" "${MON_IFACE:-}" >/dev/null 2>&1 &
  AD_PID=$!
  sleep "$SCAN_DURATION"
  kill -TERM $AD_PID 2>/dev/null || true
  sleep 1

  CSV=$(ls "$WORKDIR"/scan*.csv 2>/dev/null | head -n1 || true)
  if [[ -z "$CSV" ]]; then
    echo "[!] No scan CSV produced. Check interface or try increasing SCAN_DURATION."
    return 1
  fi
  parse_csv_to_list "$CSV"
}

# ----- CSV Parsing -----
parse_csv_to_list(){
  local csvfile="$1"
  local tmp="$WORKDIR/scan_ap_lines.txt"

  # Extract only AP lines (until the blank line before "Station MAC")
  awk 'BEGIN{FS=","} /^Station MAC/{exit} NF>1{print}' "$csvfile" > "$tmp"

  # Verify header presence
  if ! grep -q "BSSID" "$tmp"; then
    echo "[!] Unexpected CSV format (missing header). Showing first 20 lines for debugging:"
    sed -n '1,20p' "$csvfile"
    return 1
  fi

  mapfile -t AP_ARRAY < <(awk -F',' 'NR>1 {gsub(/^ +| +$/,"",$1); gsub(/^ +| +$/,"",$4); gsub(/^ +| +$/,"",$6); gsub(/^ +| +$/,"",$10); gsub(/^ +| +$/,"",$14); if($1!="") print $1"|" $4"|" $6"|" $10"|" $14}' "$tmp")

  if [ ${#AP_ARRAY[@]} -eq 0 ]; then
    echo "[!] No APs parsed from CSV. Showing sample:"
    sed -n '1,30p' "$csvfile"
    return 1
  fi
}

# ----- Display APs -----
show_ap_list(){
  echo
  echo "Discovered Access Points:"
  printf "%-3s %-20s %-6s %-8s %-6s %s\n" "#" "BSSID" "CH" "PRIV" "PWR" "ESSID"
  local i=1
  for entry in "${AP_ARRAY[@]}"; do
    IFS='|' read -r BSSID CH PRIV PWR ESSID <<<"$entry"
    printf "%-3s %-20s %-6s %-8s %-6s %s\n" "$i" "$BSSID" "$CH" "$PRIV" "$PWR" "$ESSID"
    ((i++))
  done
  echo
  echo "Options: [num]=test AP, a=batch test, r=rescan, g=HTML report, q=quit"
}

# ----- Injection Tests -----
run_injection_single(){
  local BSSID="$1" CH="$2" ESSID="$3"
  echo "[+] Testing injection on $ESSID ($BSSID) channel $CH"
  iwconfig "${MON_IFACE:-}" channel "$CH" >/dev/null 2>&1 || true
  local logfile="$WORKDIR/inject_${BSSID//:/}_$(date +%s).log"
  timeout "$INJECTION_TIMEOUT" aireplay-ng -9 -a "$BSSID" "${MON_IFACE:-}" &>"$logfile" || true
  parse_injection_log "$BSSID" "$CH" "$ESSID" "$logfile"
}

run_injection_batch(){
  local concurrency=${1:-$CONCURRENCY_DEFAULT}
  echo "[+] Starting batch injection test (${#AP_ARRAY[@]} APs, concurrency=$concurrency)"
  for entry in "${AP_ARRAY[@]}"; do
    IFS='|' read -r BSSID CH PRIV PWR ESSID <<<"$entry"
    (
      iwconfig "${MON_IFACE:-}" channel "$CH" >/dev/null 2>&1 || true
      local logfile="$WORKDIR/inject_${BSSID//:/}_$(date +%s).log"
      timeout "$INJECTION_TIMEOUT" aireplay-ng -9 -a "$BSSID" "${MON_IFACE:-}" &>"$logfile" || true
      parse_injection_log "$BSSID" "$CH" "$ESSID" "$logfile"
    ) &
    while [ "$(jobs -rp | wc -l)" -ge "$concurrency" ]; do sleep 0.5; done
  done
  wait
  echo "[+] Batch testing completed."
}

# ----- Parse aireplay-ng logs -----
parse_injection_log(){
  local BSSID="$1" CH="$2" ESSID="$3" logfile="$4"
  local inj_ok=0
  grep -qi "Injection is working" "$logfile" && inj_ok=1

  local timestamp=$(date -Iseconds)
  local csv="$REPORT_DIR/inject_log.csv"
  if [ ! -f "$csv" ]; then echo "timestamp,bssid,essid,channel,injection_ok,logfile" > "$csv"; fi
  echo "$timestamp,$BSSID,$ESSID,$CH,$inj_ok,$logfile" >> "$csv"

  local rfile="$REPORT_DIR/report_${BSSID//:/}_$(date +%Y%m%d_%H%M%S).txt"
  {
    echo "JK DigitalSecurity Lab - Wi-Fi Injection Test"
    echo "Generated: $timestamp"
    echo "Target BSSID: $BSSID"
    echo "ESSID: $ESSID"
    echo "Channel: $CH"
    echo "Monitor Interface: ${MON_IFACE:-<unset>}"
    echo "Result: $( [ $inj_ok -eq 1 ] && echo SUCCESS || echo FAILED )"
    echo
    echo "--- Raw aireplay-ng output ---"
    tail -n 30 "$logfile"
  } > "$rfile"
  echo "[+] Report saved: $rfile"
}

# ----- HTML Summary -----
generate_html_report(){
  local csv="$REPORT_DIR/inject_log.csv"
  [[ ! -f "$csv" ]] && { echo "[!] No CSV found."; return; }
  local html="$REPORT_DIR/injection_summary.html"
  {
    echo "<html><head><title>Wi-Fi Injection Summary</title>"
    echo "<style>body{font-family:sans-serif;margin:20px}table{border-collapse:collapse;width:100%}th,td{padding:6px;border:1px solid #ccc}</style>"
    echo "</head><body><h2>JK DigitalSecurity Lab - Injection Summary</h2>"
    echo "<table><tr><th>Timestamp</th><th>BSSID</th><th>ESSID</th><th>CH</th><th>Status</th><th>Logfile</th></tr>"
    tail -n +2 "$csv" | while IFS=',' read -r ts bssid essid ch ok logfile; do
      status=$([ "$ok" == "1" ] && echo "<b style='color:green'>OK</b>" || echo "<b style='color:red'>FAIL</b>")
      echo "<tr><td>$ts</td><td>$bssid</td><td>$essid</td><td>$ch</td><td>$status</td><td>$logfile</td></tr>"
    done
    echo "</table></body></html>"
  } > "$html"
  echo "[+] HTML summary generated: $html"
}

# ----- Main Flow -----
require_root
check_deps
echo "Welcome — JK DigitalSecurity Lab Wi-Fi Injection Tool"
start_monitor

while true; do
  if ! scan_networks; then
    read -rp "Scan failed. Retry? (y/n): " rr
    [[ "$rr" == "y" ]] || break
    continue
  fi
  show_ap_list
  read -rp "Choice: " choice
  case "$choice" in
    r) continue ;;
    a)
      read -rp "Concurrency (default $CONCURRENCY_DEFAULT): " conc
      conc=${conc:-$CONCURRENCY_DEFAULT}
      run_injection_batch "$conc"
      generate_html_report
      ;;
    g) generate_html_report ;;
    q) echo "Exiting..."; break ;;
    *)
      if [[ "$choice" =~ ^[0-9]+$ ]]; then
        idx=$((choice-1))
        if (( idx >=0 && idx < ${#AP_ARRAY[@]} )); then
          IFS='|' read -r BSSID CH PRIV PWR ESSID <<<"${AP_ARRAY[$idx]}"
          run_injection_single "$BSSID" "$CH" "$ESSID"
        fi
      else
        echo "Invalid choice."
      fi
      ;;
  esac
done

stop_monitor
echo "[+] Done. Reports stored in: $REPORT_DIR"
exit 0
