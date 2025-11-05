#!/usr/bin/env bash
# completehandshakecheck.sh
# Interactive checker: find .cap/.pcap files, let user choose, detect and parse EAPOL message numbers.

set -euo pipefail
IFS=$'\n\t'

info(){ echo -e "\e[1;32m[+]\e[0m $*"; }
warn(){ echo -e "\e[1;33m[!]\e[0m $*"; }
err(){ echo -e "\e[1;31m[ERROR]\e[0m $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && err "Run as root: sudo $0"
command -v tshark >/dev/null 2>&1 || err "tshark not found (sudo apt install tshark)"

# --- Step 1: List capture files ---
CAP_FILES=()
while IFS= read -r -d '' f; do CAP_FILES+=("$f"); done < <(find . -maxdepth 2 -type f \( -iname '*.cap' -o -iname '*.pcap' -o -iname '*.pcapng' \) -print0 | sort -z)

[[ ${#CAP_FILES[@]} -eq 0 ]] && err "No capture files found in ./ or ./reports"

echo "Found the following capture files:"
i=1; for f in "${CAP_FILES[@]}"; do printf "  %2d) %s\n" "$i" "$f"; ((i++)); done
echo
read -rp "Enter number of capture to inspect (or q to quit): " sel
[[ "$sel" == "q" ]] && info "Aborted." && exit 0
[[ "$sel" =~ ^[0-9]+$ ]] || err "Invalid selection"
sel=$((sel-1))
[[ $sel -ge 0 && $sel -lt ${#CAP_FILES[@]} ]] || err "Out of range"
CAP="${CAP_FILES[$sel]}"

info "Selected capture: $CAP"

# --- Step 2: Detect usable EAPOL message field ---
FIELD=""
for cand in eapol.keydes.msgnr eapol.keydes.msg_num eapol.keydes.message_number; do
  if tshark -r "$CAP" -Y eapol -T fields -e "$cand" 2>/dev/null | grep -q '[0-9]'; then
    FIELD=$cand
    break
  fi
done

if [[ -z "$FIELD" ]]; then
  warn "No direct EAPOL msg number field found — falling back to parsing frame info text."
  MODE=fallback
else
  MODE=field
  info "Detected EAPOL message field: $FIELD"
fi

# --- Step 3: Extract frames ---
declare -A seen have
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

if [[ "$MODE" == "field" ]]; then
  tshark -r "$CAP" -Y eapol -T fields -e wlan.sa -e wlan.da -e "$FIELD" > "$tmp" 2>/dev/null || true
else
  # fallback: parse message number from Info column like "Key (Message 2 of 4)"
  tshark -r "$CAP" -Y eapol -T fields -e wlan.sa -e wlan.da -e _ws.col.Info 2>/dev/null \
  | grep -Eo '([0-9a-f]{2}:){5}[0-9a-f]{2}.*Message [1-4] of 4' \
  | sed -E 's/(.*)\sMessage ([1-4]) of 4/\1\t\2/' > "$tmp"
fi

if [[ ! -s "$tmp" ]]; then
  warn "No EAPOL frames could be extracted."
  echo "Try manually: sudo tshark -r \"$CAP\" -Y eapol -V"
  exit 2
fi

while IFS=$'\t' read -r sa da msg; do
  sa=$(echo "${sa,,}")
  da=$(echo "${da,,}")
  msg=$(echo "$msg" | grep -o '[1-4]' || true)
  [[ -z "$msg" ]] && continue
  key="${sa}|${da}"
  if [[ -z "${have[$key,$msg]:-}" ]]; then
    have[$key,$msg]=1
    seen[$key]="${seen[$key]:-} $msg"
  fi
done < "$tmp"

[[ ${#seen[@]} -eq 0 ]] && err "No EAPOL message numbers were parsed."

echo
echo "Summary of AP <-> Client pairs and EAPOL messages:"
complete=0
for key in "${!seen[@]}"; do
  ap="${key%%|*}"
  sta="${key#*|}"
  msgs=$(echo "${seen[$key]}" | tr ' ' '\n' | sort -nu | tr '\n' ' ' | sed 's/ $//')
  ok=1; for i in 1 2 3 4; do [[ "$msgs" =~ $i ]] || ok=0; done
  if (( ok )); then
    echo -e "  \e[1;32mCOMPLETE\e[0m  $ap <-> $sta  : ($msgs)"
    ((complete++))
  else
    echo -e "  partial     $ap <-> $sta  : ($msgs)"
  fi
done

echo
if (( complete > 0 )); then
  info "✅ $complete complete handshake(s) found."
else
  warn "No complete 4-way handshakes found."
  echo "Tips:"
  echo "  - Target specific client with deauth and capture again"
  echo "  - Inspect with: sudo tshark -r \"$CAP\" -Y eapol -V"
fi
