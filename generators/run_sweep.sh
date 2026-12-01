#!/bin/bash
# SAURON saturation sweep: characterize carried load of the UERANSIM user plane.
# Sends SYN to the lab UE (TARGET_IP -> DNAT -> victim server) at increasing rates,
# captures N3 (GTP-U) + PDU at the UPF, and reports offered vs carried packets.
# Isolated lab testbed only. Runs under screen.
set -u
source "$(dirname "$0")/../lib/common.sh"
TARGET="$TARGET_IP"
PORT=443
DUR=30                       # seconds per rate cell
CORPUS="$SAURON_ROOT"
RUN="$(date +%Y-%m-%d)_saturation_syn${PORT}"
OUT="$CORPUS/raw/$RUN"
mkdir -p "$OUT"
LOG="$OUT/sweep.log"
exec > >(tee -a "$LOG") 2>&1

echo "=== saturation sweep $(date -u +%FT%TZ)  target=$TARGET:$PORT dur=${DUR}s ==="

# rate label -> hping3 -i value (microseconds between packets); flood = no delay
declare -A IVAL=( [200pps]="u5000" [1000pps]="u1000" [2000pps]="u500" [5000pps]="u200" [10000pps]="u100" )
ORDER=(200pps 1000pps 2000pps 5000pps 10000pps)

run_cell () {
  local label="$1" ival="$2" cnt="$3" floodflag="$4"
  local tag="${RUN}_${label}"
  local n3="$OUT/${label}_N3.pcap" pdu="$OUT/${label}_pdu.pcap"
  echo "--- cell $label (i=$ival cnt=$cnt) $(date -u +%FT%TZ) ---"
  docker exec -d "$UPF_CONTAINER" sh -c "tcpdump -i $UPF_N3_IF -s0 -B 65536 'udp port 2152' -w /tmp/n3.pcap 2>/dev/null"
  docker exec -d "$UPF_CONTAINER" sh -c "tcpdump -i $UPF_PDU_IF -s0 -B 65536 -w /tmp/pdu.pcap 2>/dev/null"
  sleep 2
  local t0 t1
  t0=$(date +%s.%N)
  if [ -n "$floodflag" ]; then
    sudo timeout ${DUR} hping3 -S -p $PORT --rand-source --flood $TARGET
    sent="flood(uncounted)"
  else
    sent=$(sudo hping3 -S -p $PORT -i $ival --rand-source -c $cnt $TARGET 2>&1 | grep -oE '[0-9]+ packets transmitted' | grep -oE '^[0-9]+')
  fi
  t1=$(date +%s.%N)
  sleep 3
  docker exec "$UPF_CONTAINER" pkill tcpdump 2>/dev/null; sleep 2
  docker cp "$UPF_CONTAINER":/tmp/n3.pcap "$n3" 2>/dev/null
  docker cp "$UPF_CONTAINER":/tmp/pdu.pcap "$pdu" 2>/dev/null
  docker exec "$UPF_CONTAINER" rm -f /tmp/n3.pcap /tmp/pdu.pcap 2>/dev/null
  local n3syn n3tot pdutot
  n3tot=$(tshark -r "$n3" 2>/dev/null | wc -l)
  n3syn=$(tshark -r "$n3" -Y "gtp && tcp.flags.syn==1 && tcp.dstport==$PORT" 2>/dev/null | wc -l)
  pdutot=$(tshark -r "$pdu" 2>/dev/null | wc -l)
  printf '%s,%s,%s,%s,%s,%s\n' "$label" "$sent" "$n3tot" "$n3syn" "$pdutot" "$(awk "BEGIN{print $t1-$t0}")" >> "$OUT/sweep_results.csv"
  echo "  sent=$sent  N3_total=$n3tot  N3_syn443=$n3syn  PDU_total=$pdutot"
}

echo "label,sent,n3_total,n3_syn${PORT},pdu_total,elapsed_s" > "$OUT/sweep_results.csv"
for L in "${ORDER[@]}"; do
  run_cell "$L" "${IVAL[$L]}" $(( ${L%pps} * DUR )) ""
  sleep 3
done
# one flood cell (10s), capped by timeout
DUR=10 run_cell "flood" "" "" "yes"

echo "=== done $(date -u +%FT%TZ) ==="
echo "results: $OUT/sweep_results.csv"
cat "$OUT/sweep_results.csv"
