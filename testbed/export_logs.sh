#!/bin/bash
# ==============================================================================
# Helper to package Zeek (conn, http, dns, ssl) and Suricata EVE logs for export
# ==============================================================================

EXPORT_DIR=~/btp_exported_logs_$(date +%Y%m%d_%H%M%S)
mkdir -p "$EXPORT_DIR"

echo "[*] Collecting Zeek JSON logs..."
cp /opt/zeek/logs/current/*.log "$EXPORT_DIR/" 2>/dev/null || true
cp /tmp/zeek_logs/*.log "$EXPORT_DIR/" 2>/dev/null || true

echo "[*] Collecting Suricata EVE logs..."
cp /var/log/suricata/eve.json "$EXPORT_DIR/" 2>/dev/null || true

echo "[*] Collecting optional traffic manifest..."
cp ~/btp_traffic_manifest.jsonl "$EXPORT_DIR/" 2>/dev/null || true

tar -czvf "${EXPORT_DIR}.tar.gz" -C "$EXPORT_DIR" .
echo "[+] Logs exported to: ${EXPORT_DIR}.tar.gz"
echo "Transfer and extract directly into data/raw_logs/ on Windows:"
echo "  tar -xzf btp_exported_logs_*.tar.gz -C data/raw_logs/"
