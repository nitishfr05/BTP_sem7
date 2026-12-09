#!/bin/bash
# ==============================================================================
# One-shot Linux Virtual Wire (veth + ip netns) Capture Script
# Disables veth TCP/UDP checksum offload + flushes Zeek cleanly via zeekctl stop.
# Run as: sudo -E bash ./testbed/run_veth_capture.sh
# ==============================================================================

set -e
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME="$(eval echo "~${REAL_USER}")"
NS="btp_atk"
VETH_ATK="veth-atk"
VETH_SRV="veth-srv"
ATK_IP="10.99.0.10"
SRV_IP="10.99.0.20"
SINK_PID=""

cleanup() {
    if [ -n "$SINK_PID" ] && kill -0 "$SINK_PID" 2>/dev/null; then
        kill "$SINK_PID" 2>/dev/null || true
    fi
    ip netns del "$NS" 2>/dev/null || true
    ip link del "$VETH_SRV" 2>/dev/null || true
}
trap cleanup EXIT

echo "=== [1/6] Setting up virtual wire ($ATK_IP [$VETH_ATK] <-> $SRV_IP [$VETH_SRV]) ==="
cleanup
ip netns add "$NS"
ip link add "$VETH_ATK" type veth peer name "$VETH_SRV"
ip link set "$VETH_ATK" netns "$NS"

ip addr add "${SRV_IP}/24" dev "$VETH_SRV"
ip link set "$VETH_SRV" up
sysctl -qw net.ipv4.conf.all.rp_filter=0
sysctl -qw "net.ipv4.conf.${VETH_SRV}.rp_filter=0"

ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "${ATK_IP}/24" dev "$VETH_ATK"
ip netns exec "$NS" ip link set "$VETH_ATK" up
ip netns exec "$NS" ip route add default via "$SRV_IP" dev "$VETH_ATK" 2>/dev/null || true

# Critical for Linux veth: disable TX/RX checksum offloading so Zeek & Suricata analyze L7 HTTP/DNS/TLS
if command -v ethtool >/dev/null 2>&1; then
    ethtool -K "$VETH_SRV" rx off tx off sg off tso off 2>/dev/null || true
    ip netns exec "$NS" ethtool -K "$VETH_ATK" rx off tx off sg off tso off 2>/dev/null || true
fi

echo "=== [2/6] Configuring Suricata & Zeek on $VETH_SRV (ignoring veth offloads & clearing old logs) ==="
sed -i -E "s/^([[:space:]]*-[[:space:]]*interface:[[:space:]]*).*/\1${VETH_SRV}/" /etc/suricata/suricata.yaml
sed -i -E "s/(checksum-checks|checksum-validation):[[:space:]]*(auto|yes)/\1: no/g" /etc/suricata/suricata.yaml
truncate -s 0 /var/log/suricata/eve.json
systemctl restart suricata
sleep 2

ZEEK_SITE="/opt/zeek/share/zeek/site/local.zeek"
if [ -f "$ZEEK_SITE" ] && ! grep -q "ignore_checksums" "$ZEEK_SITE"; then
    echo "redef ignore_checksums = T;" >> "$ZEEK_SITE"
fi

sed -i "s/^interface=.*/interface=${VETH_SRV}/" /opt/zeek/etc/node.cfg
/opt/zeek/bin/zeekctl stop >/dev/null 2>&1 || true
rm -f /opt/zeek/logs/current/*.log /tmp/zeek_logs/*.log
mkdir -p /tmp/zeek_logs
/opt/zeek/bin/zeekctl deploy >/dev/null
sleep 2

echo "=== [3/6] Starting HTTP/TLS/DNS sink on host $SRV_IP ==="
python3 "${REPO_DIR}/testbed/generate_traffic.py" --sink-only --bind-ip "$SRV_IP" --http-port 80 --https-port 443 --dns-port 53 &
SINK_PID=$!
sleep 1

echo "=== [4/6] Transmitting non-loopback benign & malicious traffic across virtual wire ==="
ip netns exec "$NS" python3 "${REPO_DIR}/testbed/generate_traffic.py" \
    --target-ip "$SRV_IP" \
    --interface "$VETH_ATK" \
    --attacker-ip 185.220.101.5 \
    --benign-count 45 \
    --malicious-rounds 5 \
    --manifest-out "${REAL_HOME}/btp_traffic_manifest.jsonl"

echo "=== [5/6] Flushing Zeek & Suricata logs cleanly to disk ==="
sleep 4
kill "$SINK_PID" 2>/dev/null || true
SINK_PID=""

# Stopping Zeek forces all open UDP/DNS/HTTP/SSL buffers to flush into rotated logs
/opt/zeek/bin/zeekctl stop >/dev/null 2>&1 || true
sleep 2

# Collect either current/*.log or the latest rotated dated directory into /tmp/zeek_logs/
cp /opt/zeek/logs/current/*.log /tmp/zeek_logs/ 2>/dev/null || true
TODAY_DIR="/opt/zeek/logs/$(date +%Y-%m-%d)"
if [ -d "$TODAY_DIR" ]; then
    for base in conn http dns ssl notice files weird; do
        LATEST_GZ="$(ls -t "${TODAY_DIR}/${base}."*".log.gz" 2>/dev/null | head -n 1 || true)"
        if [ -n "$LATEST_GZ" ]; then
            gzip -dc "$LATEST_GZ" > "/tmp/zeek_logs/${base}.log"
        fi
    done
fi

echo "--- Capture Verification ---"
echo "Suricata eve.json lines : $(wc -l < /var/log/suricata/eve.json)"
for f in conn.log http.log dns.log ssl.log; do
    if [ -s "/tmp/zeek_logs/$f" ]; then
        echo "Zeek $f lines    : $(wc -l < "/tmp/zeek_logs/$f")"
    else
        echo "Zeek $f MISSING or empty!"
    fi
done
echo "Attack hits (185.220.101.5 / sqlmap / exfil / duckdns):"
grep -E -c "185\.220\.101\.5|sqlmap|nikto|exfil-c2|duckdns|jndi" /tmp/zeek_logs/*.log /var/log/suricata/eve.json || true

echo "=== [6/6] Exporting clean archive to ${REAL_HOME}/Downloads/ ==="
sed -i 's/\r$//' "${REPO_DIR}/testbed/export_logs.sh"
HOME="$REAL_HOME" bash "${REPO_DIR}/testbed/export_logs.sh"

mkdir -p "${REAL_HOME}/Downloads"
LATEST_TAR="$(ls -t "${REAL_HOME}"/btp_exported_logs_*.tar.gz | head -n 1)"
cp "$LATEST_TAR" "${REAL_HOME}/Downloads/"
chown "${REAL_USER}:${REAL_USER}" "$LATEST_TAR" "${REAL_HOME}/Downloads/$(basename "$LATEST_TAR")"
chmod 644 "$LATEST_TAR" "${REAL_HOME}/Downloads/$(basename "$LATEST_TAR")"

echo "[+] DONE! Clean virtual-wire archive ready in Downloads:"
echo "    ${REAL_HOME}/Downloads/$(basename "$LATEST_TAR")"
echo "    Upload that file from Downloads to Google Drive and extract into data\\raw_logs\\ on Windows."
