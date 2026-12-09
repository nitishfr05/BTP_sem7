# Ubuntu VM Clean Virtual-Wire Capture (`veth` + `ip netns`)

This takes **~5 minutes total** and eliminates the Linux self-to-self `lo` routing bypass completely. All benign and malicious flows physically cross `veth-atk` (`10.99.0.10`) $\rightarrow$ `veth-srv` (`10.99.0.20`), with **zero Firefox/Ubuntu background noise**.

---

## Step 1: Push Script Updates From This PC & Pull in the VM

On **this Windows PC** (`d:\BTP_sem7`):

```powershell
git add testbed/generate_traffic.py testbed/export_logs.sh testbed/run_veth_capture.sh testbed/VM_CAPTURE_COMMANDS.md
git commit -m "Add virtual-wire veth capture automation for clean Zeek/Suricata logs"
git push origin main
```

On the **Ubuntu VM** (`~/BTP_sem7`):

```bash
cd ~/BTP_sem7
git checkout -- testbed/
git pull origin main
```

---

## Step 2: Run the Automated 1-Command Virtual-Wire Capture

Inside your Ubuntu VM terminal (`~/BTP_sem7`):

```bash
cd ~/BTP_sem7
sed -i 's/\r$//' testbed/run_veth_capture.sh testbed/export_logs.sh
chmod +x testbed/run_veth_capture.sh testbed/export_logs.sh
sudo -E bash ./testbed/run_veth_capture.sh
```

Wait ~20–30 seconds. Verify the printed `Capture Verification` block shows **non-zero** `conn.log`, `http.log`, `dns.log`, `ssl.log`, `eve.json` lines and positive attack grep hits (`> 0`).
The script automatically places a clean, unlocked `.tar.gz` file directly inside **`~/Downloads/`**!

---

## Step 3: Transfer via Google Drive & Extract Cleanly on This PC

1. **Inside Ubuntu VM (Firefox):** Open Google Drive $\rightarrow$ **+ New $\rightarrow$ File upload** $\rightarrow$ **`Downloads`** $\rightarrow$ upload the new `btp_exported_logs_<TIMESTAMP>.tar.gz`.
2. **On this Windows PC:** Download it into `Downloads`, clear old background captures first, then extract & verify:

```powershell
cd d:\BTP_sem7
Get-ChildItem data\raw_logs -Exclude .gitkeep | Remove-Item -Force -Recurse
tar -xzf "$env:USERPROFILE\Downloads\btp_exported_logs_<TIMESTAMP>.tar.gz" -C d:\BTP_sem7\data\raw_logs\
d:\BTP_sem7\.venv\Scripts\python.exe -c "from collections import Counter; from data.sample_logs.loader import load_dataset; b, m = load_dataset('testbed'); print(f'Loaded Testbed: benign={len(b)}, malicious={len(m)}'); print('Malicious:', Counter((r.sensor, r.log_type) for r in m))"
```
*(Press `Tab` after `btp_exported_logs_` in PowerShell so it autocompletes the exact new filename!)*
