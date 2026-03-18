# Setup: ThorLite (IOC & YARA Scanner)

[← Kembali ke Ringkasan](../README.md)

ThorLite = scanner gratis dari Nextron Systems. Scan file, proses, log — cocokkan dengan ribuan YARA rules dan IOC (Indicators of Compromise). Versi lite dari THOR APT Scanner.

---

## 1. Download ThorLite

```bash
# Download dari Nextron Systems (gratis, perlu register)
# https://www.nextron-systems.com/thor-lite/

# Linux
wget https://thor-lite-download-link/thor-lite-linux.zip
unzip thor-lite-linux.zip -d /opt/thorlite/

# Windows
# Download ZIP → extract ke C:\Tools\ThorLite\
```

## 2. Update Signatures

```bash
# Update YARA rules dan IOC database
cd /opt/thorlite/
./thor-lite-util update

# Atau tambah custom YARA rules
cp /path/to/custom_rules/*.yar /opt/thorlite/custom-signatures/yara/
```

## 3. Cara Pakai (Manual)

### Full System Scan

```bash
# Linux — scan seluruh filesystem
sudo ./thor-lite -a FileScan --intense

# Windows
thor-lite.exe -a FileScan --intense

# Output di: ./logs/thor_<hostname>_<date>.txt
```

### Targeted Scan

```bash
# Scan direktori tertentu
sudo ./thor-lite -p /tmp/ /dev/shm/ /var/tmp/ --intense

# Scan dengan focus malware
sudo ./thor-lite -a FileScan -p /usr/bin/ /usr/sbin/ --intense

# Scan proses yang sedang berjalan
sudo ./thor-lite -a ProcessCheck

# Scan log files
sudo ./thor-lite -a LogScan -p /var/log/
```

### Output Options

```bash
# JSON output (untuk processing lanjutan / feed ke Claude)
sudo ./thor-lite -a FileScan --json -o /tmp/thor_results.json

# CSV output
sudo ./thor-lite -a FileScan --csv -o /tmp/thor_results.csv

# Syslog output (forward ke SIEM)
sudo ./thor-lite -a FileScan --syslog <siem-ip>:514
```

## 4. Setup MCP Server untuk ThorLite

```python
# File: thorlite_mcp_server.py

import subprocess
import json
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("thorlite-scanner")

THOR_PATH = "/opt/thorlite/thor-lite"

@mcp.tool()
def thorlite_scan_path(target_path: str, host: str = "localhost") -> str:
    """Scan direktori/file dengan ThorLite untuk deteksi malware/IOC.

    Args:
        target_path: Path yang mau di-scan (misal: /tmp/)
        host: Target host (localhost atau remote via SSH)
    """
    cmd = f"sudo {THOR_PATH} -a FileScan -p {target_path} --json --intense 2>/dev/null"

    if host == "localhost":
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
    else:
        result = subprocess.run(
            ["ssh", host, cmd],
            capture_output=True, text=True, timeout=300
        )

    return result.stdout if result.stdout else json.dumps({"status": "clean", "path": target_path})

@mcp.tool()
def thorlite_scan_processes(host: str = "localhost") -> str:
    """Scan semua running processes dengan ThorLite.

    Args:
        host: Target host
    """
    cmd = f"sudo {THOR_PATH} -a ProcessCheck --json 2>/dev/null"

    if host == "localhost":
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
    else:
        result = subprocess.run(
            ["ssh", host, cmd],
            capture_output=True, text=True, timeout=120
        )

    return result.stdout if result.stdout else json.dumps({"status": "clean"})

@mcp.tool()
def thorlite_quick_scan(host: str = "localhost") -> str:
    """Quick scan: /tmp, /dev/shm, /var/tmp, /run — tempat favorit malware.

    Args:
        host: Target host
    """
    suspicious_dirs = "/tmp/ /dev/shm/ /var/tmp/ /run/user/"
    cmd = f"sudo {THOR_PATH} -a FileScan -p {suspicious_dirs} --json --intense 2>/dev/null"

    if host == "localhost":
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
    else:
        result = subprocess.run(
            ["ssh", host, cmd],
            capture_output=True, text=True, timeout=300
        )

    return result.stdout if result.stdout else json.dumps({"status": "clean"})

if __name__ == "__main__":
    mcp.run()
```

### Registrasi di Claude

```json
{
  "mcpServers": {
    "thorlite": {
      "command": "python",
      "args": ["/path/to/thorlite_mcp_server.py"]
    }
  }
}
```

## 5. Kombinasi dengan osquery

Workflow paling powerful: **osquery cari yang mencurigakan → ThorLite konfirmasi**.

```
Prompt ke Claude:
"1. Pakai osquery, cari semua proses yang jalan dari /tmp/ atau /dev/shm/
 2. Untuk setiap file yang ditemukan, scan pakai ThorLite
 3. Laporkan mana yang malicious"
```

---

## Alternatif ThorLite

| Tool | Kelebihan | Cara Pakai |
|------|-----------|------------|
| YARA standalone | Custom rules, lightweight | `yara -r /rules/ /target/` |
| ClamAV | Open source, signature DB besar | `clamscan -r /target/` |
| Loki (Nextron) | Simpler than THOR, Python-based | `python loki.py -p /target/` |
| Fenrir | Bash-based, no dependencies | `./fenrir.sh /target/` |
