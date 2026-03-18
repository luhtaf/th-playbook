# Setup: osquery MCP

[← Kembali ke Ringkasan](../README.md)

osquery = SQL interface ke OS. Bisa query proses, network, file, user, kernel — semuanya pakai SQL. Lewat MCP, Claude bisa langsung jalankan query tanpa kamu ketik manual.

---

## 1. Install osquery di Target

### Linux

```bash
# Ubuntu/Debian
curl -L https://pkg.osquery.io/deb/osquery.list | sudo tee /etc/apt/sources.list.d/osquery.list
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B
sudo apt update && sudo apt install osquery

# RHEL/CentOS
curl -L https://pkg.osquery.io/rpm/GPG | sudo tee /etc/pki/rpm-gpg/RPM-GPG-KEY-osquery
sudo yum-config-manager --add-repo https://pkg.osquery.io/rpm/osquery-s3-rpm.repo
sudo yum install osquery

# Verify
osqueryi --version
```

### Windows

```powershell
# Download MSI dari https://osquery.io/downloads
# Atau via Chocolatey:
choco install osquery

# Verify
& "C:\Program Files\osquery\osqueryi.exe" --version
```

## 2. Setup osquery MCP Server

MCP server yang memungkinkan Claude menjalankan osquery queries.

### Option A: osquery MCP (Community)

```bash
# Cari di npm/pip registry untuk osquery MCP server
# Contoh setup:
npm install -g osquery-mcp-server

# Atau buat sendiri (Python):
pip install mcp osquery
```

### Option B: Custom MCP Server (Python)

```python
# File: osquery_mcp_server.py

import subprocess
import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("osquery-hunter")

@mcp.tool()
def osquery_run(query: str, host: str = "localhost") -> str:
    """Jalankan osquery SQL query di endpoint target.

    Args:
        query: SQL query untuk osquery (misal: SELECT * FROM processes)
        host: Target host (localhost atau remote via SSH)
    """
    if host == "localhost":
        result = subprocess.run(
            ["osqueryi", "--json", query],
            capture_output=True, text=True, timeout=30
        )
    else:
        result = subprocess.run(
            ["ssh", host, f"osqueryi --json \"{query}\""],
            capture_output=True, text=True, timeout=30
        )

    if result.returncode != 0:
        return json.dumps({"error": result.stderr})

    return result.stdout

@mcp.tool()
def osquery_multi(query: str, hosts: list[str]) -> str:
    """Jalankan query yang sama di multiple endpoints sekaligus.

    Args:
        query: SQL query untuk osquery
        hosts: List of target hosts
    """
    results = {}
    for host in hosts:
        results[host] = json.loads(osquery_run(query, host))
    return json.dumps(results, indent=2)

@mcp.tool()
def osquery_tables() -> str:
    """List semua tabel osquery yang tersedia."""
    result = subprocess.run(
        ["osqueryi", "--json", ".tables"],
        capture_output=True, text=True
    )
    return result.stdout

if __name__ == "__main__":
    mcp.run()
```

### Registrasi di Claude

```json
{
  "mcpServers": {
    "osquery": {
      "command": "python",
      "args": ["/path/to/osquery_mcp_server.py"]
    }
  }
}
```

## 3. Verifikasi

```
Prompt ke Claude:
"Pakai osquery MCP, jalankan: SELECT * FROM os_version"

Expected: Claude mengembalikan info OS dari target
```

## 4. Remote Hunting (Multiple Endpoints)

### Via SSH

```bash
# Setup SSH key-based auth ke semua endpoint
ssh-keygen -t ed25519
ssh-copy-id user@endpoint1
ssh-copy-id user@endpoint2

# Claude bisa query remote via:
# osquery_run("SELECT * FROM processes", host="user@endpoint1")
```

### Via osquery Fleet Manager (Kolide/FleetDM)

```bash
# Kalau punya FleetDM:
# https://fleetdm.com/

# MCP bisa query via Fleet API instead of direct SSH
# Lebih scalable untuk banyak endpoint
```

---

## Quick Reference: Tabel osquery Penting

| Tabel | Kegunaan |
|-------|----------|
| `processes` | Running processes |
| `process_open_sockets` | Network connections per process |
| `process_open_files` | Files opened by process |
| `process_memory_map` | Memory maps (detect injection) |
| `hash` | File hash (SHA256) |
| `users` | User accounts |
| `authorized_keys` | SSH authorized keys |
| `crontab` | Scheduled tasks |
| `startup_items` | Autorun items |
| `kernel_modules` | Loaded kernel modules |
| `suid_bin` | SUID binaries |
| `listening_ports` | Open ports |
| `arp_cache` | ARP table |
| `dns_resolvers` | DNS config |
| `file` | File metadata |
| `yara` | YARA scan results |
