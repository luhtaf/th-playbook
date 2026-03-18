# Setup: Web Search MCP (Threat Intel / OSINT)

[← Kembali ke Ringkasan](../README.md)

Claude bisa cari informasi tentang IOC (IP, domain, hash) di internet — VirusTotal, AbuseIPDB, threat blogs, dll.

---

## Setup

### Brave Search MCP

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "npx",
      "args": ["-y", "@anthropic-ai/mcp-web-search"],
      "env": {
        "BRAVE_API_KEY": "your-brave-api-key"
      }
    }
  }
}
```

### Custom Threat Intel MCP (VirusTotal + AbuseIPDB)

```python
# File: threatintel_mcp_server.py

import requests
import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("threat-intel")

VT_API_KEY = "your-virustotal-api-key"
ABUSEIPDB_KEY = "your-abuseipdb-api-key"

@mcp.tool()
def virustotal_ip(ip: str) -> str:
    """Check IP reputation di VirusTotal.

    Args:
        ip: IP address yang mau dicek
    """
    headers = {"x-apikey": VT_API_KEY}
    r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers=headers)
    if r.status_code == 200:
        data = r.json()["data"]["attributes"]
        return json.dumps({
            "ip": ip,
            "reputation": data.get("reputation"),
            "malicious": data.get("last_analysis_stats", {}).get("malicious", 0),
            "country": data.get("country"),
            "as_owner": data.get("as_owner")
        }, indent=2)
    return json.dumps({"error": r.text})

@mcp.tool()
def virustotal_domain(domain: str) -> str:
    """Check domain reputation di VirusTotal.

    Args:
        domain: Domain yang mau dicek
    """
    headers = {"x-apikey": VT_API_KEY}
    r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers)
    if r.status_code == 200:
        data = r.json()["data"]["attributes"]
        return json.dumps({
            "domain": domain,
            "reputation": data.get("reputation"),
            "malicious": data.get("last_analysis_stats", {}).get("malicious", 0),
            "registrar": data.get("registrar"),
            "creation_date": data.get("creation_date")
        }, indent=2)
    return json.dumps({"error": r.text})

@mcp.tool()
def virustotal_hash(file_hash: str) -> str:
    """Check file hash di VirusTotal.

    Args:
        file_hash: SHA256/MD5/SHA1 hash
    """
    headers = {"x-apikey": VT_API_KEY}
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}", headers=headers)
    if r.status_code == 200:
        data = r.json()["data"]["attributes"]
        return json.dumps({
            "hash": file_hash,
            "malicious": data.get("last_analysis_stats", {}).get("malicious", 0),
            "type_description": data.get("type_description"),
            "popular_threat_classification": data.get("popular_threat_classification"),
            "names": data.get("names", [])[:5]
        }, indent=2)
    return json.dumps({"error": r.text})

@mcp.tool()
def abuseipdb_check(ip: str) -> str:
    """Check IP di AbuseIPDB.

    Args:
        ip: IP address
    """
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": True}
    r = requests.get("https://api.abuseipdb.com/api/v2/check", headers=headers, params=params)
    if r.status_code == 200:
        data = r.json()["data"]
        return json.dumps({
            "ip": ip,
            "abuse_confidence": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "is_tor": data.get("isTor")
        }, indent=2)
    return json.dumps({"error": r.text})

@mcp.tool()
def bulk_ioc_check(iocs: list[str]) -> str:
    """Check multiple IOCs sekaligus (IP/domain/hash).

    Args:
        iocs: List of IOCs to check
    """
    results = []
    for ioc in iocs:
        if ioc.count(".") == 3 and all(p.isdigit() for p in ioc.split(".")):
            # IP address
            vt = json.loads(virustotal_ip(ioc))
            abuse = json.loads(abuseipdb_check(ioc))
            results.append({"ioc": ioc, "type": "ip", "virustotal": vt, "abuseipdb": abuse})
        elif len(ioc) in [32, 40, 64] and all(c in "0123456789abcdef" for c in ioc.lower()):
            # Hash
            vt = json.loads(virustotal_hash(ioc))
            results.append({"ioc": ioc, "type": "hash", "virustotal": vt})
        else:
            # Domain
            vt = json.loads(virustotal_domain(ioc))
            results.append({"ioc": ioc, "type": "domain", "virustotal": vt})

    return json.dumps(results, indent=2)

if __name__ == "__main__":
    mcp.run()
```

### Registrasi

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "python",
      "args": ["/path/to/threatintel_mcp_server.py"],
      "env": {
        "VT_API_KEY": "your-key",
        "ABUSEIPDB_KEY": "your-key"
      }
    }
  }
}
```

---

## Workflow

```
Prompt ke Claude:
"Dari hasil hunting osquery, saya temukan koneksi ke IP berikut:
- 185.xx.xx.xx
- 91.xx.xx.xx
- domain: evil-c2.example.com

Pakai threat intel MCP:
1. Cek semua IOC di VirusTotal dan AbuseIPDB
2. Apakah terkait kampanye malware yang dikenal?
3. Buat IOC report lengkap"
```
