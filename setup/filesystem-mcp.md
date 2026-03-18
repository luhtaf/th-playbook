# Setup: Filesystem MCP

[← Kembali ke Ringkasan](../README.md)

MCP paling basic tapi paling serbaguna — Claude bisa baca file langsung. Berguna untuk analisis log files, config review, dan evidence inspection.

---

## Setup

```bash
# Install
npx -y @anthropic-ai/mcp-filesystem /path/to/evidence/
```

### Registrasi di Claude

```json
{
  "mcpServers": {
    "evidence-files": {
      "command": "npx",
      "args": [
        "-y",
        "@anthropic-ai/mcp-filesystem",
        "/path/to/evidence/"
      ]
    }
  }
}
```

> **Tips:** Bisa mount multiple paths untuk akses ke log directories berbeda.

---

## Use Cases untuk Hunting

```
# Analisis firewall logs
"Baca semua CSV di /evidence/firewall/ dan identifikasi C2 beaconing pattern"

# Review config files
"Baca semua .conf di /etc/pve/qemu-server/ dan cek perubahan mencurigakan"

# Parse event logs (setelah di-export ke CSV/JSON)
"Baca /evidence/eventlogs.csv, filter Event ID 4720 dan 4732,
 siapa membuat akun baru?"

# Log correlation
"Baca auth.log dan firewall traffic.csv, korelasikan
 SSH login failures dengan IP yang sama di firewall"
```
