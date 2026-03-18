# Hunt: Lateral Movement Detection

[← Kembali ke Ringkasan](../../README.md)

**Goal:** Deteksi attacker yang bergerak dari satu endpoint ke endpoint lain.
**MCP:** osquery (multi-host) + Threat Intel.

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter. Cari evidence lateral movement di network.
Pakai osquery MCP (multi-host mode). Target: semua endpoint yang terdaftar.

### Query di SEMUA Endpoints

1. Outbound SSH connections:
   SELECT pid, local_address, local_port, remote_address, remote_port
   FROM process_open_sockets
   WHERE remote_port = 22 AND family = 2;

2. Inbound SSH dari internal network:
   SELECT pid, local_address, local_port, remote_address, remote_port
   FROM process_open_sockets
   WHERE local_port = 22 AND remote_address LIKE '10.%' OR remote_address LIKE '192.168.%' OR remote_address LIKE '172.16.%';

3. SMB/WinRM connections (Windows lateral movement):
   SELECT pid, remote_address, remote_port
   FROM process_open_sockets
   WHERE remote_port IN (445, 135, 5985, 5986);

4. RDP connections:
   SELECT pid, remote_address, remote_port
   FROM process_open_sockets
   WHERE remote_port = 3389 OR local_port = 3389;

5. Recent logins dari internal IP:
   SELECT username, host, time, type FROM last
   WHERE host LIKE '10.%' OR host LIKE '192.168.%' OR host LIKE '172.16.%'
   ORDER BY time DESC LIMIT 50;

6. ARP cache (map network neighbors):
   SELECT address, mac FROM arp_cache;

7. SSH known_hosts (dimana user pernah connect):
   SELECT u.username, k.key FROM users u JOIN known_hosts k ON u.uid = k.uid;

### Analisis Cross-Endpoint
- Korelasikan: outbound SSH dari endpoint A mengarah ke endpoint B? Apakah itu wajar?
- Cari: user yang login ke banyak endpoint dalam waktu singkat
- Cari: PsExec, WinRM, atau tool lateral movement lainnya di proses list
- Cari: internal IP yang muncul di banyak endpoint sebagai remote connection

### Output
{
  "lateral_movement_indicators": [
    {
      "source": "endpoint-A",
      "destination": "endpoint-B",
      "method": "SSH|SMB|RDP|WinRM|PsExec",
      "user": "...",
      "timestamp": "...",
      "suspicious": true/false,
      "reasoning": "..."
    }
  ],
  "network_map": {
    "endpoint-A": ["connected_to_B", "connected_to_C"],
    ...
  }
}
```

---

## Manual: Quick Lateral Movement Check

```bash
# Di setiap endpoint, cek siapa yang masuk dari internal
osqueryi "SELECT username, host, time FROM last WHERE host LIKE '192.168.%' ORDER BY time DESC LIMIT 20"

# Cek apakah ada PsExec service (Windows)
osqueryi "SELECT name, path FROM services WHERE name LIKE '%PSEXE%' OR path LIKE '%psexe%'"

# Cek WinRM activity (Windows)
osqueryi "SELECT pid, remote_address FROM process_open_sockets WHERE local_port = 5985"
```
