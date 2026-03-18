# Hunt: Deep Endpoint Triage (Linux)

[← Kembali ke Ringkasan](../../README.md)

**Role:** Kamu senior, Claude kuli. Kasih prompt, terima hasil.
**Target:** 1 Linux endpoint.
**MCP:** osquery + ThorLite + Threat Intel.
**Goal:** Deep-sweep deteksi kompromi, format output JSON untuk dashboard.

---

## Cara Pakai

### Full Auto (Suruh Claude)

Copy-paste prompt ini ke Claude:

```
Kamu adalah Lead Autonomous Threat Hunter. Target: 1 Linux endpoint.
Tools: osquery MCP, ThorLite MCP, Threat Intel MCP.

Jalankan hunting playbook berikut secara berurutan:

## Fase 1: Deep Data Collection
Eksekusi via osquery MCP:

### A. Live Execution & Memory
1. Running Processes + Hashes:
   SELECT p.pid, p.name, p.path, p.cmdline, h.sha256 FROM processes p JOIN hash h ON p.path = h.path WHERE p.path != '';

2. Process Open Files:
   SELECT pid, fd, path FROM process_open_files WHERE path NOT LIKE '/dev/%';

3. Executable Memory Map (cari load dari /tmp):
   SELECT pid, path, permissions FROM process_memory_map WHERE permissions LIKE '%x%' AND path LIKE '/tmp/%';

### B. Network & Lateral Movement
4. Open Sockets & Connections:
   SELECT pid, family, protocol, local_address, local_port, remote_address, remote_port FROM process_open_sockets WHERE remote_port != 0;

5. DNS Resolvers:
   SELECT id, type, host FROM dns_resolvers;

6. ARP Cache:
   SELECT address, mac FROM arp_cache;

7. Listening Ports:
   SELECT pid, port, protocol, address FROM listening_ports;

### C. Persistence & Privilege
8. SSH Authorized Keys:
   SELECT u.username, k.key, k.key_file FROM users u JOIN authorized_keys k ON u.uid = k.uid;

9. SUID Binaries:
   SELECT path, permissions, uid, gid FROM suid_bin;

10. Kernel Modules:
    SELECT name, size, used_by, status FROM kernel_modules;

11. Crontab:
    SELECT event, minute, hour, day_of_month, month, day_of_week, command, path FROM crontab;

12. Startup Items:
    SELECT name, path, source, status, type FROM startup_items;

### D. User & Auth
13. User Accounts:
    SELECT uid, gid, username, shell, directory FROM users WHERE shell NOT LIKE '%nologin%' AND shell NOT LIKE '%false%';

14. Last Logins:
    SELECT username, tty, host, time, type FROM last;

15. Sudoers:
    SELECT header, rule_details FROM sudoers;

### E. File System (Suspicious Locations)
16. Files di /tmp:
    SELECT path, filename, size, mtime, sha256 FROM hash WHERE path IN (SELECT path FROM file WHERE directory = '/tmp/' AND type = 'regular');

17. Files di /dev/shm:
    SELECT path, filename, size, mtime FROM file WHERE directory = '/dev/shm/' AND type = 'regular';

18. Hidden files di /home:
    SELECT path, filename, size, mtime FROM file WHERE directory LIKE '/home/%' AND filename LIKE '.%' AND filename NOT IN ('.bashrc', '.profile', '.bash_history', '.bash_logout', '.ssh', '.cache', '.local', '.config');

## Fase 2: ThorLite Scan
Pakai ThorLite MCP:
1. Quick scan: /tmp, /dev/shm, /var/tmp, /run
2. Process scan: scan semua running processes

## Fase 3: Threat Intel
Dari Fase 1 query #4 (Open Sockets):
1. Ambil semua remote_address yang merupakan IP publik
2. Cek semuanya di VirusTotal dan AbuseIPDB via Threat Intel MCP

Dari Fase 1 query #1 (Processes + Hashes):
3. Ambil sha256 dari proses yang path-nya di /tmp/ atau /dev/shm/
4. Cek hash di VirusTotal

## Fase 4: Analisis & Deteksi Anomali
Evaluasi semua data. Flag sebagai anomali:
- Process: path di /tmp, /dev/shm, atau hidden directory
- Process: nama mirip legitimate tapi path salah (svchost di Linux = pasti malware)
- Network: remote_address IP publik di port non-standar (bukan 80, 443, 53, 22)
- Network: listening port yang bukan dari service yang dikenal
- SSH Keys: key di user root atau service account
- Kernel: module dengan used_by kosong dan ukuran besar
- Crontab: entry yang menjalankan script dari /tmp atau mengandung base64/curl/wget
- SUID: binary non-standar dengan SUID bit
- Files: executable di /tmp atau /dev/shm
- ThorLite: semua findings dengan severity WARNING atau ALERT
- Threat Intel: IP/hash dengan malicious score > 0

## Fase 5: Output
Keluarkan dalam JSON:
{
  "endpoint": "<hostname>",
  "hunt_timestamp": "<UTC timestamp>",
  "summary": {
    "total_processes": N,
    "total_connections": N,
    "anomalies_found": N,
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL"
  },
  "raw_data": {
    "processes_hashes": [...],
    "open_sockets": [...],
    "ssh_keys": [...],
    "kernel_modules": [...],
    "crontab": [...],
    "suid_bins": [...],
    "suspicious_files": [...],
    "thorlite_results": [...]
  },
  "anomalies": [
    {
      "type": "process|network|persistence|file",
      "severity": "LOW|MEDIUM|HIGH|CRITICAL",
      "description": "...",
      "evidence": {...},
      "reasoning": "Alasan kenapa ini anomali",
      "recommendation": "Apa yang harus dilakukan"
    }
  ],
  "ioc_list": {
    "ips": [...],
    "domains": [...],
    "hashes": [...],
    "file_paths": [...]
  }
}
```

---

## Manual Mode

Kalau mau jalankan sendiri satu per satu:

### osqueryi (Interactive)

```bash
# SSH ke target
ssh user@target

# Masuk osquery interactive mode
osqueryi

# Jalankan query satu per satu
SELECT p.pid, p.name, p.path, p.cmdline, h.sha256
FROM processes p
JOIN hash h ON p.path = h.path
WHERE p.path != '';

# Export hasil
osqueryi --json "SELECT * FROM processes" > /tmp/processes.json
```

### ThorLite (Manual)

```bash
# Quick scan suspicious dirs
sudo ./thor-lite -p /tmp/ /dev/shm/ /var/tmp/ --json -o /tmp/thor_results.json

# Full scan
sudo ./thor-lite -a FileScan --intense --json -o /tmp/thor_full.json
```

### Mix: Manual + AI

```bash
# 1. Jalankan query manual, simpan output
osqueryi --json "SELECT p.pid, p.name, p.path FROM processes p WHERE p.path LIKE '/tmp/%'" > /tmp/suspect_procs.json

# 2. Feed ke Claude:
# "Analisis file /tmp/suspect_procs.json, identifikasi proses mencurigakan"
```

---

## MITRE ATT&CK Mapping

| Query | Technique | ID |
|-------|-----------|-----|
| Processes dari /tmp | Execution: User Execution | T1204 |
| SSH authorized_keys | Persistence: SSH Authorized Keys | T1098.004 |
| Crontab anomali | Persistence: Scheduled Task | T1053.003 |
| SUID binaries | Privilege Escalation: SUID/SGID | T1548.001 |
| Kernel modules | Persistence: Kernel Modules | T1547.006 |
| Outbound connections | C2: Application Layer Protocol | T1071 |
| Hidden files | Defense Evasion: Hidden Files | T1564.001 |
