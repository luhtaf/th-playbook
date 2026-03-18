# Hunt: Deep Endpoint Triage (Windows)

[← Kembali ke Ringkasan](../../README.md)

**Role:** Kamu senior, Claude kuli.
**Target:** 1 Windows endpoint.
**MCP:** osquery + ThorLite + Threat Intel.

---

## Full Auto (Suruh Claude)

```
Kamu adalah Lead Autonomous Threat Hunter. Target: 1 Windows endpoint.
Tools: osquery MCP, ThorLite MCP, Threat Intel MCP.

## Fase 1: Data Collection via osquery

### A. Processes & Execution
1. Running Processes + Hashes + Parent:
   SELECT p.pid, p.name, p.path, p.cmdline, p.parent, pp.name AS parent_name, pp.path AS parent_path, h.sha256 FROM processes p LEFT JOIN processes pp ON p.parent = pp.pid LEFT JOIN hash h ON p.path = h.path WHERE p.path != '';

2. Services:
   SELECT name, display_name, path, start_type, status, user_account FROM services;

3. Scheduled Tasks:
   SELECT name, action, path, enabled, last_run_time, next_run_time FROM scheduled_tasks WHERE enabled = 1;

4. Autorun / Startup:
   SELECT name, path, source, status, type FROM startup_items;

5. Drivers:
   SELECT description, device_name, image, signed, subject FROM drivers;

### B. Network
6. Open Connections:
   SELECT pid, family, protocol, local_address, local_port, remote_address, remote_port, state FROM process_open_sockets WHERE remote_address != '' AND remote_address != '::' AND remote_address != '0.0.0.0';

7. Listening Ports:
   SELECT pid, port, protocol, address FROM listening_ports;

8. DNS Cache:
   SELECT name, type, answer FROM windows_dns_cache WHERE answer != '';

### C. Persistence
9. Registry Run Keys:
   SELECT path, name, data, type FROM registry WHERE key LIKE 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run%' OR key LIKE 'HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run%';

10. WMI Event Subscriptions (advanced persistence):
    SELECT name, query, relative_path FROM wmi_event_filters;

11. Browser Extensions:
    SELECT name, identifier, version, path, author FROM chrome_extensions;

### D. Users & Auth
12. User Accounts:
    SELECT uid, username, type, directory FROM users;

13. Logged In Users:
    SELECT user, tty, host, time, type FROM logged_in_users;

14. Windows Security Events (recent logons):
    SELECT datetime, source, provider_name, eventid, data FROM windows_eventlog WHERE channel = 'Security' AND eventid IN (4624, 4625, 4648, 4720) ORDER BY datetime DESC LIMIT 200;

### E. Suspicious Files
15. Recent executables in user temp dirs:
    SELECT path, filename, size, mtime, sha256 FROM hash WHERE path IN (SELECT path FROM file WHERE (directory LIKE 'C:\Users\%\AppData\Local\Temp\%' OR directory LIKE 'C:\Windows\Temp\%') AND filename LIKE '%.exe' OR filename LIKE '%.dll' OR filename LIKE '%.ps1' OR filename LIKE '%.bat' OR filename LIKE '%.vbs');

16. Unsigned DLLs loaded by processes:
    SELECT p.name AS process_name, p.pid, pm.path AS dll_path FROM processes p JOIN process_memory_map pm ON p.pid = pm.pid WHERE pm.path LIKE '%.dll' AND pm.path NOT LIKE 'C:\Windows\System32\%' AND pm.path NOT LIKE 'C:\Windows\WinSxS\%';

## Fase 2: ThorLite Scan
1. Scan: C:\Users\*\AppData\Local\Temp\
2. Scan: C:\Windows\Temp\
3. Scan: C:\ProgramData\
4. Process scan

## Fase 3: Threat Intel
1. Cek semua remote_address IP publik dari query #6 di VT + AbuseIPDB
2. Cek sha256 dari executables di temp dirs (query #15) di VT

## Fase 4: Anomaly Detection
Flag:
- Process: parent-child anomali (cmd.exe spawned by excel.exe, powershell by winword.exe)
- Process: misspelled names (scvhost, csrrs, lssas)
- Process: legitimate name tapi path salah (svchost bukan dari System32)
- Service: unsigned service binary, path aneh
- Network: koneksi ke IP publik dari proses yang biasanya lokal
- Registry: Run key dengan path ke temp directory atau encoded command
- Scheduled Task: task baru yang jalankan script dari temp/AppData
- WMI: event subscription apapun (jarang dipakai legitimate, sering malware)
- Drivers: unsigned driver
- DNS Cache: domain DGA/mencurigakan

## Fase 5: Output JSON
Sama format seperti Linux triage — JSON dengan raw_data, anomalies, ioc_list.
```

---

## Manual Mode: osquery Queries

```sql
-- Cek proses yang menyamar
-- svchost.exe HARUS parent dari services.exe (PID biasanya < 1000)
SELECT p.pid, p.name, p.path, p.parent, pp.name AS parent_name
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.name = 'svchost.exe' AND pp.name != 'services.exe';

-- Cek PowerShell dengan encoded command
SELECT pid, name, cmdline FROM processes
WHERE name LIKE '%powershell%' AND (cmdline LIKE '%-enc%' OR cmdline LIKE '%-e %' OR cmdline LIKE '%frombase64%');

-- Cek WMI persistence
SELECT * FROM wmi_event_filters;
SELECT * FROM wmi_filter_consumer_binding;
SELECT * FROM wmi_script_event_consumers;

-- Unsigned services
SELECT name, path, start_type FROM services
WHERE path NOT LIKE '%System32%' AND start_type = 'AUTO_START';
```

---

## MITRE ATT&CK Mapping

| Query | Technique | ID |
|-------|-----------|-----|
| Run keys | Persistence: Registry Run Keys | T1547.001 |
| Scheduled Tasks | Persistence: Scheduled Task | T1053.005 |
| WMI Subscriptions | Persistence: WMI Event Subscription | T1546.003 |
| PowerShell encoded | Execution: PowerShell | T1059.001 |
| Parent-child anomali | Defense Evasion: Masquerading | T1036 |
| DNS cache DGA | C2: DNS | T1071.004 |
| Unsigned drivers | Persistence: Kernel Drivers | T1547.006 |
