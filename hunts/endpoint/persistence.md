# Hunt: Persistence Mechanisms

[← Kembali ke Ringkasan](../../README.md)

**Goal:** Cari semua cara attacker bisa bertahan di endpoint setelah reboot.
**MCP:** osquery.

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter. Cari semua persistence mechanisms di endpoint.
Pakai osquery MCP. Jalankan semua query berikut, analisis hasilnya.

### Linux Persistence
1. Crontab (semua user):
   SELECT event, minute, hour, day_of_month, month, day_of_week, command, path FROM crontab;

2. Systemd services (user-created):
   SELECT id, description, fragment_path, active_state, sub_state FROM systemd_units WHERE fragment_path NOT LIKE '/usr/lib/%' AND fragment_path != '';

3. Init scripts:
   SELECT name, path, status FROM startup_items;

4. SSH authorized_keys:
   SELECT u.username, k.key, k.key_file FROM users u JOIN authorized_keys k ON u.uid = k.uid;

5. Shell profile hooks (.bashrc, .profile):
   SELECT path, filename, mtime, size FROM file WHERE (path LIKE '/home/%/.bashrc' OR path LIKE '/home/%/.profile' OR path LIKE '/root/.bashrc' OR path LIKE '/root/.profile');

6. Kernel modules:
   SELECT name, size, used_by, status FROM kernel_modules;

7. SUID binaries (non-standard):
   SELECT path, permissions FROM suid_bin WHERE path NOT LIKE '/usr/%' AND path NOT LIKE '/bin/%';

8. LD_PRELOAD hijack:
   SELECT * FROM file WHERE path = '/etc/ld.so.preload';

### Windows Persistence
9. Registry Run Keys:
   SELECT path, name, data FROM registry WHERE key LIKE '%CurrentVersion\Run%';

10. Scheduled Tasks:
    SELECT name, action, path, enabled FROM scheduled_tasks WHERE enabled = 1;

11. Services (auto-start, non-Microsoft):
    SELECT name, display_name, path, start_type, user_account FROM services WHERE start_type = 'AUTO_START';

12. WMI Event Subscriptions:
    SELECT * FROM wmi_event_filters;

13. Startup folder:
    SELECT path, filename, mtime FROM file WHERE directory LIKE '%Start Menu\Programs\Startup%';

14. Browser extensions:
    SELECT name, identifier, path, author FROM chrome_extensions;

### Analisis
Untuk setiap result, flag:
- Entry yang baru dibuat (mtime < 7 hari)
- Entry yang menjalankan binary dari lokasi non-standar
- Entry yang mengandung encoded/obfuscated commands
- Entry dengan user account SYSTEM tapi binary di user directory
- SSH key yang bukan milik user resmi

Output JSON: list of persistence findings dengan severity dan recommendation.
```

---

## Manual Quick Check

```bash
# Linux — quick persistence check
osqueryi --json "SELECT * FROM crontab WHERE command LIKE '%curl%' OR command LIKE '%wget%' OR command LIKE '%base64%' OR command LIKE '%/tmp/%'"

# Windows — quick persistence check
osqueryi --json "SELECT name, data FROM registry WHERE key LIKE '%CurrentVersion\Run%' AND (data LIKE '%temp%' OR data LIKE '%appdata%' OR data LIKE '%-enc%')"
```
