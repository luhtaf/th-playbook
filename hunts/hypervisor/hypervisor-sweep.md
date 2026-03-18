# Hunt: Hypervisor Sweep

[← Kembali ke Ringkasan](../../README.md)

**Role:** Kamu senior, Claude kuli.
**Target:** vSphere / Proxmox environment.
**MCP:** Hypervisor MCP + osquery (di management node).

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter untuk hypervisor environment.
Pakai Hypervisor MCP.

## vSphere Hunting

### A. VM Inventory & Anomali
1. vsphere_list_vms() — list semua VM
   Flag:
   - VM baru yang tidak dikenal
   - VM yang powered on tapi bukan production workload
   - VM dengan nama mencurigakan atau random

2. Untuk setiap VM mencurigakan: vsphere_vm_info()
   Cek:
   - Siapa yang buat (annotation/owner)
   - Kapan dibuat
   - Resource allocation (cryptominer = high CPU)

### B. Snapshot Anomali
3. vsphere_vm_snapshots() — untuk semua VM
   Flag:
   - Snapshot yang dibuat di jam tidak wajar (dini hari)
   - Snapshot oleh user bukan admin
   - Snapshot yang sudah lama tapi tidak dihapus (storage exhaustion attack)

### C. Permission Audit
4. vsphere_permissions()
   Flag:
   - User baru dengan admin privileges
   - Service account dengan full access
   - Permission changes dalam 7 hari terakhir

### D. Event & Activity
5. vsphere_events(500)
   Cari:
   - Login dari IP tidak biasa
   - VM creation/deletion events
   - Permission changes
   - SSH enable/disable di ESXi

### E. Host Logs
6. vsphere_host_logs(host, "auth") — untuk setiap ESXi host
   Cari: failed login, successful login dari IP baru
7. vsphere_host_logs(host, "shell")
   Cari: command execution via ESXi shell
8. vsphere_host_logs(host, "hostd")
   Cari: VM config changes, snapshot operations

## Proxmox Hunting

### A. VM & Container Inventory
1. pve_list_vms()
   Flag: VM/CT baru, status anomali

### B. Config Audit
2. pve_vm_config(node, vmid) — untuk setiap VM
   Cek:
   - Network bridge assignment (exfiltration via separate VLAN?)
   - Disk attachment baru
   - PCI passthrough (GPU = cryptominer?)

### C. Permissions
3. pve_users_permissions()
   Flag: user baru, role changes, excessive permissions

### D. Logs
4. pve_node_syslog(node, 500)
   Cari: login anomali, API calls mencurigakan
5. pve_tasks(node)
   Cari: backup deletion, VM migration anomali

### E. Firewall
6. pve_firewall_log(node)
   Cari: blocked connections, policy changes

## Output JSON
{
  "environment": "vSphere|Proxmox",
  "hunt_timestamp": "<UTC>",
  "summary": {
    "total_vms": N,
    "total_hosts": N,
    "anomalies_found": N,
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL"
  },
  "anomalies": [
    {
      "type": "vm|permission|snapshot|login|config",
      "severity": "...",
      "description": "...",
      "evidence": {...},
      "reasoning": "...",
      "recommendation": "..."
    }
  ]
}
```

---

## Manual Quick Checks

### vSphere (via SSH ke ESXi)

```bash
# Cek siapa login
grep "Accepted\|authenticated" /var/log/auth.log | tail -20

# Cek command yang dijalankan via shell
cat /var/log/shell.log | tail -20

# Cek VM creation events
grep "Created\|Removed\|Powered" /var/log/hostd.log | tail -20

# Cek snapshot activity
grep -i "snapshot" /var/log/hostd.log | tail -20
```

### Proxmox (di node)

```bash
# Cek login ke web UI
grep "successful auth" /var/log/pve/pveproxy.log | tail -20

# Cek API calls (POST/PUT/DELETE = perubahan)
grep "POST\|PUT\|DELETE" /var/log/pve/pveproxy.log | tail -20

# Cek task history
pvesh get /cluster/tasks --limit 20

# Cek user permissions
pveum user list
pveum acl list
```

---

## MITRE ATT&CK Mapping

| Check | Technique | ID |
|-------|-----------|-----|
| VM creation anomali | Resource Hijacking | T1496 |
| Snapshot manipulation | Data Staged | T1074 |
| Permission escalation | Account Manipulation | T1098 |
| ESXi shell access | Remote Services: SSH | T1021.004 |
| Config tampering | Impair Defenses | T1562 |
