# Hunt: Container Escape Detection

[← Kembali ke Ringkasan](../../README.md)

**Goal:** Deteksi apakah container berhasil escape ke host node.
**MCP:** Kubernetes MCP + osquery (di node).

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter. Cari indikasi container escape di cluster.
Pakai Kubernetes MCP + osquery MCP (untuk node-level inspection).

## Step 1: Identifikasi Container Berisiko (Kubernetes MCP)

1. List pods dengan privileged: true
2. List pods dengan hostPID/hostNetwork/hostIPC: true
3. List pods mounting sensitive host paths:
   - /var/run/docker.sock
   - /proc
   - /sys
   - /etc
   - /root
4. List pods dengan capabilities tambahan:
   - SYS_ADMIN, SYS_PTRACE, NET_ADMIN, DAC_READ_SEARCH
5. List pods yang running sebagai root

## Step 2: Node-Level Check (osquery MCP, di tiap node)

6. Cek proses container runtime:
   SELECT pid, name, cmdline FROM processes WHERE name IN ('containerd', 'dockerd', 'crio');

7. Cek proses BUKAN dari container tapi mencurigakan:
   SELECT pid, name, path, cmdline FROM processes WHERE path NOT LIKE '/usr/%' AND path NOT LIKE '/bin/%' AND path NOT LIKE '/sbin/%' AND name NOT IN ('containerd', 'kubelet', 'kube-proxy');

8. Cek file baru di host filesystem (escape indicator):
   SELECT path, filename, mtime FROM file WHERE directory = '/tmp/' AND mtime > (strftime('%s','now') - 3600);

9. Cek koneksi dari node ke IP external:
   SELECT pid, remote_address, remote_port FROM process_open_sockets WHERE remote_port != 0 AND remote_address NOT LIKE '10.%' AND remote_address NOT LIKE '172.%' AND remote_address NOT LIKE '192.168.%';

10. Cek mount point anomali (container mounting host):
    SELECT device, path, type, flags FROM mounts WHERE path LIKE '/host%' OR type = 'overlay';

## Step 3: Analisis
Flag:
- Container yang bisa akses docker.sock = bisa spawn container baru di host
- Container dengan SYS_ADMIN + hostPID = bisa nsenter ke host
- Proses baru di node yang bukan dari K8s/container runtime
- File baru di /tmp node yang bukan dari system process

Output: JSON dengan risk assessment per pod dan per node.
```

---

## Manual Checks

```bash
# Dari node — cek apakah ada proses escape
ps auxef | grep -v "containerd\|kubelet\|kube-proxy\|calico\|flannel" | grep -v "\[k"

# Cek docker.sock access
ls -la /var/run/docker.sock
# Kalau container mount ini, mereka bisa: docker run --privileged -v /:/host

# Cek nsenter usage (container escape tool)
grep "nsenter" /var/log/audit/audit.log 2>/dev/null
```
