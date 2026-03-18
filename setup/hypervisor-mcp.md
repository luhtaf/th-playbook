# Setup: Hypervisor MCP

[← Kembali ke Ringkasan](../README.md)

MCP server untuk hunting di environment hypervisor — vSphere/ESXi dan Proxmox. Claude bisa inspect VM configs, cek logs, detect anomali tanpa kamu login manual ke console.

---

## vSphere / ESXi

### 1. Prerequisites

```bash
# Install pyvmomi (VMware SDK for Python)
pip install pyvmomi

# Atau govc (CLI untuk vSphere)
# Download: https://github.com/vmware/govmomi/releases
curl -L https://github.com/vmware/govmomi/releases/latest/download/govc_Linux_x86_64.tar.gz | tar xz
mv govc /usr/local/bin/

# Set credentials
export GOVC_URL=https://vcenter.local/sdk
export GOVC_USERNAME=administrator@vsphere.local
export GOVC_PASSWORD=password
export GOVC_INSECURE=1  # kalau self-signed cert
```

### 2. MCP Server (vSphere)

```python
# File: vsphere_mcp_server.py

import subprocess
import json
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vsphere-hunter")

def govc(cmd: str) -> str:
    """Run govc command."""
    result = subprocess.run(
        f"govc {cmd}",
        shell=True, capture_output=True, text=True, timeout=30,
        env={**os.environ}
    )
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def vsphere_list_vms() -> str:
    """List semua VM di vSphere dengan status power."""
    return govc("ls -l /*/vm/**")

@mcp.tool()
def vsphere_vm_info(vm_path: str) -> str:
    """Detail info VM tertentu.

    Args:
        vm_path: Path VM (misal: /Datacenter/vm/MyVM)
    """
    return govc(f"vm.info -json '{vm_path}'")

@mcp.tool()
def vsphere_vm_snapshots(vm_path: str) -> str:
    """List snapshots VM (detect snapshot anomali).

    Args:
        vm_path: Path VM
    """
    return govc(f"snapshot.tree -vm '{vm_path}'")

@mcp.tool()
def vsphere_host_logs(host: str, log_type: str = "hostd") -> str:
    """Ambil logs dari ESXi host.

    Args:
        host: ESXi host IP/hostname
        log_type: Tipe log (hostd, vpxa, auth, shell, vobd)
    """
    result = subprocess.run(
        ["ssh", f"root@{host}", f"tail -500 /var/log/{log_type}.log"],
        capture_output=True, text=True, timeout=30
    )
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def vsphere_recent_tasks() -> str:
    """List task terbaru di vCenter (detect activity mencurigakan)."""
    return govc("tasks -json")

@mcp.tool()
def vsphere_permissions() -> str:
    """Audit permissions di vSphere."""
    return govc("permissions.ls -json")

@mcp.tool()
def vsphere_events(max_events: int = 100) -> str:
    """Ambil recent events dari vCenter.

    Args:
        max_events: Jumlah events terakhir
    """
    return govc(f"events -n {max_events} -json")

if __name__ == "__main__":
    mcp.run()
```

---

## Proxmox VE

### 1. Prerequisites

```bash
# Proxmox API access
# Buat API token di Datacenter → Permissions → API Tokens
# Note: token ID dan secret

# Install proxmoxer (Python SDK)
pip install proxmoxer requests

# Atau pakai pvesh (CLI, sudah built-in di Proxmox node)
pvesh get /nodes --output-format json
```

### 2. MCP Server (Proxmox)

```python
# File: proxmox_mcp_server.py

import json
from proxmoxer import ProxmoxAPI
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("proxmox-hunter")

# Config — sesuaikan
PVE_HOST = "proxmox.local"
PVE_USER = "root@pam"
PVE_TOKEN_NAME = "threat-hunter"
PVE_TOKEN_VALUE = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

def get_proxmox():
    return ProxmoxAPI(
        PVE_HOST,
        user=PVE_USER,
        token_name=PVE_TOKEN_NAME,
        token_value=PVE_TOKEN_VALUE,
        verify_ssl=False
    )

@mcp.tool()
def pve_list_vms() -> str:
    """List semua VM dan container di Proxmox cluster."""
    proxmox = get_proxmox()
    results = []
    for node in proxmox.nodes.get():
        node_name = node["node"]
        # VMs
        for vm in proxmox.nodes(node_name).qemu.get():
            vm["node"] = node_name
            vm["type"] = "qemu"
            results.append(vm)
        # Containers
        for ct in proxmox.nodes(node_name).lxc.get():
            ct["node"] = node_name
            ct["type"] = "lxc"
            results.append(ct)
    return json.dumps(results, indent=2)

@mcp.tool()
def pve_vm_config(node: str, vmid: int) -> str:
    """Ambil konfigurasi VM (detect perubahan tidak sah).

    Args:
        node: Nama node Proxmox
        vmid: VM ID
    """
    proxmox = get_proxmox()
    config = proxmox.nodes(node).qemu(vmid).config.get()
    return json.dumps(config, indent=2)

@mcp.tool()
def pve_node_syslog(node: str, limit: int = 200) -> str:
    """Ambil syslog dari node Proxmox.

    Args:
        node: Nama node
        limit: Jumlah baris
    """
    proxmox = get_proxmox()
    logs = proxmox.nodes(node).syslog.get(limit=limit)
    return json.dumps(logs, indent=2)

@mcp.tool()
def pve_tasks(node: str = "") -> str:
    """List task terbaru (backup, migration, dll).

    Args:
        node: Nama node (kosong = semua)
    """
    proxmox = get_proxmox()
    if node:
        tasks = proxmox.nodes(node).tasks.get(limit=50)
    else:
        tasks = proxmox.cluster.tasks.get(limit=50)
    return json.dumps(tasks, indent=2)

@mcp.tool()
def pve_users_permissions() -> str:
    """Audit users dan permissions di Proxmox."""
    proxmox = get_proxmox()
    users = proxmox.access.users.get(full=1)
    roles = proxmox.access.roles.get()
    acl = proxmox.access.acl.get()
    return json.dumps({"users": users, "roles": roles, "acl": acl}, indent=2)

@mcp.tool()
def pve_firewall_log(node: str, limit: int = 100) -> str:
    """Ambil firewall log dari node.

    Args:
        node: Nama node
        limit: Jumlah entries
    """
    proxmox = get_proxmox()
    logs = proxmox.nodes(node).firewall.log.get(limit=limit)
    return json.dumps(logs, indent=2)

if __name__ == "__main__":
    mcp.run()
```

### Registrasi di Claude

```json
{
  "mcpServers": {
    "vsphere": {
      "command": "python",
      "args": ["/path/to/vsphere_mcp_server.py"],
      "env": {
        "GOVC_URL": "https://vcenter.local/sdk",
        "GOVC_USERNAME": "administrator@vsphere.local",
        "GOVC_PASSWORD": "password",
        "GOVC_INSECURE": "1"
      }
    },
    "proxmox": {
      "command": "python",
      "args": ["/path/to/proxmox_mcp_server.py"]
    }
  }
}
```

## 3. Keamanan

```bash
# Buat user/role khusus hunting dengan READ-ONLY access

# vSphere:
# Buat role "ThreatHunter" dengan privileges:
# - Browse Datastore, Read VM Config, View Events
# Assign ke user khusus

# Proxmox:
# Buat role PVEAuditor (sudah built-in, read-only)
pveum user add threat-hunter@pve
pveum aclmod / -user threat-hunter@pve -role PVEAuditor
```

---

## Hunt Queries via Claude

```
"Pakai Hypervisor MCP:
1. List semua VM, cek mana yang baru dibuat dalam 7 hari terakhir
2. Cek snapshots — ada yang dibuat di jam tidak wajar?
3. Audit permissions — siapa punya admin access
4. Baca host logs, cari SSH login dari IP tidak dikenal
5. Cek VM config — ada disk/network tambahan yang aneh?
6. Laporkan anomali"
```
