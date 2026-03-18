# Threat Hunting Playbook

Panduan threat hunting proaktif. Pendekatan utama: **Claude AI + MCP** sebagai hunter, kamu sebagai komandan. Bisa juga full manual.

---

## Konsep

```
Kamu (komandan)
  │
  ▼
Claude AI (hunter)
  │
  ├── osquery MCP ──────→ Endpoint (Linux/Windows)
  ├── ThorLite ──────────→ File scanning (IOC/YARA)
  ├── Kubernetes MCP ────→ Cluster K8s
  ├── Hypervisor MCP ────→ vSphere / Proxmox
  ├── Filesystem MCP ────→ Baca log files
  └── Web Search MCP ────→ Threat intel lookup
```

Pasang MCP yang relevan → kasih prompt ke Claude → terima hasil analisis.

---

## Setup MCP Servers

Pasang dulu "tangan-tangan" Claude sebelum hunting:

| MCP Server | Environment | Detail Setup |
|------------|-------------|-------------|
| osquery | Linux / Windows endpoint | [Setup →](setup/osquery-mcp.md) |
| ThorLite | Semua (file IOC scanner) | [Setup →](setup/thorlite.md) |
| Kubernetes | Cluster K8s | [Setup →](setup/kubernetes-mcp.md) |
| Hypervisor | vSphere / Proxmox | [Setup →](setup/hypervisor-mcp.md) |
| Filesystem | Baca log/evidence files | [Setup →](setup/filesystem-mcp.md) |
| Web Search | OSINT & threat intel | [Setup →](setup/websearch-mcp.md) |

## Hunt Playbooks

Setelah MCP terpasang, jalankan hunt:

### Endpoint

| Playbook | Target | MCP yang Dipakai |
|----------|--------|-----------------|
| [Deep Endpoint Triage (Linux)](hunts/endpoint/linux-deep-triage.md) | 1 Linux endpoint | osquery + ThorLite |
| [Deep Endpoint Triage (Windows)](hunts/endpoint/windows-deep-triage.md) | 1 Windows endpoint | osquery + ThorLite |
| [Persistence Hunting](hunts/endpoint/persistence.md) | Linux / Windows | osquery |
| [Lateral Movement Detection](hunts/endpoint/lateral-movement.md) | Multiple endpoints | osquery + network logs |

### Kubernetes

| Playbook | Target | MCP yang Dipakai |
|----------|--------|-----------------|
| [K8s Cluster Sweep](hunts/kubernetes/cluster-sweep.md) | Cluster K8s | Kubernetes MCP |
| [Container Escape Detection](hunts/kubernetes/container-escape.md) | Node + Pods | Kubernetes MCP + osquery |

### Hypervisor

| Playbook | Target | MCP yang Dipakai |
|----------|--------|-----------------|
| [Hypervisor Sweep](hunts/hypervisor/hypervisor-sweep.md) | vSphere / Proxmox | Hypervisor MCP |

### Network

| Playbook | Target | MCP yang Dipakai |
|----------|--------|-----------------|
| [C2 Beaconing Detection](hunts/network/c2-beaconing.md) | Firewall / DNS logs | Filesystem MCP |

---

## Quick Start

```bash
# 1. Pasang minimal setup (osquery + ThorLite)
# Ikuti setup di folder setup/

# 2. Buka Claude Code / Claude Desktop

# 3. Kasih prompt:
# "Hunt endpoint Linux di 192.168.1.100.
#  Pakai osquery MCP untuk deep triage.
#  Scan semua file mencurigakan dengan ThorLite.
#  Laporkan anomali dalam format JSON."

# 4. Claude bekerja, kamu review hasilnya
```

---

> **Prinsip:** Hunt early, hunt often. Jangan tunggu alert — cari sendiri.
