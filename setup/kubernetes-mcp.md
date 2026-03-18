# Setup: Kubernetes MCP

[← Kembali ke Ringkasan](../README.md)

MCP server yang memberi Claude akses langsung ke cluster Kubernetes. Claude bisa list pods, baca logs, inspect configs, cek RBAC — tanpa kamu ketik kubectl manual.

---

## 1. Prerequisites

```bash
# kubectl harus sudah terinstall dan configured
kubectl version
kubectl get nodes  # pastikan connected ke cluster

# kubeconfig harus ready
cat ~/.kube/config
```

## 2. Install Kubernetes MCP Server

### Option A: Community MCP Server

```bash
# Cari di npm registry
npx -y @anthropic-ai/mcp-kubernetes

# Atau:
npm install -g kubernetes-mcp-server
```

### Option B: Custom MCP Server (Python)

```python
# File: k8s_mcp_server.py

import subprocess
import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("kubernetes-hunter")

@mcp.tool()
def kubectl_get(resource: str, namespace: str = "", output: str = "json") -> str:
    """Jalankan kubectl get untuk resource tertentu.

    Args:
        resource: Resource type (pods, deployments, services, secrets, etc.)
        namespace: Namespace (kosong = semua namespace)
        output: Output format (json, yaml, wide)
    """
    cmd = ["kubectl", "get", resource, "-o", output]
    if namespace:
        cmd.extend(["-n", namespace])
    else:
        cmd.append("--all-namespaces")

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def kubectl_describe(resource: str, name: str, namespace: str = "default") -> str:
    """Describe resource Kubernetes untuk detail lengkap.

    Args:
        resource: Resource type (pod, deployment, node, etc.)
        name: Nama resource
        namespace: Namespace
    """
    result = subprocess.run(
        ["kubectl", "describe", resource, name, "-n", namespace],
        capture_output=True, text=True, timeout=30
    )
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def kubectl_logs(pod: str, namespace: str = "default", container: str = "", tail: int = 100) -> str:
    """Ambil logs dari pod.

    Args:
        pod: Nama pod
        namespace: Namespace
        container: Nama container (kalau multi-container pod)
        tail: Jumlah baris terakhir
    """
    cmd = ["kubectl", "logs", pod, "-n", namespace, f"--tail={tail}"]
    if container:
        cmd.extend(["-c", container])

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def kubectl_exec(pod: str, command: str, namespace: str = "default", container: str = "") -> str:
    """Eksekusi command di dalam pod (hati-hati!).

    Args:
        pod: Nama pod
        command: Command yang mau dijalankan
        namespace: Namespace
        container: Nama container
    """
    cmd = ["kubectl", "exec", pod, "-n", namespace, "--", "sh", "-c", command]
    if container:
        cmd.insert(3, "-c")
        cmd.insert(4, container)

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def kubectl_get_events(namespace: str = "") -> str:
    """Ambil Kubernetes events (sorted by time).

    Args:
        namespace: Namespace (kosong = semua namespace)
    """
    cmd = ["kubectl", "get", "events", "--sort-by=.lastTimestamp"]
    if namespace:
        cmd.extend(["-n", namespace])
    else:
        cmd.append("--all-namespaces")

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout if result.returncode == 0 else json.dumps({"error": result.stderr})

@mcp.tool()
def kubectl_rbac_check(namespace: str = "") -> str:
    """Audit RBAC — list clusterrolebindings dan rolebindings.

    Args:
        namespace: Namespace (kosong = cluster-wide)
    """
    results = {}

    # ClusterRoleBindings
    r1 = subprocess.run(
        ["kubectl", "get", "clusterrolebindings", "-o", "json"],
        capture_output=True, text=True, timeout=30
    )
    results["clusterrolebindings"] = json.loads(r1.stdout) if r1.returncode == 0 else r1.stderr

    # RoleBindings
    cmd = ["kubectl", "get", "rolebindings", "-o", "json"]
    if namespace:
        cmd.extend(["-n", namespace])
    else:
        cmd.append("--all-namespaces")

    r2 = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    results["rolebindings"] = json.loads(r2.stdout) if r2.returncode == 0 else r2.stderr

    return json.dumps(results, indent=2)

if __name__ == "__main__":
    mcp.run()
```

### Registrasi di Claude

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "python",
      "args": ["/path/to/k8s_mcp_server.py"]
    }
  }
}
```

## 3. Keamanan

```bash
# PENTING: Gunakan kubeconfig dengan RBAC yang terbatas untuk hunting
# Jangan pakai cluster-admin kalau tidak perlu

# Buat service account khusus hunting
kubectl create serviceaccount threat-hunter -n kube-system

# Beri read-only access
kubectl create clusterrolebinding threat-hunter-readonly \
    --clusterrole=view \
    --serviceaccount=kube-system:threat-hunter

# Generate kubeconfig untuk service account
# Set KUBECONFIG env var di MCP server
```

## 4. Verifikasi

```
Prompt ke Claude:
"Pakai Kubernetes MCP, list semua pods di semua namespace"

Expected: Claude mengembalikan daftar pods
```

---

## Hunt Queries via Claude

```
"Pakai Kubernetes MCP:
1. List semua pods, cek mana yang pakai image dari registry tidak dikenal
2. Cek pods yang running sebagai privileged
3. Cek RBAC — siapa yang punya cluster-admin
4. Cek events untuk activity mencurigakan
5. Laporkan anomali"
```
