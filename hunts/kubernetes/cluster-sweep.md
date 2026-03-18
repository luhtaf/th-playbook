# Hunt: Kubernetes Cluster Sweep

[← Kembali ke Ringkasan](../../README.md)

**Role:** Kamu senior, Claude kuli.
**Target:** 1 Kubernetes cluster.
**MCP:** Kubernetes MCP + Threat Intel.

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter untuk Kubernetes. Target: cluster ini.
Pakai Kubernetes MCP.

## Fase 1: Reconnaissance

### A. Cluster Overview
1. kubectl_get("nodes") — list semua nodes, cek status
2. kubectl_get("pods") — semua pods, semua namespace
3. kubectl_get("namespaces") — cek namespace baru/aneh
4. kubectl_get_events() — recent events

### B. Image Security
5. List semua images yang dipakai:
   kubectl_get("pods") → extract semua container images
   Flag:
   - Image dari registry tidak dikenal (bukan gcr.io, docker.io, quay.io, registry internal)
   - Image tanpa tag spesifik (pakai :latest)
   - Image dengan digest yang tidak match

### C. Security Posture
6. Privileged containers:
   kubectl_get("pods") → filter spec.containers[].securityContext.privileged == true
7. Host namespace pods:
   Filter pods dengan hostNetwork: true, hostPID: true, hostIPC: true
8. Pods mounting host filesystem:
   Filter pods dengan hostPath volumes
9. Pods running as root:
   Filter pods dengan runAsUser: 0 atau tanpa securityContext

### D. RBAC Audit
10. kubectl_rbac_check() — audit semua role bindings
    Flag:
    - ServiceAccount dengan cluster-admin
    - Default serviceaccount yang punya roles
    - RoleBindings yang terlalu permissive

### E. Network
11. kubectl_get("services") — cek services, terutama NodePort/LoadBalancer yang expose
12. kubectl_get("networkpolicies") — namespace tanpa network policy = risiko lateral movement
13. kubectl_get("ingress") — cek ingress rules

### F. Secrets
14. kubectl_get("secrets") — list secrets (metadata saja!)
    Flag:
    - Secrets di namespace yang unexpected
    - Secrets yang baru dibuat
    - Secrets dengan tipe Opaque di namespace yang seharusnya tidak punya

### G. Workload Anomali
15. kubectl_logs() untuk pods yang mencurigakan dari step sebelumnya
16. Cek pod YAML untuk:
    - Environment variables yang berisi credentials
    - Command override yang mencurigakan
    - Init containers yang download dari external

## Fase 2: Analisis

Flag sebagai anomali:
- Pod di namespace kube-system yang bukan standard K8s component
- Image dari registry tidak dikenal
- Privileged container tanpa justifikasi
- ServiceAccount dengan excessive permissions
- Pod tanpa resource limits (bisa jadi cryptominer)
- Pod yang baru dibuat di jam tidak wajar
- Namespace baru yang tidak dikenal tim

## Fase 3: Output JSON
{
  "cluster": "<cluster-name>",
  "hunt_timestamp": "<UTC>",
  "summary": {
    "total_nodes": N,
    "total_pods": N,
    "total_namespaces": N,
    "anomalies_found": N,
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL"
  },
  "anomalies": [...],
  "recommendations": [...]
}
```

---

## Manual Quick Checks

```bash
# Images dari registry tidak dikenal
kubectl get pods --all-namespaces -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | sort

# Privileged pods
kubectl get pods --all-namespaces -o json | jq '.items[] | select(.spec.containers[].securityContext.privileged==true) | {ns: .metadata.namespace, name: .metadata.name}'

# cluster-admin bindings
kubectl get clusterrolebindings -o json | jq '.items[] | select(.roleRef.name=="cluster-admin") | {name: .metadata.name, subjects: .subjects}'

# Pods tanpa resource limits (cryptominer indicator)
kubectl get pods --all-namespaces -o json | jq '.items[] | select(.spec.containers[].resources.limits == null) | {ns: .metadata.namespace, name: .metadata.name}'

# Recent events (errors/warnings)
kubectl get events --all-namespaces --field-selector type=Warning --sort-by='.lastTimestamp'
```

---

## MITRE ATT&CK (Containers)

| Check | Technique | ID |
|-------|-----------|-----|
| Malicious image | Initial Access: Compromised Image | T1525 |
| Privileged container | Privilege Escalation: Privileged Container | T1611 |
| Host path mount | Privilege Escalation: Escape to Host | T1611 |
| Excessive RBAC | Privilege Escalation: Abuse Elevation | T1548 |
| No network policy | Lateral Movement: Internal Service | T1210 |
| Cryptominer (no limits) | Impact: Resource Hijacking | T1496 |
