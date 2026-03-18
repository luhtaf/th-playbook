# Hunt: C2 Beaconing Detection

[← Kembali ke Ringkasan](../../README.md)

**Goal:** Deteksi malware yang "calling home" ke C2 server secara berkala.
**MCP:** Filesystem MCP (baca firewall/DNS logs) + Threat Intel MCP.

---

## Konsep Beaconing

```
Malware → beacon setiap N detik/menit → C2 Server
Pattern: koneksi reguler ke 1 IP/domain, interval konsisten, traffic kecil

Contoh:
10:00:00 → 185.x.x.x
10:05:02 → 185.x.x.x  (jitter ~2s)
10:10:01 → 185.x.x.x
10:15:03 → 185.x.x.x
```

---

## Full Auto (Suruh Claude)

```
Kamu adalah Threat Hunter. Cari C2 beaconing di network logs.
Pakai Filesystem MCP (baca log files) + Threat Intel MCP.

## Step 1: Baca Data
1. Baca firewall traffic log (CSV/JSON) dari /evidence/firewall/
2. Baca DNS query log dari /evidence/dns/

## Step 2: Beaconing Analysis (Firewall)
Untuk setiap pasangan (src_ip, dst_ip) di traffic log:
1. Hitung jumlah koneksi
2. Hitung interval rata-rata antar koneksi
3. Hitung standard deviation interval
4. Flag sebagai beaconing jika:
   - Jumlah koneksi > 20 dalam 24 jam
   - Standard deviation interval < 10% dari rata-rata (reguler)
   - dst_ip adalah IP publik
   - Traffic size konsisten (bukan browsing biasa)

## Step 3: DNS Beaconing
Untuk setiap domain yang di-query:
1. Hitung jumlah query
2. Cek apakah domain terlihat DGA:
   - Banyak consonant berturutan
   - Panjang > 15 karakter
   - Random-looking (high entropy)
3. Cek apakah TXT record query (DNS tunneling)
4. Hitung NXDOMAIN ratio (DGA = banyak NXDOMAIN)

## Step 4: Threat Intel
Untuk setiap dst_ip dan domain yang flagged:
1. Cek di VirusTotal via Threat Intel MCP
2. Cek di AbuseIPDB
3. Categorize: confirmed malicious / suspicious / unknown

## Step 5: Output
{
  "beaconing_candidates": [
    {
      "source_ip": "192.168.1.50",
      "destination": "185.x.x.x",
      "type": "IP|domain",
      "connection_count": 288,
      "avg_interval_seconds": 300,
      "interval_stddev": 15,
      "jitter_percent": 5.0,
      "avg_bytes": 256,
      "confidence": "HIGH|MEDIUM|LOW",
      "threat_intel": {
        "virustotal_malicious": 12,
        "abuseipdb_score": 95
      },
      "assessment": "Confirmed C2 | Likely C2 | Suspicious | Benign"
    }
  ],
  "dns_anomalies": [
    {
      "domain": "asdkjh3k.xyz",
      "query_count": 500,
      "type": "DGA|tunneling|suspicious",
      "nxdomain_ratio": 0.95,
      "threat_intel": {...}
    }
  ]
}
```

---

## Manual Analysis

### Firewall Log (CLI)

```bash
# Extract unique dst IPs with connection count
awk -F',' '{print $5}' traffic.csv | sort | uniq -c | sort -rn | head 20
# (sesuaikan column number dengan format CSV)

# Cek interval koneksi ke 1 IP
grep "185.x.x.x" traffic.csv | awk -F',' '{print $1}' | head 20
```

### DNS Log (CLI)

```bash
# Top queried domains
awk '{print $NF}' dns_query.log | sort | uniq -c | sort -rn | head 30

# Cari domain panjang (potential DGA)
awk '{print length($NF), $NF}' dns_query.log | sort -rn | head 20

# NXDOMAIN responses
grep "NXDOMAIN" dns_query.log | awk '{print $NF}' | sort | uniq -c | sort -rn | head 20

# TXT record queries (DNS tunneling)
grep "TXT" dns_query.log
```

### RITA (Real Intelligence Threat Analytics)

```bash
# Tool khusus beaconing detection
# https://github.com/activecm/rita

# Import Zeek/Bro logs
rita import /path/to/zeek/logs mydataset

# Analyze beacons
rita show-beacons mydataset

# Show long connections
rita show-long-connections mydataset

# Export results
rita html-report mydataset /tmp/rita-report/
```

---

## Beaconing vs Normal Traffic

| Characteristic | Beaconing (C2) | Normal (Legitimate) |
|---------------|----------------|---------------------|
| Interval | Sangat konsisten | Tidak teratur |
| Packet size | Konsisten / kecil | Bervariasi |
| Timing | 24/7 termasuk malam | Jam kerja saja |
| Destination | 1-2 IP/domain | Banyak bervariasi |
| Protocol | Sering HTTPS/DNS | Bervariasi |
| Response | Kecil (command) | Bervariasi |
