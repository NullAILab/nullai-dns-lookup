# DNS Lookup CLI

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

> **Difficulty:** Beginner | **Language:** Python | **Requires:** dnspython, python-whois

CLI tool for DNS and WHOIS reconnaissance. Queries A, AAAA, MX, NS, TXT, CNAME, SOA records in one shot, performs reverse PTR lookups, and fetches WHOIS registration data. All output is available as structured JSON for scripting. Useful for domain enumeration, infrastructure mapping, and basic OSINT.

---

## Project Structure

```
04-dns-lookup-cli/
├── README.md
├── .gitignore
├── src/
│   ├── dns_lookup.py     ← Query library (DNS + WHOIS)
│   ├── main.py           ← CLI: lookup / reverse / whois / system
│   └── requirements.txt
└── docs/
    └── NOTES.md
```

---

## Installation

```bash
cd src
pip install -r requirements.txt
```

---

## Usage

```bash
# Full DNS record dump for a domain
python main.py lookup example.com

# Query specific record types
python main.py lookup example.com --types A,AAAA,MX,TXT

# Reverse (PTR) lookup
python main.py reverse 93.184.216.34

# WHOIS registration info
python main.py whois example.com

# System resolver (getaddrinfo — both v4 and v6)
python main.py system scanme.nmap.org

# Machine-readable JSON output (pipe to jq)
python main.py lookup example.com --json | jq '.records[] | select(.record_type=="MX")'
```

**Example output:**
```
────────────────────────── DNS LOOKUP ──────────────────────────
  Domain : example.com
────────────────────────────────────────────────────────────────
  A          86400s   93.184.216.34
  AAAA       86400s   2606:2800:21f:cb07:6820:80da:af6b:8b2c
  MX         86400s   0 .
  NS          3600s   a.iana-servers.net.
  NS          3600s   b.iana-servers.net.
  TXT        86400s   "v=spf1 -all"
  SOA        86400s   ns.icann.org. noc.dns.icann.org. ...
```

---

## How It Works

### DNS Query Layer (`dns_lookup.py`)
Uses `dnspython` to query resolvers directly — bypassing the OS resolver so you get full access to TTLs, MX priorities, SOA fields, and TXT strings. Each record type is queried independently, errors are captured per-type without aborting the full lookup.

### Reverse DNS
Converts an IP to its `in-addr.arpa` name using `dns.reversename`, then queries PTR records. Returns all PTR entries for the address.

### WHOIS
Uses `python-whois` to fetch and normalise registrar data. Output is inconsistent across registrars; the library handles 500+ TLD formats. Kept as an optional dependency — the core DNS tool works without it.

### JSON mode
All query functions return dataclasses. `--json` calls `dataclasses.asdict()` and pretty-prints the result. Pipe to `jq` for filtering and scripting.

---

---

## Challenges & Extensions

- Add **subdomain brute-force** from a wordlist (DNS enumeration)
- Add **zone transfer attempt** (`AXFR`) — succeeds against misconfigured servers
- Add **DNS over HTTPS (DoH)** support (Cloudflare / Google resolvers)
- Add **SPF/DKIM/DMARC parser** — extract and interpret email security records
- Query **multiple domains from a file** and export a CSV report

---

## References

- [dnspython docs](https://dnspython.readthedocs.io/)
- [RFC 1035 — DNS specification](https://tools.ietf.org/html/rfc1035)
- [DNS record types — Cloudflare](https://www.cloudflare.com/learning/dns/dns-records/)
- MITRE ATT&CK: [T1590.002 — DNS](https://attack.mitre.org/techniques/T1590/002/)

---

