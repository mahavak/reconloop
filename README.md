# ReconLoop

Multi-target passive reconnaissance loop for authorized security testing.

## Features

- **6 phases per target**: DNS records, subdomain enumeration, HTTP headers, SSL info, port scan, service fingerprinting
- **Maker-checker structure**: phases produce findings, separate checker validates
- **State on disk**: JSON + Markdown per target, global overview
- **Brakes**: max iterations, timeout, no-progress detection, 2-consecutive-pass exit
- **Multi-target**: scan 1 or 100 domains from a config file or CLI args
- **Cron-ready**: single-pass mode for scheduled monitoring with diff detection

## Install

```bash
cd recon-loop
pip install -e .
```

## Usage

### Scan from CLI

```bash
# Single target
reconloop --target example.com

# Multiple targets
reconloop --target example.com --target test.com --target api.example.com

# With explicit IPs (skip DNS resolution)
reconloop --target example.com:1.2.3.4

# Custom settings
reconloop --target example.com --max-iter 5 --timeout 300 --output-dir ~/my-recon
```

### Scan from config file

```bash
reconloop --config targets.yaml
```

Example `targets.yaml`:

```yaml
targets:
  dutchdataapi.nl: 178.105.196.242
  eu-regelgeving.nl: null        # auto-resolve
  hdltracker.nl: null

settings:
  max_iterations: 10
  timeout_seconds: 600
  required_passes: 2
  output_dir: ~/recon-loops
```

### Single-pass mode (for cron)

```bash
# Run once, no iteration loop — just scan + write state + exit
reconloop --config targets.yaml --single-pass

# Diff against previous run
reconloop --config targets.yaml --diff
```

## Output

```
~/recon-loops/
├── STATE.md                    # Global overview (all targets)
├── <target>/
│   ├── state.json              # Machine state (full findings)
│   └── state.md                # Human-readable snapshot
```

## Phases

| # | Phase | Tool | What it finds |
|---|-------|------|---------------|
| 1 | dns_records | dig | A, MX, TXT, NS, AAAA, CNAME |
| 2 | subdomains | subfinder | Passive subdomain enumeration |
| 3 | http_headers | curl -sI | Security headers, server, live hosts |
| 4 | ssl_info | openssl s_client | Cert issuer, expiry, days remaining |
| 5 | port_scan | nmap -sT | Open TCP ports (top 100) |
| 6 | services | nmap -sV | Service versions on open ports |

## Scope

**Passive only.** No exploitation, no active vulnerability scanning. For active scanning, use the recon-loop-template.py from the loop-engineering skill.

## Requirements

- Python 3.10+
- dig, nmap, curl, openssl (system packages)
- subfinder (Go binary, `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`)

## License

MIT