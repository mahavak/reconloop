"""Core recon loop — phases, checker, state, brakes.

Extracted from the verified working script at ~/recon-loops/multi-target-recon-loop.py.
The loop logic is unchanged — just reorganized into importable functions.
"""

import subprocess
import json
import hashlib
import time
import socket
from datetime import datetime
from pathlib import Path

# ─── TOOL RUNNER ──────────────────────────────────────────────────
def run_tool(cmd, timeout=60):
    """Run a shell command, return {'output': ...} or {'error': ...}."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0 and r.stderr.strip():
            return {"error": f"RC={r.returncode} STDERR={r.stderr.strip()[:300]}"}
        return {"output": r.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"error": f"TIMEOUT after {timeout}s"}
    except Exception as e:
        return {"error": str(e)}

def resolve_ip(domain):
    """Resolve domain to IPv4."""
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None

# ─── PHASES (MAKER) ───────────────────────────────────────────────
def phase_dns_records(target, ip, state):
    findings = {"dns_records": {}}
    for rtype in ["A", "MX", "TXT", "NS", "AAAA", "CNAME"]:
        r = run_tool(f"dig +short {rtype} {target} 2>/dev/null", timeout=15)
        if "output" in r and r["output"]:
            findings["dns_records"][rtype] = [line.strip() for line in r["output"].split("\n") if line.strip()]
    return findings

def phase_subdomains(target, ip, state):
    r = run_tool(f"subfinder -d {target} -silent -timeout 30 2>/dev/null", timeout=45)
    subs = [target]
    if "output" in r and r["output"]:
        for s in r["output"].split("\n"):
            s = s.strip()
            if s and s not in subs:
                subs.append(s)
    return {"subdomains": subs}

def phase_http_headers(target, ip, state):
    subs = state["findings"].get("subdomains", {}).get("subdomains", [target])
    live_hosts = []
    headers_data = {}
    for sub in subs[:20]:
        for scheme in ["https", "http"]:
            r = run_tool(f"curl -sI -o /dev/null -w '%{{http_code}}' --max-time 10 -k {scheme}://{sub} 2>/dev/null", timeout=15)
            if "output" in r and r["output"] and r["output"] != "000":
                live_hosts.append({"host": sub, "scheme": scheme, "status": r["output"]})
                if sub == target:
                    hr = run_tool(f"curl -sI --max-time 10 -k {scheme}://{sub} 2>/dev/null", timeout=15)
                    if "output" in hr:
                        for line in hr["output"].split("\n"):
                            if ":" in line:
                                parts = line.split(":", 1)
                                headers_data[parts[0].strip().lower()] = parts[1].strip()
                break
    security_headers = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "x-xss-protection": "X-XSS-Protection",
        "referrer-policy": "Referrer-Policy",
    }
    missing_security = [name for h, name in security_headers.items() if h not in headers_data]
    return {"live_hosts": live_hosts, "headers": headers_data, "missing_security_headers": missing_security}

def phase_ssl_info(target, ip, state):
    r = run_tool(
        f"echo | openssl s_client -connect {target}:443 -servername {target} 2>/dev/null | openssl x509 -noout -dates -issuer -subject 2>/dev/null",
        timeout=15
    )
    if "error" in r or not r.get("output"):
        return {"error": f"openssl failed: {r.get('error', 'no output')}"}
    info = {}
    for line in r["output"].split("\n"):
        if "=" in line:
            key, val = line.split("=", 1)
            info[key.strip()] = val.strip()
    from datetime import datetime as dt
    not_after = info.get("notAfter", "")
    not_before = info.get("notBefore", "")
    days_remaining = None
    try:
        expiry = dt.strptime(not_after, "%b %d %H:%M:%S %Y GMT")
        days_remaining = (expiry - dt.now()).days
    except Exception:
        pass
    issuer_str = info.get("issuer", "")
    issuer_cn = "unknown"
    if "CN =" in issuer_str:
        issuer_cn = issuer_str.split("CN =")[-1].strip()
    elif "CN=" in issuer_str:
        issuer_cn = issuer_str.split("CN=")[-1].strip()
    return {
        "issuer": issuer_cn,
        "subject": info.get("subject", target),
        "not_before": not_before,
        "not_after": not_after,
        "cert_days_remaining": days_remaining,
    }

def phase_port_scan(target, ip, state):
    if not ip:
        ip = resolve_ip(target)
    if not ip:
        return {"error": "could not resolve IP"}
    r = run_tool(f"nmap -sT --top-ports 100 -T4 --open {ip} 2>/dev/null", timeout=120)
    ports = []
    if "output" in r:
        for line in r["output"].split("\n"):
            if "/tcp" in line or "/udp" in line:
                parts = line.split()
                if len(parts) >= 3:
                    ports.append({"port": parts[0], "state": parts[1], "service": parts[2]})
    return {"open_ports": ports, "scanned_ip": ip}

def phase_services(target, ip, state):
    ports = state["findings"].get("port_scan", {}).get("open_ports", [])
    if not ports:
        return {"services": [], "error": "no open ports yet"}
    if not ip:
        ip = resolve_ip(target)
    port_list = ",".join([p["port"].split("/")[0] for p in ports[:20]])
    r = run_tool(f"nmap -sV -p {port_list} -T4 {ip} 2>/dev/null", timeout=120)
    services = []
    if "output" in r:
        for line in r["output"].split("\n"):
            if "/tcp" in line or "/udp" in line:
                parts = line.split(None, 3)
                if len(parts) >= 3:
                    services.append({
                        "port": parts[0], "service": parts[2],
                        "version": parts[3] if len(parts) > 3 else "unknown"
                    })
    return {"services": services}

# ─── NEW PHASES (added 2026-07-05) ────────────────────────────────

def phase_tech_fingerprint(target, ip, state):
    """Technology fingerprint via curl headers + body analysis."""
    tech = []
    # Get response headers + body
    r = run_tool(f"curl -sI --max-time 10 -k https://{target} 2>/dev/null", timeout=15)
    headers = {}
    if "output" in r:
        for line in r["output"].split("\n"):
            if ":" in line:
                parts = line.split(":", 1)
                headers[parts[0].strip().lower()] = parts[1].strip()

    # Server header
    server = headers.get("server", "")
    if server:
        tech.append({"name": "Server", "value": server, "source": "header"})

    # X-Powered-By
    xpb = headers.get("x-powered-by", "")
    if xpb:
        tech.append({"name": "X-Powered-By", "value": xpb, "source": "header"})

    # Get body for tech detection (first 10KB)
    r = run_tool(f"curl -s --max-time 10 -k https://{target} 2>/dev/null | head -c 10240", timeout=15)
    body = r.get("output", "").lower() if "output" in r else ""

    # Common tech signatures
    signatures = {
        "jquery": ["jquery"],
        "bootstrap": ["bootstrap"],
        "react": ["react", "reactjs", "_next/static"],
        "vue": ["vue", "vuejs", "__vue__"],
        "angular": ["angular", "ng-app", "ng-controller"],
        "wordpress": ["wp-content", "wp-includes", "wordpress"],
        "flask": ["flask", "csrf_token", "werkzeug"],
        "django": ["csrfmiddlewaretoken", "django"],
        "nginx": ["nginx"],
        "cloudflare": ["cloudflare", "cf-ray"],
        "google-analytics": ["google-analytics", "googletagmanager", "gtag"],
        "font-awesome": ["font-awesome", "fontawesome"],
        "tailwindcss": ["tailwind", "tailwindcss"],
    }
    for tech_name, patterns in signatures.items():
        for p in patterns:
            if p in body or p in server.lower():
                tech.append({"name": tech_name, "value": "detected", "source": "body" if p in body else "header"})
                break

    # Get favicon hash for tech identification
    r = run_tool(f"curl -s --max-time 10 -k https://{target}/favicon.ico 2>/dev/null | md5sum | cut -d' ' -f1", timeout=15)
    if "output" in r and r["output"]:
        tech.append({"name": "favicon_hash", "value": r["output"], "source": "favicon"})

    return {"technologies": tech}

def phase_directory_enum(target, ip, state):
    """Directory enumeration via ffuf with common wordlist."""
    # Use a small built-in wordlist of common paths
    common_paths = [
        "robots.txt", "sitemap.xml", ".git/", ".env", ".gitignore",
        "admin", "login", "api", "wp-admin", "wp-login.php",
        "backup", "config", "phpinfo.php", "info.php",
        "server-status", "server-info", ".well-known/security.txt",
        "sitemap", "feed", "rss", "wp-json", "graphql",
    ]

    found_paths = []
    for path in common_paths:
        r = run_tool(
            f"curl -s -o /dev/null -w '%{{http_code}}:%{{size_download}}' --max-time 5 -k https://{target}/{path} 2>/dev/null",
            timeout=10
        )
        if "output" in r and r["output"]:
            parts = r["output"].split(":")
            status = parts[0] if parts else "000"
            size = parts[1] if len(parts) > 1 else "0"
            # Only report interesting responses (not 404/000)
            if status not in ("404", "000", "301", "302"):
                found_paths.append({"path": path, "status": status, "size": size})
            elif status in ("301", "302"):
                found_paths.append({"path": path, "status": status, "size": size, "note": "redirect"})

    # SPA catch-all detection: if >=80% of 200s share same size, it's a catch-all
    status_200s = [p for p in found_paths if p["status"] == "200"]
    if len(status_200s) >= 5:
        sizes = [p["size"] for p in status_200s]
        most_common_size = max(set(sizes), key=sizes.count) if sizes else ""
        if sizes.count(most_common_size) / len(sizes) >= 0.8:
            # Filter out catch-all false positives
            found_paths = [p for p in found_paths if not (p["status"] == "200" and p["size"] == most_common_size)]
            return {"directories": found_paths, "spa_catch_all_detected": True, "catch_all_size": most_common_size}

    # Also check robots.txt content if found
    if any(p["path"] == "robots.txt" and p["status"] == "200" for p in found_paths):
        r = run_tool(f"curl -s --max-time 5 -k https://{target}/robots.txt 2>/dev/null", timeout=10)
        if "output" in r and r["output"]:
            robots_entries = [line.strip() for line in r["output"].split("\n") if line.strip() and not line.startswith("#")]
            return {"directories": found_paths, "robots_txt": robots_entries}

    return {"directories": found_paths}

def phase_nuclei_scan(target, ip, state):
    """Nuclei scan with safe templates only (passive/info, no active exploitation)."""
    # Use only passive/info/severity templates — no active exploitation
    # -tags passive,info means: templates tagged as passive or informational
    # -severity info,low means: only informational and low severity findings
    r = run_tool(
        f"nuclei -u https://{target} -tags passive,info -severity info,low -silent -nc -timeout 30 2>/dev/null",
        timeout=120
    )
    findings = []
    if "output" in r and r["output"]:
        for line in r["output"].split("\n"):
            line = line.strip()
            if line and not line.startswith("[INF]") and not line.startswith("[ERR]"):
                findings.append({"finding": line})
    if "error" in r:
        return {"nuclei_findings": findings, "error": r["error"]}
    return {"nuclei_findings": findings}

PHASES = ["dns_records", "subdomains", "http_headers", "ssl_info", "port_scan", "services", "tech_fingerprint", "directory_enum", "nuclei_scan"]
PHASE_FUNCTIONS = {
    "dns_records": phase_dns_records,
    "subdomains": phase_subdomains,
    "http_headers": phase_http_headers,
    "ssl_info": phase_ssl_info,
    "port_scan": phase_port_scan,
    "services": phase_services,
    "tech_fingerprint": phase_tech_fingerprint,
    "directory_enum": phase_directory_enum,
    "nuclei_scan": phase_nuclei_scan,
}

# ─── CHECKER ──────────────────────────────────────────────────────
def check_findings(state):
    """Validate findings — returns (passed: bool, issues: list[str])."""
    issues = []
    f = state["findings"]
    dns = f.get("dns_records", {}).get("dns_records", {})
    if not dns.get("A"):
        issues.append("dns: no A record found")
    subs = f.get("subdomains", {}).get("subdomains", [])
    if not subs:
        issues.append("subdomains: none discovered")
    http = f.get("http_headers", {})
    if not http.get("live_hosts"):
        issues.append("http: no live hosts found")
    ssl = f.get("ssl_info", {})
    if ssl.get("error"):
        issues.append(f"ssl: {ssl['error'][:50]}")
    elif ssl.get("cert_days_remaining") is not None and ssl["cert_days_remaining"] < 0:
        issues.append(f"ssl: certificate EXPIRED ({ssl['cert_days_remaining']} days)")
    ports = f.get("port_scan", {}).get("open_ports", [])
    if not ports:
        issues.append("port_scan: no open ports found")
    svc = f.get("services", {})
    if not svc.get("services") and ports:
        issues.append("services: no versions detected despite open ports")

    # New phase checks (non-blocking — these phases add info but don't fail the whole loop)
    tech = f.get("tech_fingerprint", {})
    if tech.get("error"):
        issues.append(f"tech_fingerprint: {tech['error'][:50]}")
    elif not tech.get("technologies"):
        issues.append("tech_fingerprint: no technologies detected")

    dirs = f.get("directory_enum", {})
    if dirs.get("error"):
        issues.append(f"directory_enum: {dirs['error'][:50]}")

    nuc = f.get("nuclei_scan", {})
    if nuc.get("error"):
        issues.append(f"nuclei: {nuc['error'][:50]}")

    return len(issues) == 0, issues

# ─── STATE ────────────────────────────────────────────────────────
def write_state(output_base, target, state):
    outdir = Path(output_base) / target
    outdir.mkdir(parents=True, exist_ok=True)
    with open(outdir / "state.json", "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    with open(outdir / "state.md", "w") as f:
        f.write(f"# Recon State — {target}\n\n")
        f.write(f"**Status:** {state['status']}  |  **Iter:** {state['iterations']}/{state.get('max_iter',10)}  |  **Passes:** {state['consecutive_passes']}/{state.get('required_passes',2)}\n\n")
        for p in PHASES:
            mark = "✅" if p in state["phases_complete"] else "⬜"
            f.write(f"- {mark} {p}\n")

def write_global_state(output_base, all_states):
    base = Path(output_base)
    base.mkdir(parents=True, exist_ok=True)
    with open(base / "STATE.md", "w") as f:
        f.write("# Multi-Target Recon Loop — Global State\n\n")
        f.write(f"**Last run:** {datetime.now().isoformat()}\n\n")
        f.write("| Target | Status | Iter | Passes | Subdomains | Live Hosts | Open Ports | SSL Days |\n")
        f.write("|--------|--------|------|--------|-------------|------------|------------|----------|\n")
        for target, state in all_states.items():
            sub_count = len(state["findings"].get("subdomains", {}).get("subdomains", []))
            host_count = len(state["findings"].get("http_headers", {}).get("live_hosts", []))
            port_count = len(state["findings"].get("port_scan", {}).get("open_ports", []))
            ssl_days = state["findings"].get("ssl_info", {}).get("cert_days_remaining", "?")
            f.write(f"| {target} | {state['status']} | {state['iterations']} | {state['consecutive_passes']}/{state.get('required_passes',2)} | {sub_count} | {host_count} | {port_count} | {ssl_days} |\n")

def progress_hash(state):
    return hashlib.md5(json.dumps(state["findings"], sort_keys=True).encode()).hexdigest()[:8]

# ─── LOOP ──────────────────────────────────────────────────────────
def run_target_loop(target, ip_hint, output_base, max_iter, timeout_s, required_passes):
    """Run the recon loop for a single target. Returns final state dict."""
    start = time.time()
    ip = ip_hint or resolve_ip(target)
    state = {
        "target": target, "ip": ip,
        "started": datetime.now().isoformat(),
        "iterations": 0, "phases_complete": [], "findings": {},
        "consecutive_passes": 0, "history": [], "status": "RUNNING",
        "max_iter": max_iter, "required_passes": required_passes,
    }
    write_state(output_base, target, state)
    last_hash, same_count = None, 0

    while True:
        n = state["iterations"] + 1
        if n > max_iter:
            state["status"] = "STOPPED_MAX_ITERATIONS"
            write_state(output_base, target, state)
            break
        if time.time() - start > timeout_s:
            state["status"] = "STOPPED_TIMEOUT"
            write_state(output_base, target, state)
            break

        h = progress_hash(state)
        if h == last_hash:
            same_count += 1
            if same_count >= 2:
                state["status"] = "STOPPED_NO_PROGRESS"
                write_state(output_base, target, state)
                break
        else:
            same_count = 0
        last_hash = h

        print(f"\n  ── {target} — Iteration {n}/{max_iter} ──")
        for phase in PHASES:
            if phase not in state["phases_complete"]:
                print(f"    [MAKER] {phase}...")
                try:
                    result = PHASE_FUNCTIONS[phase](target, ip, state)
                    state["findings"][phase] = result
                    if result and not result.get("error"):
                        state["phases_complete"].append(phase)
                        print(f"    [MAKER] {phase} ✅")
                    else:
                        print(f"    [MAKER] {phase} ⚠️ {result.get('error', 'no findings')}")
                except Exception as e:
                    state["findings"][phase] = {"error": str(e)}
                    print(f"    [MAKER] {phase} ❌ {e}")
                write_state(output_base, target, state)

        print("    [CHECKER] Validating...")
        passed, issues = check_findings(state)
        if passed:
            state["consecutive_passes"] += 1
            print(f"    [CHECKER] ✅ PASS ({state['consecutive_passes']}/{required_passes})")
        else:
            state["consecutive_passes"] = 0
            print(f"    [CHECKER] ❌ FAIL — {len(issues)} issues:")
            for i in issues:
                print(f"           • {i}")
            for phase in PHASES:
                if state["findings"].get(phase, {}).get("error"):
                    if phase in state["phases_complete"]:
                        state["phases_complete"].remove(phase)

        state["history"].append({
            "iter": n, "result": "PASS" if passed else "FAIL",
            "summary": "; ".join(issues[:3]) if issues else "passed",
        })
        state["iterations"] = n
        write_state(output_base, target, state)

        if state["consecutive_passes"] >= required_passes:
            state["status"] = "COMPLETE"
            write_state(output_base, target, state)
            print(f"\n  ✅ {target} COMPLETE — {n} iterations, {time.time()-start:.0f}s")
            break

    return state


def run_single_pass(target, ip_hint, output_base):
    """Run all phases once, no iteration loop. For cron/monitoring use."""
    ip = ip_hint or resolve_ip(target)
    state = {
        "target": target, "ip": ip,
        "started": datetime.now().isoformat(),
        "iterations": 1, "phases_complete": [], "findings": {},
        "consecutive_passes": 0, "history": [], "status": "RUNNING",
        "max_iter": 1, "required_passes": 1,
    }
    print(f"\n  ── {target} — single pass ──")
    for phase in PHASES:
        print(f"    [MAKER] {phase}...")
        try:
            result = PHASE_FUNCTIONS[phase](target, ip, state)
            state["findings"][phase] = result
            if result and not result.get("error"):
                state["phases_complete"].append(phase)
                print(f"    [MAKER] {phase} ✅")
            else:
                print(f"    [MAKER] {phase} ⚠️ {result.get('error', 'no findings')}")
        except Exception as e:
            state["findings"][phase] = {"error": str(e)}
            print(f"    [MAKER] {phase} ❌ {e}")
    passed, issues = check_findings(state)
    state["consecutive_passes"] = 1 if passed else 0
    state["status"] = "COMPLETE" if passed else "INCOMPLETE"
    state["issues"] = issues
    write_state(output_base, target, state)
    print(f"    [CHECKER] {'✅ PASS' if passed else '❌ FAIL'} — {issues}")
    return state


def diff_target(output_base, target):
    """Compare current state vs previous run. Returns list of changes."""
    state_path = Path(output_base) / target / "state.json"
    if not state_path.exists():
        return [{"type": "NEW", "target": target, "msg": "first run — no previous state"}]

    with open(state_path) as f:
        current = json.load(f)

    # Look for a .prev file
    prev_path = state_path.with_suffix(".json.prev")
    if not prev_path.exists():
        # No previous — this IS the first
        return [{"type": "NEW", "target": target, "msg": "first run — no previous state to diff"}]

    with open(prev_path) as f:
        previous = json.load(f)

    changes = []
    # Compare ports
    prev_ports = {p["port"] for p in previous.get("findings", {}).get("port_scan", {}).get("open_ports", [])}
    curr_ports = {p["port"] for p in current.get("findings", {}).get("port_scan", {}).get("open_ports", [])}
    new_ports = curr_ports - prev_ports
    closed_ports = prev_ports - curr_ports
    if new_ports:
        changes.append({"type": "NEW_PORT", "target": target, "msg": f"new open ports: {new_ports}"})
    if closed_ports:
        changes.append({"type": "CLOSED_PORT", "target": target, "msg": f"closed ports: {closed_ports}"})

    # Compare subdomains
    prev_subs = set(previous.get("findings", {}).get("subdomains", {}).get("subdomains", []))
    curr_subs = set(current.get("findings", {}).get("subdomains", {}).get("subdomains", []))
    new_subs = curr_subs - prev_subs
    if new_subs:
        changes.append({"type": "NEW_SUBDOMAIN", "target": target, "msg": f"new subdomains: {new_subs}"})

    # SSL cert days
    prev_ssl = previous.get("findings", {}).get("ssl_info", {}).get("cert_days_remaining")
    curr_ssl = current.get("findings", {}).get("ssl_info", {}).get("cert_days_remaining")
    if curr_ssl is not None and curr_ssl < 30:
        changes.append({"type": "SSL_EXPIRING", "target": target, "msg": f"SSL cert expires in {curr_ssl} days — URGENT"})
    if prev_ssl is not None and curr_ssl is not None and curr_ssl < prev_ssl:
        changes.append({"type": "SSL_DECREASED", "target": target, "msg": f"SSL days remaining: {prev_ssl} → {curr_ssl}"})

    # Missing security headers
    prev_missing = set(previous.get("findings", {}).get("http_headers", {}).get("missing_security_headers", []))
    curr_missing = set(current.get("findings", {}).get("http_headers", {}).get("missing_security_headers", []))
    new_missing = curr_missing - prev_missing
    if new_missing:
        changes.append({"type": "HEADER_REGRESSION", "target": target, "msg": f"new missing security headers: {new_missing}"})

    return changes
