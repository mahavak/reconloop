#!/usr/bin/env python3
"""CLI entry point for reconloop."""

import argparse, sys, os, json, shutil
from pathlib import Path
from datetime import datetime

from .config import load_config, parse_target_arg
from .core import (
    run_target_loop, run_single_pass, write_global_state,
    diff_target, resolve_ip, PHASES
)

GO_BIN = os.path.expanduser("~/go/bin")
if GO_BIN not in os.environ.get("PATH", ""):
    os.environ["PATH"] = GO_BIN + ":" + os.environ.get("PATH", "")


def backup_previous_state(output_base, target):
    """Copy state.json → state.json.prev before a new run (for diff)."""
    state_path = Path(output_base) / target / "state.json"
    if state_path.exists():
        prev_path = state_path.with_suffix(".json.prev")
        shutil.copy2(state_path, prev_path)


def main():
    parser = argparse.ArgumentParser(
        prog="reconloop",
        description="Multi-target passive recon loop — DNS, subdomains, HTTP headers, SSL, ports, services.",
    )
    parser.add_argument("--target", "-t", action="append", default=[],
                        help="Target domain (repeatable). Optional IP: 'domain:1.2.3.4'")
    parser.add_argument("--config", "-c", default=None,
                        help="YAML config file with targets + settings")
    parser.add_argument("--output-dir", "-o", default=None,
                        help="Output directory (default: ~/recon-loops)")
    parser.add_argument("--max-iter", type=int, default=None,
                        help="Max iterations per target (default: 10)")
    parser.add_argument("--timeout", type=int, default=None,
                        help="Timeout per target in seconds (default: 600)")
    parser.add_argument("--single-pass", action="store_true",
                        help="Run all phases once per target, no iteration loop (for cron)")
    parser.add_argument("--diff", action="store_true",
                        help="Compare current state vs previous run, report changes")
    parser.add_argument("--list", action="store_true",
                        help="List targets from config without scanning")
    args = parser.parse_args()

    # Load config (file or defaults)
    config = load_config(args.config)

    # CLI targets override config targets
    targets = {}
    if args.target:
        for t in args.target:
            domain, ip = parse_target_arg(t)
            targets[domain] = ip
    elif config["targets"]:
        targets = config["targets"]
    else:
        parser.print_help()
        print("\nError: no targets specified. Use --target or --config.")
        sys.exit(1)

    # Settings: CLI args override config override defaults
    settings = config["settings"]
    output_base = args.output_dir or settings.get("output_dir", "~/recon-loops")
    output_base = os.path.expanduser(output_base)
    max_iter = args.max_iter or settings.get("max_iterations", 10)
    timeout_s = args.timeout or settings.get("timeout_seconds", 600)
    required_passes = settings.get("required_passes", 2)

    # --list: just show targets
    if args.list:
        print(f"Targets ({len(targets)}):")
        for domain, ip in targets.items():
            resolved = ip or resolve_ip(domain) or "UNRESOLVED"
            print(f"  {domain:40s} {resolved}")
        return

    # --diff: compare current vs previous, no scanning
    if args.diff:
        print("╔══ Recon Diff ══╗")
        all_changes = []
        for target in targets:
            changes = diff_target(output_base, target)
            if changes:
                for c in changes:
                    all_changes.append(c)
                    level = "🚨 URGENT" if c["type"] == "SSL_EXPIRING" else "⚠️"
                    print(f"  {level} [{c['type']}] {c['target']}: {c['msg']}")
            else:
                print(f"  ✅ {target} — stable, no changes")
        if not all_changes:
            print("\nALL TARGETS STABLE — no changes since last run.")
        else:
            print(f"\n{len(all_changes)} changes detected.")
        return

    # Normal run (iterative or single-pass)
    mode = "single-pass" if args.single_pass else "iterative"
    print(f"╔══ Multi-Target Passive Recon Loop ══╗")
    print(f"║  Mode: {mode}")
    print(f"║  Targets: {len(targets)}")
    if not args.single_pass:
        print(f"║  Max iter: {max_iter}  Timeout: {timeout_s}s  Passes: {required_passes}")
    print(f"║  Output: {output_base}")
    print(f"╚══════════════════════════════════════╝")

    all_states = {}
    for target, ip_hint in targets.items():
        print(f"\n{'='*60}")
        print(f"TARGET: {target}")
        print(f"{'='*60}")

        # Backup previous state for diff support
        backup_previous_state(output_base, target)

        if args.single_pass:
            state = run_single_pass(target, ip_hint, output_base)
        else:
            state = run_target_loop(target, ip_hint, output_base, max_iter, timeout_s, required_passes)
        all_states[target] = state

    write_global_state(output_base, all_states)

    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"{'='*60}")
    for target, state in all_states.items():
        sub_count = len(state["findings"].get("subdomains", {}).get("subdomains", []))
        host_count = len(state["findings"].get("http_headers", {}).get("live_hosts", []))
        port_count = len(state["findings"].get("port_scan", {}).get("open_ports", []))
        ssl_days = state["findings"].get("ssl_info", {}).get("cert_days_remaining", "?")
        missing_hdrs = len(state["findings"].get("http_headers", {}).get("missing_security_headers", []))
        print(f"  {target:40s} {state['status']:15s} subs={sub_count} hosts={host_count} ports={port_count} ssl={ssl_days}d missing_hdrs={missing_hdrs}")

    print(f"\nState: {output_base}/STATE.md")
    print(f"Per-target: {output_base}/<target>/state.{{json,md}}")