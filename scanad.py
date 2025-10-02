#!/usr/bin/env python3
# scanad.py
"""
scanad - traceroute then nmap scanner

- Runs traceroute to a target, extracts hop IPs, then nmap-scans each hop (host or network).
- Produces a clean final_results.txt with lines like:
    <IP>:<port>,<port>,...
  (one host per line, no headers or extra info)
- Writes per-target nmap raw outputs only for targets/hosts that have open ports.
- Only scans/report targets with open ports.

Usage examples:
  sudo python3 scanad.py --target 8.8.8.8 --ports 22,80,443
  python3 scanad.py -t google.com -p 80 --mode network --prefix 24 --concurrency 6 --json
"""

from __future__ import annotations
import argparse
import subprocess
import re
import os
import sys
import datetime
import ipaddress
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional
import json

# ---------- Dependency / Installer Helpers ----------

REQUIRED_TOOLS = ["nmap", "traceroute"]

def is_tool_available(name: str) -> bool:
    return shutil.which(name) is not None

def apt_available() -> bool:
    return shutil.which("apt-get") is not None or shutil.which("apt") is not None

def install_tools(tools: List[str]):
    missing = [t for t in tools if not is_tool_available(t)]
    if not missing:
        return
    if not apt_available():
        print(f"Missing tools: {', '.join(missing)}. Install them manually (apt-get not found).")
        sys.exit(1)
    print(f"Missing tools detected: {', '.join(missing)}. Installing...")
    apt = "apt-get" if shutil.which("apt-get") else "apt"
    subprocess.run(["sudo", apt, "update"], check=True)
    subprocess.run(["sudo", apt, "install", "-y"] + missing, check=True)
    for t in missing:
        if not is_tool_available(t):
            print(f"Failed to install {t}. Install manually and retry.")
            sys.exit(1)

# ---------- Helpers ----------
def run_traceroute(target: str, timeout: int = 2, probes: int = 1) -> str:
    cmd = ["traceroute", "-n", "-w", str(timeout), "-q", str(probes), target]
    print("Running traceroute:", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("traceroute failed:", proc.stderr.strip())
        sys.exit(1)
    return proc.stdout

def parse_hops(tr_output: str) -> List[str]:
    hops: List[str] = []
    ipv4_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    for line in tr_output.splitlines():
        if not line.strip():
            continue
        matches = ipv4_re.findall(line)
        ip = None
        for m in matches:
            try:
                ip_obj = ipaddress.ip_address(m)
                if ip_obj.version == 4 and not ip_obj.is_unspecified:
                    ip = m
                    break
            except Exception:
                continue
        if ip and ip not in hops:
            hops.append(ip)
    return hops

def derive_network(ip_str: str, prefix: int) -> Optional[str]:
    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
        return str(net)
    except Exception:
        return None

def run_nmap_subprocess(target_spec: str, ports: str, use_syn: bool, extra_args: List[str]) -> (int, str, str):
    args = ["nmap", "-Pn", "-p", ports]
    if extra_args:
        args += extra_args
    args.insert(1, "-sS" if use_syn else "-sT")
    args.append(target_spec)
    print(" -> nmap", " ".join(args))
    proc = subprocess.run(args, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr

# Parse nmap output into host -> [port,port,...] mapping
def parse_nmap_output_hosts_open_ports(nmap_stdout: str) -> Dict[str, List[str]]:
    """
    Parses typical nmap normal output and returns a dict mapping IP -> list of open port numbers (strings).
    Works for single-target and multi-host (network) scans.
    """
    hosts: Dict[str, List[str]] = {}
    current_host_ip: Optional[str] = None
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    # lines like: "Nmap scan report for example.com (1.2.3.4)" or "Nmap scan report for 1.2.3.4"
    report_re = re.compile(r"^Nmap scan report for (.+)$")
    port_re = re.compile(r"^\s*(\d+)/(tcp|udp)\s+open\b", re.IGNORECASE)

    for line in nmap_stdout.splitlines():
        line = line.rstrip("\n")
        m = report_re.match(line)
        if m:
            # try to extract an IP from this report line
            token = m.group(1).strip()
            ip_m = ip_re.search(token)
            if ip_m:
                current_host_ip = ip_m.group(1)
            else:
                # no IP in token; maybe a hostname only — skip unless we can resolve later
                current_host_ip = None
            # ensure an entry exists (we only commit hosts with open ports later)
            continue

        # find open port lines
        pm = port_re.match(line)
        if pm and current_host_ip:
            port = pm.group(1)
            hosts.setdefault(current_host_ip, [])
            if port not in hosts[current_host_ip]:
                hosts[current_host_ip].append(port)

    # nmap sometimes prints port lines even for single-target scans without preceding "Nmap scan report for".
    # As a fallback, if hosts is empty but there are open lines, try to extract single-scan IP from "Nmap scan report for" earlier,
    # or attempt to find any IP in output and associate ports to it.
    if not hosts:
        # locate any IP present in output (first found)
        any_ip = None
        for line in nmap_stdout.splitlines():
            ipm = ip_re.search(line)
            if ipm:
                any_ip = ipm.group(1)
                break
        if any_ip:
            # collect all open ports found anywhere
            found_ports = []
            for line in nmap_stdout.splitlines():
                pm = port_re.match(line)
                if pm:
                    p = pm.group(1)
                    if p not in found_ports:
                        found_ports.append(p)
            if found_ports:
                hosts[any_ip] = found_ports

    return hosts

def scan_target_and_extract_hosts(target_spec: str, ports: str, prefer_syn: bool, extra_args: List[str]) -> dict:
    """Run nmap against target_spec and return dict with raw output and parsed hosts->ports mapping."""
    rc, out, err = run_nmap_subprocess(target_spec, ports, prefer_syn, extra_args)
    hosts_map = parse_nmap_output_hosts_open_ports(out)
    return {"target": target_spec, "rc": rc, "stderr": err, "stdout": out, "hosts": hosts_map}

# ---------- Main ----------

def main():
    parser = argparse.ArgumentParser(prog="scanad", description="scanad - traceroute then nmap scanner (clean final_results.txt)")
    parser.add_argument("--target", "-t", default="8.8.8.8", help="Traceroute target (default 8.8.8.8).")
    parser.add_argument("--ports", "-p", required=True, help="Ports for nmap (e.g., 22,80,443 or 1-1000).")
    parser.add_argument("--mode", choices=("host", "network"), default="host", help="Scan mode.")
    parser.add_argument("--prefix", type=int, default=24, help="Prefix when scanning network.")
    parser.add_argument("--hop", default=None, help="Hop index or range to scan (e.g. 4 or 4-10). 1-based index.")
    parser.add_argument("--outdir", default=None, help="Output directory (default ./scan_results/<timestamp>/).")
    parser.add_argument("--no-sudo-scan", action="store_true", help="Force -sT connect scan.")
    parser.add_argument("--nmap-extra", default="", help="Extra nmap args as string.")
    parser.add_argument("--concurrency", type=int, default=4, help="Number of concurrent scans.")
    parser.add_argument("--json", action="store_true", help="Save JSON results.")
    parser.add_argument("--auto-install", action="store_true", help="Auto-install missing tools.")
    args = parser.parse_args()

    if args.auto_install:
        install_tools(REQUIRED_TOOLS)
    else:
        missing = [t for t in REQUIRED_TOOLS if not is_tool_available(t)]
        if missing:
            print(f"Missing tools: {', '.join(missing)}. Run with --auto-install or install manually.")
            sys.exit(1)

    if args.mode == "network" and (args.prefix < 1 or args.prefix > 32):
        print("Invalid prefix. Must be 1-32.")
        sys.exit(1)

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = args.outdir or f"./scan_results/{ts}"
    os.makedirs(outdir, exist_ok=True)
    hops_file = os.path.join(outdir, "hops.txt")
    summary_file = os.path.join(outdir, "summary.txt")
    json_file = os.path.join(outdir, "scan_results.json")
    final_file = os.path.join(outdir, "final_results.txt")

    tr_output = run_traceroute(args.target)
    with open(os.path.join(outdir, "traceroute_raw.txt"), "w") as f:
        f.write(tr_output)

    hops = parse_hops(tr_output)
    if not hops:
        print("No hops found from traceroute. Exiting.")
        sys.exit(1)

    with open(hops_file, "w") as f:
        for ip in hops:
            f.write(ip + "\n")

    print(f"Found {len(hops)} hop(s). Writing hops to {hops_file}")

    extra_args = args.nmap_extra.split() if args.nmap_extra else []
    prefer_syn = (os.geteuid() == 0) and (not args.no_sudo_scan)

    # prepare scan targets, ignoring the traceroute target IP, and filtering by hop range
    def parse_hop_arg(hop_arg, num_hops):
        if not hop_arg:
            return 0, num_hops  # all hops
        if '-' in hop_arg:
            parts = hop_arg.split('-')
            try:
                start = max(0, int(parts[0]) - 1)
                end = min(num_hops, int(parts[1]))
                if start >= end:
                    return 0, num_hops
                return start, end
            except Exception:
                return 0, num_hops
        else:
            try:
                idx = int(hop_arg) - 1
                if idx < 0 or idx >= num_hops:
                    return 0, num_hops
                return idx, idx + 1
            except Exception:
                return 0, num_hops

    start_hop, end_hop = parse_hop_arg(args.hop, len(hops))
    targets: List[str] = []
    for i, hop_ip in enumerate(hops):
        if hop_ip == args.target:
            continue  # skip the traceroute target IP
        if i < start_hop or i >= end_hop:
            continue  # skip hops outside the selected range
        if args.mode == "host":
            targets.append(hop_ip)
        else:
            net = derive_network(hop_ip, args.prefix)
            if net:
                targets.append(net)
            else:
                print(f"Skipping {hop_ip}: could not derive network for prefix {args.prefix}")

    print(f"Scanning {len(targets)} targets with concurrency={args.concurrency}...")

    # run scans concurrently
    aggregated_hosts: Dict[str, List[str]] = {}  # ip -> list of ports (strings)
    raw_results = []  # for optional JSON/summary
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as ex:
        future_to_target = {ex.submit(scan_target_and_extract_hosts, tgt, args.ports, prefer_syn, extra_args): tgt for tgt in targets}
        for fut in as_completed(future_to_target):
            tgt = future_to_target[fut]
            try:
                res = fut.result()
            except Exception as e:
                print(f"Error scanning {tgt}: {e}")
                continue
            raw_results.append(res)
            hosts_map = res.get("hosts", {})
            # merge into aggregated_hosts
            for ip, ports in hosts_map.items():
                aggregated_hosts.setdefault(ip, [])
                for p in ports:
                    if p not in aggregated_hosts[ip]:
                        aggregated_hosts[ip].append(p)
            # write per-target raw output only if it produced host entries (open ports)
            if hosts_map:
                safe_name = tgt.replace('/', '_')
                with open(os.path.join(outdir, f"nmap_{safe_name}.txt"), "w") as nf:
                    nf.write(res.get("stdout", ""))
                    if res.get("stderr"):
                        nf.write("\n--- STDERR ---\n")
                        nf.write(res.get("stderr", ""))

    # write human-readable summary (keeps detail)
    with open(summary_file, "w") as sf:
        sf.write(f"scanad summary (targets with open ports)\n")
        sf.write(f"Traceroute target: {args.target}\n")
        sf.write(f"Ports scanned: {args.ports}\n")
        sf.write(f"Mode: {args.mode}\n")
        sf.write(f"Generated: {ts}\n\n")
        if not aggregated_hosts:
            sf.write("No open ports found on any hops.\n")
        else:
            for ip in sorted(aggregated_hosts, key=lambda x: tuple(int(p) for p in x.split('.'))):
                sf.write(f"{ip}: {','.join(sorted(aggregated_hosts[ip], key=int))}\n")

    # write final clean file: one line per IP with comma-separated open ports (no header, no extra info)
    with open(final_file, "w") as ff:
        for ip in sorted(aggregated_hosts, key=lambda x: tuple(int(p) for p in x.split('.'))):
            ports = sorted(aggregated_hosts[ip], key=int)
            if ports:
                ff.write(f"{ip}:{','.join(ports)}\n")

    # optional JSON output (only hosts with open ports)
    if args.json:
        json_payload = {
            "meta": {"target": args.target, "ports": args.ports, "mode": args.mode, "time": ts},
            "results": [{"ip": ip, "open_ports": sorted(aggregated_hosts[ip], key=int)} for ip in sorted(aggregated_hosts, key=lambda x: tuple(int(p) for p in x.split('.')))]
        }
        with open(json_file, "w") as jf:
            json.dump(json_payload, jf, indent=2)
        print("JSON results saved to", json_file)

    print("\nDone. Results directory:", outdir)
    print(" - raw traceroute:", os.path.join(outdir, "traceroute_raw.txt"))
    print(" - hops list:", hops_file)
    print(" - summary (human readable):", summary_file)
    print(" - final results (clean):", final_file)
    if args.json:
        print(" - json:", json_file)
    print(" - detailed nmap outputs (only for targets with open ports): nmap_*.txt in the same directory")

if __name__ == "__main__":
    main()