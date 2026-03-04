#!/usr/bin/env python3
"""
flow_log_analyzer.py
Analyzes VPC Flow Logs to detect anomalous traffic patterns:
  - Port scans (many ports from single source)
  - Rejected traffic spikes (potential probing)
  - Unexpected cross-tier traffic
  - Large data transfers (potential exfiltration)
  - Traffic to/from unexpected external IPs

Author: Bilal Ansari
Project: AWS Secure Network Architecture — April 2024
"""

import json
import csv
import re
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# ── Architecture context ──────────────────────────────────────────────────────
# Used to flag traffic that violates the intended segmentation model
SUBNET_TIERS = {
    "10.0.1.0/24":  "public",
    "10.0.2.0/24":  "public",
    "10.0.10.0/24": "app",
    "10.0.11.0/24": "app",
    "10.0.20.0/24": "data",
    "10.0.21.0/24": "data",
}

# Traffic that should never appear in a properly segmented VPC
POLICY_VIOLATIONS = [
    {"src_tier": "public",  "dst_tier": "data",   "desc": "Direct public→data access (bypasses app tier)"},
    {"src_tier": "data",    "dst_tier": "public",  "desc": "Data tier initiating public connection"},
    {"src_tier": "external","dst_tier": "app",     "desc": "External direct access to app tier (bypasses ALB)"},
    {"src_tier": "external","dst_tier": "data",    "desc": "External direct access to data tier"},
]

SENSITIVE_PORTS = {22, 3389, 1433, 5432, 3306, 27017, 6379}
LARGE_TRANSFER_BYTES = 100_000_000   # 100MB — flag potential exfiltration


def generate_sample_flow_logs():
    """Generate realistic VPC flow log entries for analysis."""
    import random
    random.seed(77)

    logs = []
    base_ts = 1713400000  # April 2024

    def log(src, dst, sport, dport, proto, action, bytes_=500, packets=5, ts_offset=0):
        return {
            "version": 2,
            "account_id": "123456789012",
            "interface_id": f"eni-{random.randint(100000,999999):x}",
            "srcaddr": src,
            "dstaddr": dst,
            "srcport": sport,
            "dstport": dport,
            "protocol": proto,  # 6=TCP, 17=UDP, 1=ICMP
            "packets": packets,
            "bytes": bytes_,
            "start": base_ts + ts_offset,
            "end": base_ts + ts_offset + random.randint(1, 30),
            "action": action,
            "log_status": "OK",
        }

    # Normal traffic
    for i in range(150):
        logs.append(log("10.0.1.15",  "10.0.10.22", random.randint(1024,65535), 8080, 6, "ACCEPT", random.randint(200,5000), ts_offset=random.randint(0,3600)))
        logs.append(log("10.0.10.22", "10.0.20.11", random.randint(1024,65535), 5432, 6, "ACCEPT", random.randint(100,2000), ts_offset=random.randint(0,3600)))

    # Attack: Port scan from external IP
    scanner_ip = "185.220.101.47"
    for port in [22, 80, 443, 445, 3389, 8080, 8443, 3306, 5432, 1433, 27017, 6379, 9200, 11211]:
        logs.append(log(scanner_ip, "10.0.1.15", random.randint(1024,65535), port, 6, "REJECT", 44, 1, ts_offset=7200))

    # Attack: Rejected brute force on SSH bastion
    for i in range(45):
        logs.append(log("45.33.32.156", "10.0.1.20", random.randint(1024,65535), 22, 6, "REJECT", 44, 1, ts_offset=7200 + i*4))

    # Policy violation: external direct to app tier (bypasses ALB)
    logs.append(log("203.0.113.99", "10.0.10.22", 54321, 8080, 6, "REJECT", 60, 1, ts_offset=9000))

    # Policy violation: data tier initiating outbound connection
    logs.append(log("10.0.20.11", "8.8.8.8", 54000, 443, 6, "REJECT", 60, 1, ts_offset=10800))

    # Large transfer — potential exfiltration
    logs.append(log("10.0.10.22", "52.44.12.100", random.randint(1024,65535), 443, 6, "ACCEPT",
                    145_000_000, 98000, ts_offset=14400))

    # Unexpected RDP attempt internally
    logs.append(log("10.0.10.55", "10.0.20.11", 54432, 3389, 6, "REJECT", 44, 1, ts_offset=18000))

    return logs


class FlowLogAnalyzer:
    def __init__(self, output_dir="output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.logs     = []
        self.findings = []

    def load(self, logs=None):
        if logs:
            self.logs = logs
        else:
            path = Path("data/flow_logs.json")
            if path.exists():
                self.logs = json.loads(path.read_text())
        print(f"[+] Loaded {len(self.logs)} flow log entries")

    def analyze(self):
        print("[*] Analyzing traffic patterns...")
        self._detect_port_scans()
        self._detect_rejected_spikes()
        self._detect_policy_violations()
        self._detect_large_transfers()
        self._detect_sensitive_port_access()
        print(f"[+] Analysis complete — {len(self.findings)} findings")

    def _get_tier(self, ip):
        for cidr, tier in SUBNET_TIERS.items():
            net = cidr.rsplit("/", 1)[0].rsplit(".", 1)[0]
            if ip.startswith(net):
                return tier
        if ip.startswith("10.") or ip.startswith("192.168."):
            return "internal"
        return "external"

    def _detect_port_scans(self):
        src_ports = defaultdict(set)
        for log in self.logs:
            if log["action"] == "REJECT":
                src_ports[log["srcaddr"]].add(log["dstport"])
        for src, ports in src_ports.items():
            if len(ports) >= 8:
                self.findings.append({
                    "type":     "PORT_SCAN",
                    "severity": "HIGH",
                    "src":      src,
                    "detail":   f"Port scan detected: {len(ports)} unique ports probed from {src}",
                    "ports":    sorted(ports),
                })

    def _detect_rejected_spikes(self):
        src_rejects = defaultdict(int)
        for log in self.logs:
            if log["action"] == "REJECT":
                src_rejects[log["srcaddr"]] += 1
        for src, count in src_rejects.items():
            if count >= 20:
                self.findings.append({
                    "type":     "REJECT_SPIKE",
                    "severity": "MEDIUM",
                    "src":      src,
                    "detail":   f"Rejected traffic spike: {count} REJECT actions from {src}",
                })

    def _detect_policy_violations(self):
        for log in self.logs:
            src_tier = self._get_tier(log["srcaddr"])
            dst_tier = self._get_tier(log["dstaddr"])
            for policy in POLICY_VIOLATIONS:
                if src_tier == policy["src_tier"] and dst_tier == policy["dst_tier"]:
                    self.findings.append({
                        "type":     "POLICY_VIOLATION",
                        "severity": "CRITICAL",
                        "src":      log["srcaddr"],
                        "dst":      log["dstaddr"],
                        "action":   log["action"],
                        "detail":   f"Segmentation violation: {policy['desc']}",
                    })

    def _detect_large_transfers(self):
        for log in self.logs:
            if int(log["bytes"]) >= LARGE_TRANSFER_BYTES:
                dst_tier = self._get_tier(log["dstaddr"])
                sev = "HIGH" if dst_tier == "external" else "MEDIUM"
                self.findings.append({
                    "type":     "LARGE_TRANSFER",
                    "severity": sev,
                    "src":      log["srcaddr"],
                    "dst":      log["dstaddr"],
                    "bytes":    log["bytes"],
                    "detail":   f"Large transfer: {int(log['bytes']):,} bytes from {log['srcaddr']} → {log['dstaddr']}",
                })

    def _detect_sensitive_port_access(self):
        for log in self.logs:
            if int(log["dstport"]) in SENSITIVE_PORTS:
                src_tier = self._get_tier(log["srcaddr"])
                if src_tier == "external":
                    self.findings.append({
                        "type":     "SENSITIVE_PORT",
                        "severity": "HIGH",
                        "src":      log["srcaddr"],
                        "dst":      log["dstaddr"],
                        "port":     log["dstport"],
                        "action":   log["action"],
                        "detail":   f"External access attempt to sensitive port {log['dstport']} ({log['srcaddr']} → {log['dstaddr']}) [{log['action']}]",
                    })

    def print_report(self):
        by_sev = defaultdict(list)
        for f in self.findings:
            by_sev[f["severity"]].append(f)

        print("\n" + "=" * 65)
        print("  VPC FLOW LOG ANALYSIS REPORT")
        print("=" * 65)
        print(f"  Flow log entries : {len(self.logs)}")
        print(f"  Total findings   : {len(self.findings)}")
        print(f"  CRITICAL         : {len(by_sev['CRITICAL'])}")
        print(f"  HIGH             : {len(by_sev['HIGH'])}")
        print(f"  MEDIUM           : {len(by_sev['MEDIUM'])}")
        print("=" * 65)

        for sev in ["CRITICAL", "HIGH", "MEDIUM"]:
            if not by_sev[sev]:
                continue
            print(f"\n── {sev}")
            for f in by_sev[sev]:
                print(f"   [{f['type']}] {f['detail']}")
                if "ports" in f:
                    print(f"   Ports: {f['ports']}")

    def export(self):
        out = self.output_dir / "flow_log_findings.json"
        with open(out, "w") as f:
            json.dump(self.findings, f, indent=2)
        print(f"\n[+] Findings exported to {out}")


if __name__ == "__main__":
    analyzer = FlowLogAnalyzer()
    logs = generate_sample_flow_logs()
    analyzer.load(logs)
    analyzer.analyze()
    analyzer.print_report()
    analyzer.export()
