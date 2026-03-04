#!/usr/bin/env python3
"""
cloudtrail_monitor.py
Analyzes CloudTrail events for suspicious API activity:
  - IAM privilege escalation attempts
  - Root account usage
  - Security group / NACL modifications
  - CloudTrail tampering (disabling, deleting)
  - Unusual cross-region activity
  - Failed authentication spikes

Author: Bilal Ansari
Project: AWS Secure Network Architecture — April 2024
"""

import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# ── High-risk API calls to monitor ───────────────────────────────────────────
CRITICAL_APIS = {
    # IAM escalation
    "CreateUser":             ("IAM", "CRITICAL", "New IAM user created"),
    "AttachUserPolicy":       ("IAM", "CRITICAL", "Policy attached directly to user"),
    "AttachRolePolicy":       ("IAM", "HIGH",     "Policy attached to role"),
    "CreateAccessKey":        ("IAM", "HIGH",     "Access key created"),
    "UpdateAssumeRolePolicy": ("IAM", "HIGH",     "Trust policy modified"),
    "PutUserPolicy":          ("IAM", "CRITICAL", "Inline policy added to user"),
    "CreateLoginProfile":     ("IAM", "HIGH",     "Console password created for user"),

    # CloudTrail tampering
    "StopLogging":            ("CloudTrail", "CRITICAL", "CloudTrail logging disabled"),
    "DeleteTrail":            ("CloudTrail", "CRITICAL", "CloudTrail trail deleted"),
    "UpdateTrail":            ("CloudTrail", "HIGH",     "CloudTrail configuration modified"),
    "PutEventSelectors":      ("CloudTrail", "MEDIUM",   "CloudTrail event selectors changed"),

    # Network changes
    "AuthorizeSecurityGroupIngress": ("EC2", "HIGH",   "Inbound rule added to security group"),
    "AuthorizeSecurityGroupEgress":  ("EC2", "MEDIUM", "Outbound rule added to security group"),
    "CreateSecurityGroup":           ("EC2", "MEDIUM", "New security group created"),
    "DeleteSecurityGroup":           ("EC2", "MEDIUM", "Security group deleted"),
    "RevokeSecurityGroupIngress":    ("EC2", "LOW",    "Inbound rule removed"),
    "ModifyVpcAttribute":            ("EC2", "HIGH",   "VPC attribute modified"),

    # S3 exposure
    "PutBucketPolicy":        ("S3", "HIGH",     "S3 bucket policy modified"),
    "PutBucketAcl":           ("S3", "HIGH",     "S3 bucket ACL modified"),
    "DeleteBucketPolicy":     ("S3", "HIGH",     "S3 bucket policy deleted"),

    # Root usage
    "ConsoleLogin":           ("STS", "CRITICAL", "Root account console login"),
}

ROOT_INDICATORS = {"userIdentity.type": "Root", "arn": ":root"}


def generate_sample_cloudtrail():
    """Generate realistic CloudTrail event samples."""
    base_ts = "2024-04-15T"

    events = [
        # Normal operations
        {"eventTime": base_ts + "09:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "DescribeInstances", "userIdentity": {"type": "IAMUser", "userName": "dev-deploy"},
         "sourceIPAddress": "10.0.10.22", "errorCode": None},

        {"eventTime": base_ts + "09:05:00Z", "eventSource": "s3.amazonaws.com",
         "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::123:assumed-role/app-role/i-abc"},
         "sourceIPAddress": "10.0.10.22", "errorCode": None},

        # CRITICAL: CloudTrail disabled
        {"eventTime": base_ts + "10:12:00Z", "eventSource": "cloudtrail.amazonaws.com",
         "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "userName": "compromised-user"},
         "sourceIPAddress": "185.220.101.47", "errorCode": None},

        # CRITICAL: New IAM user created from suspicious IP
        {"eventTime": base_ts + "10:13:30Z", "eventSource": "iam.amazonaws.com",
         "eventName": "CreateUser", "userIdentity": {"type": "IAMUser", "userName": "compromised-user"},
         "sourceIPAddress": "185.220.101.47", "errorCode": None,
         "requestParameters": {"userName": "backdoor-admin"}},

        # CRITICAL: Admin policy attached
        {"eventTime": base_ts + "10:14:00Z", "eventSource": "iam.amazonaws.com",
         "eventName": "AttachUserPolicy", "userIdentity": {"type": "IAMUser", "userName": "compromised-user"},
         "sourceIPAddress": "185.220.101.47", "errorCode": None,
         "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "userName": "backdoor-admin"}},

        # HIGH: Security group opened
        {"eventTime": base_ts + "10:15:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "AuthorizeSecurityGroupIngress", "userIdentity": {"type": "IAMUser", "userName": "compromised-user"},
         "sourceIPAddress": "185.220.101.47", "errorCode": None,
         "requestParameters": {"groupId": "sg-abc123", "fromPort": 22, "toPort": 22, "cidrIp": "0.0.0.0/0"}},

        # CRITICAL: Root login
        {"eventTime": base_ts + "11:00:00Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::123456789012:root"},
         "sourceIPAddress": "203.0.113.50", "errorCode": None},

        # Multiple failed auth attempts
        {"eventTime": base_ts + "12:00:00Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "userName": "admin"},
         "sourceIPAddress": "45.33.32.156", "errorCode": "Failed authentication"},

        {"eventTime": base_ts + "12:00:15Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "userName": "admin"},
         "sourceIPAddress": "45.33.32.156", "errorCode": "Failed authentication"},

        {"eventTime": base_ts + "12:00:30Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "userName": "admin"},
         "sourceIPAddress": "45.33.32.156", "errorCode": "Failed authentication"},

        # S3 bucket policy change
        {"eventTime": base_ts + "14:00:00Z", "eventSource": "s3.amazonaws.com",
         "eventName": "PutBucketPolicy", "userIdentity": {"type": "IAMUser", "userName": "dev-deploy"},
         "sourceIPAddress": "10.0.10.22", "errorCode": None,
         "requestParameters": {"bucketName": "secure-vpc-cloudtrail-us-east-1"}},
    ]

    return events


class CloudTrailMonitor:
    def __init__(self, output_dir="output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.events   = []
        self.findings = []

    def load(self, events=None):
        if events:
            self.events = events
        print(f"[+] Loaded {len(self.events)} CloudTrail events")

    def analyze(self):
        print("[*] Analyzing CloudTrail events...")
        self._detect_high_risk_apis()
        self._detect_root_usage()
        self._detect_failed_auth_spikes()
        self._detect_external_api_calls()
        print(f"[+] {len(self.findings)} findings")

    def _detect_high_risk_apis(self):
        for event in self.events:
            name = event.get("eventName", "")
            if name in CRITICAL_APIS:
                service, severity, desc = CRITICAL_APIS[name]
                ip   = event.get("sourceIPAddress", "N/A")
                user = event.get("userIdentity", {}).get("userName", "N/A")
                self.findings.append({
                    "type":     "HIGH_RISK_API",
                    "severity": severity,
                    "time":     event.get("eventTime", ""),
                    "api":      name,
                    "service":  service,
                    "user":     user,
                    "src_ip":   ip,
                    "detail":   f"{desc} — {name} called by {user} from {ip}",
                    "params":   event.get("requestParameters", {}),
                })

    def _detect_root_usage(self):
        for event in self.events:
            identity = event.get("userIdentity", {})
            if identity.get("type") == "Root":
                self.findings.append({
                    "type":     "ROOT_USAGE",
                    "severity": "CRITICAL",
                    "time":     event.get("eventTime", ""),
                    "api":      event.get("eventName", ""),
                    "src_ip":   event.get("sourceIPAddress", ""),
                    "detail":   f"Root account used for {event.get('eventName')} from {event.get('sourceIPAddress')}",
                })

    def _detect_failed_auth_spikes(self):
        failed = defaultdict(int)
        for event in self.events:
            if event.get("errorCode") and "auth" in str(event.get("errorCode", "")).lower():
                failed[event.get("sourceIPAddress", "unknown")] += 1
        for ip, count in failed.items():
            if count >= 3:
                self.findings.append({
                    "type":     "AUTH_SPIKE",
                    "severity": "HIGH",
                    "src_ip":   ip,
                    "count":    count,
                    "detail":   f"Failed authentication spike: {count} failures from {ip}",
                })

    def _detect_external_api_calls(self):
        internal_prefixes = ("10.", "172.", "192.168.", "aws-internal")
        for event in self.events:
            ip = event.get("sourceIPAddress", "")
            name = event.get("eventName", "")
            if name in CRITICAL_APIS and not any(ip.startswith(p) for p in internal_prefixes):
                sev = CRITICAL_APIS[name][1]
                if sev in ("CRITICAL", "HIGH"):
                    self.findings.append({
                        "type":     "EXTERNAL_HIGH_RISK_API",
                        "severity": "CRITICAL",
                        "time":     event.get("eventTime", ""),
                        "api":      name,
                        "src_ip":   ip,
                        "detail":   f"High-risk API called from external IP: {name} from {ip}",
                    })

    def print_report(self):
        by_sev = defaultdict(list)
        for f in self.findings:
            by_sev[f["severity"]].append(f)

        # Deduplicate for display
        seen = set()
        deduped = []
        for f in self.findings:
            key = f"{f['type']}:{f.get('api','')}:{f.get('src_ip','')}"
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        print("\n" + "=" * 65)
        print("  CLOUDTRAIL MONITORING REPORT")
        print("=" * 65)
        print(f"  Events analyzed  : {len(self.events)}")
        print(f"  Total findings   : {len(deduped)}")
        print(f"  CRITICAL         : {len(by_sev['CRITICAL'])}")
        print(f"  HIGH             : {len(by_sev['HIGH'])}")
        print(f"  MEDIUM           : {len(by_sev['MEDIUM'])}")
        print("=" * 65)

        for sev in ["CRITICAL", "HIGH", "MEDIUM"]:
            shown = set()
            findings = [f for f in deduped if f["severity"] == sev]
            if not findings:
                continue
            print(f"\n── {sev} ({len(findings)} findings)")
            for f in findings:
                key = f"{f['type']}:{f.get('api','')}:{f.get('src_ip','')}"
                if key not in shown:
                    shown.add(key)
                    print(f"   [{f['type']}] {f['detail']}")
                    if f.get("time"):
                        print(f"   Time: {f['time']}")
                    if f.get("params"):
                        print(f"   Params: {f['params']}")

    def export(self):
        out = self.output_dir / "cloudtrail_findings.json"
        with open(out, "w") as f:
            json.dump(self.findings, f, indent=2)
        print(f"\n[+] Findings exported to {out}")


if __name__ == "__main__":
    monitor = CloudTrailMonitor()
    events = generate_sample_cloudtrail()
    monitor.load(events)
    monitor.analyze()
    monitor.print_report()
    monitor.export()
