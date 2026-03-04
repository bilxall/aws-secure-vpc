# AWS Secure Network Architecture

I built this project after realizing that most AWS tutorials show you *how* to spin up a VPC, but not *why* certain design decisions matter from a security standpoint. The difference between `allow 8080 from 10.0.1.0/24` and `allow 8080 from sg-alb-id` is small in Terraform but significant in practice — the CIDR approach lets anything in the public subnet reach your app tier, while the SG reference approach limits it to the specific ALB.

This project is a 3-tier segmented VPC built entirely with Terraform, with VPC Flow Logs piped to CloudWatch, CloudTrail API auditing to S3, and Python analysis scripts that detect anomalous traffic and suspicious API calls. I built the analysis layer myself because I wanted to understand what the logs actually look like when something goes wrong.

---

## What I Built

- **Terraform IaC** — full VPC deployment: subnets, security groups, NAT gateways, route tables, Flow Logs, CloudTrail
- **IAM least-privilege policies** — scoped roles for app servers, bastion, flow logs, CloudTrail, and security auditor
- **VPC Flow Log analyzer** — detects port scans, rejected traffic spikes, segmentation violations, large transfers
- **CloudTrail monitor** — detects root usage, IAM escalation, CloudTrail tampering, external high-risk API calls
- **Architecture diagram** — full ASCII diagram with traffic flow and security design decisions explained

---

## Architecture

```
Internet
    │
    ▼
Internet Gateway
    │
    ▼
┌─────────────────────────────────────┐
│  PUBLIC SUBNETS (DMZ) 10.0.1-2.0/24│
│  ALB (HTTPS:443)   NAT GW x2       │
└──────────────┬──────────────────────┘
               │ SG: ALB→App only
               ▼
┌─────────────────────────────────────┐
│  PRIVATE APP TIER 10.0.10-11.0/24  │
│  EC2 App Servers (port 8080)        │
│  SG: inbound from ALB SG only       │
└──────────────┬──────────────────────┘
               │ SG: App→Data port 5432 only
               ▼
┌─────────────────────────────────────┐
│  PRIVATE DATA TIER 10.0.20-21.0/24 │
│  RDS PostgreSQL (primary + replica) │
│  SG: inbound from App SG only       │
│  NO internet egress whatsoever      │
└─────────────────────────────────────┘
```

Full diagram with subnet CIDRs and security design notes: [`docs/architecture.md`](docs/architecture.md)

---

## Security Controls

| Control | Implementation | Why |
|---|---|---|
| 3-tier segmentation | Separate subnets + SG chain | Data tier unreachable from internet |
| SG references (not CIDRs) | `source_security_group_id` | Prevents accidental cross-tier access |
| No auto-assign public IPs | `map_public_ip_on_launch = false` | Even wrong-subnet instances stay private |
| VPC Flow Logs | ALL traffic → CloudWatch (90 days) | Detect lateral movement and exfiltration |
| CloudTrail | Multi-region, log validation → S3 | Tamper-evident API audit log |
| IAM least-privilege | Scoped policies per service role | Blast radius limitation |
| Data tier: zero internet egress | No default route in data RT | Exfiltration from DB not possible |
| Bastion via SSM | No SSH keys, SSM Session Manager | No port 22 exposure |

---

## Tools & Services

- **Terraform** (>= 1.5) — all infrastructure as code
- **AWS VPC** — subnets, security groups, NACLs, route tables
- **AWS CloudTrail** — API audit logging, S3 encrypted storage
- **AWS VPC Flow Logs** — network traffic logging to CloudWatch
- **AWS IAM** — least-privilege roles for all services
- **Python 3** — flow log analysis and CloudTrail monitoring scripts

---

## Project Structure

```
aws-secure-vpc/
├── terraform/
│   ├── main.tf          # VPC, subnets, SGs, NAT, Flow Logs, CloudTrail
│   ├── variables.tf     # All input variables with validation
│   └── outputs.tf       # Resource IDs and endpoints
├── iam/
│   └── iam_policies.json  # Least-privilege policies for all roles
├── scripts/
│   ├── flow_log_analyzer.py   # VPC traffic anomaly detection
│   └── cloudtrail_monitor.py  # API audit event analysis
├── cloudtrail/
│   └── cloudwatch_queries.txt  # 10 CloudWatch Insights queries
├── docs/
│   └── architecture.md  # Full ASCII architecture diagram + design decisions
└── run.sh               # Runs both analysis scripts
```

---

## Quick Start

**Run the analysis scripts (no AWS account needed):**
```bash
git clone https://github.com/bilxall/aws-secure-vpc.git
cd aws-secure-vpc
chmod +x run.sh && ./run.sh
```

**Deploy to AWS (requires Terraform + AWS credentials):**
```bash
cd terraform
terraform init
terraform plan
terraform apply
```

---

## Sample Output

![VPC Flow Log Analysis](docs/demo_output_1.png)

![CloudTrail Monitoring Report](docs/demo_output_2.png)

---

## IAM Least-Privilege Design

Each service gets only what it needs — nothing more. A few examples:

**App server role** — can read secrets from `secure-vpc/app/*` only, write to its own CloudWatch log group, pull from its own ECR repo. Can't read other secrets, can't write to other log groups.

**Bastion role** — SSM Session Manager permissions only. No S3, no EC2 describe, no nothing else. The whole point is that if the bastion is compromised, the attacker gets almost nothing from the instance role.

**Security auditor role** — read-only across security-relevant services with an explicit `Deny` block on all write operations. Requires MFA to assume. Even if the auditor's credentials are stolen, they can't be used to make changes.

Full policies in [`iam/iam_policies.json`](iam/iam_policies.json).

---

## CloudTrail Queries

10 ready-to-use CloudWatch Logs Insights queries in [`cloudtrail/cloudwatch_queries.txt`](cloudtrail/cloudwatch_queries.txt):

- Root account usage
- IAM privilege escalation activity
- CloudTrail tampering (StopLogging, DeleteTrail)
- Security group changes
- API calls from external IPs
- Failed authentication spikes
- S3 bucket policy changes
- Cross-region unusual activity
- Role assumption from external sources
- AccessDenied error spikes

---

## What I Learned

The thing that surprised me most was how much the security group reference pattern matters in practice. I initially wrote the SG rules with CIDR blocks (`10.0.1.0/24`) and then rewrote them to use SG ID references. The difference is that with CIDRs, any host added to that subnet automatically gets network access — including something you spun up by accident or that was compromised. With SG references, only instances explicitly assigned to the ALB security group can reach the app tier.

Building the analysis scripts also changed how I think about CloudTrail. The raw events are verbose and hard to parse. The interesting signal — StopLogging from an external IP followed by CreateUser and AttachUserPolicy — is obvious in hindsight but would be buried in thousands of API calls. Writing the detection logic made me think about what an attacker *sequence* looks like, not just individual events.

The data tier having zero internet egress was also something I had to deliberately enforce. By default, if you attach a NAT gateway route to the data subnet, the database can reach the internet. Removing that default route entirely is a small config change that completely eliminates a whole class of exfiltration paths.

---

## Author

**Bilal Ansari** — M.S. Cybersecurity, University of South Florida  
CompTIA Security+ | Google Cybersecurity Professional  
[LinkedIn](https://linkedin.com/in/bilxall) · [GitHub](https://github.com/bilxall)
