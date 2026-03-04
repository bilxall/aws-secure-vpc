# AWS Secure VPC Architecture — Diagram
# Author: Bilal Ansari
# Project: AWS Secure Network Architecture — April 2024

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         AWS Region: us-east-1                           │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │                    VPC: 10.0.0.0/16                               │  │
│  │                                                                   │  │
│  │  ┌─────────────────────────────────────────────────────────────┐  │  │
│  │  │                PUBLIC SUBNETS (DMZ)                         │  │  │
│  │  │  10.0.1.0/24 (AZ-1)        10.0.2.0/24 (AZ-2)             │  │  │
│  │  │                                                             │  │  │
│  │  │  ┌──────────────────┐    ┌────────────┐  ┌─────────────┐  │  │  │
│  │  │  │  Application     │    │  NAT GW-1  │  │  NAT GW-2   │  │  │  │
│  │  │  │  Load Balancer   │    │            │  │             │  │  │  │
│  │  │  │  (HTTPS:443)     │    │  EIP-1     │  │  EIP-2      │  │  │  │
│  │  │  └────────┬─────────┘    └──────┬─────┘  └──────┬──────┘  │  │  │
│  │  │           │ SG: allow 443         │ egress         │ egress  │  │  │
│  │  └───────────┼───────────────────────┼───────────────┼─────────┘  │  │
│  │              │                       │               │             │  │
│  │  ┌───────────▼─────────────────────────────────────────────────┐  │  │
│  │  │              PRIVATE SUBNETS — APP TIER                     │  │  │
│  │  │  10.0.10.0/24 (AZ-1)       10.0.11.0/24 (AZ-2)            │  │  │
│  │  │                                                             │  │  │
│  │  │  ┌─────────────────────┐    ┌──────────────────────────┐   │  │  │
│  │  │  │   EC2 App Server    │    │   EC2 App Server         │   │  │  │
│  │  │  │   (port 8080)       │    │   (port 8080)            │   │  │  │
│  │  │  │                     │    │                          │   │  │  │
│  │  │  │   SG: inbound from  │    │   SG: inbound from       │   │  │  │
│  │  │  │   ALB SG only       │    │   ALB SG only            │   │  │  │
│  │  │  └──────────┬──────────┘    └─────────────┬────────────┘   │  │  │
│  │  └─────────────┼──────────────────────────────┼───────────────┘  │  │
│  │                │  port 5432 only               │                  │  │
│  │  ┌─────────────▼──────────────────────────────▼───────────────┐  │  │
│  │  │              PRIVATE SUBNETS — DATA TIER                   │  │  │
│  │  │  10.0.20.0/24 (AZ-1)       10.0.21.0/24 (AZ-2)           │  │  │
│  │  │                                                             │  │  │
│  │  │  ┌─────────────────────┐    ┌──────────────────────────┐   │  │  │
│  │  │  │   RDS PostgreSQL    │    │   RDS PostgreSQL          │   │  │  │
│  │  │  │   (Primary)         │    │   (Read Replica)          │   │  │  │
│  │  │  │                     │    │                          │   │  │  │
│  │  │  │   SG: inbound from  │    │   SG: inbound from       │   │  │  │
│  │  │  │   app SG only       │    │   app SG only            │   │  │  │
│  │  │  │   NO internet egress│    │   NO internet egress     │   │  │  │
│  │  │  └─────────────────────┘    └──────────────────────────┘   │  │  │
│  │  └─────────────────────────────────────────────────────────────┘  │  │
│  │                                                                   │  │
│  │  Security Controls:                                               │  │
│  │  ✓ VPC Flow Logs → CloudWatch (ALL traffic, 90 day retention)    │  │
│  │  ✓ CloudTrail → S3 (multi-region, log file validation)           │  │
│  │  ✓ Security Groups (least-privilege, SG references not CIDRs)    │  │
│  │  ✓ No public IPs on private instances                            │  │
│  │  ✓ Data tier: no internet egress whatsoever                      │  │
│  │  ✓ Bastion: SSH from corporate IP only via SSM                   │  │
│  │  ✓ IAM roles with least-privilege policies on all services       │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                                                         │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  Internet Gateway                   CloudTrail → S3 (encrypted) │    │
│  │  ↑ Public subnets only              VPC Flow Logs → CloudWatch   │    │
│  └─────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────┘

Traffic Flow:
  Internet → IGW → ALB (public subnet) → App tier (private) → Data tier (private)
                                        ↓
                                   NAT GW (outbound updates only)

Security Group Chain (SG references, not CIDR blocks):
  ALB-SG  → allows 443 inbound from 0.0.0.0/0
  App-SG  → allows 8080 inbound FROM ALB-SG only
  Data-SG → allows 5432 inbound FROM App-SG only
           → NO outbound to internet
```

## Subnet Segmentation

| Subnet | CIDR | Tier | Internet Access | Notes |
|---|---|---|---|---|
| public-1 | 10.0.1.0/24 | DMZ | Yes (via IGW) | ALB, NAT GW only |
| public-2 | 10.0.2.0/24 | DMZ | Yes (via IGW) | ALB, NAT GW only |
| private-app-1 | 10.0.10.0/24 | App | Egress via NAT | EC2 app servers |
| private-app-2 | 10.0.11.0/24 | App | Egress via NAT | EC2 app servers |
| private-data-1 | 10.0.20.0/24 | Data | None | RDS primary |
| private-data-2 | 10.0.21.0/24 | Data | None | RDS replica |

## Security Design Decisions

**Security Groups reference each other, not CIDRs:**
Instead of `allow 8080 from 10.0.1.0/24`, the app SG allows `8080 from sg-alb-id`. This means if a new instance is added to the public subnet, it doesn't automatically get access to the app tier — it has to be in the ALB security group specifically.

**Data tier has zero internet egress:**
The data subnet route table has no default route to NAT or IGW. Even if an attacker compromised the RDS instance or ran code on it, they can't phone home. The only allowed egress is within the VPC CIDR.

**No auto-assign public IPs:**
`map_public_ip_on_launch = false` on all subnets. Even instances accidentally launched in the wrong subnet won't get a public IP.

**CloudTrail log file validation enabled:**
`enable_log_file_validation = true` means CloudTrail creates a digest file every hour, making it detectable if logs are tampered with or deleted after the fact.
