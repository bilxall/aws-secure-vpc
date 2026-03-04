#!/bin/bash
# ============================================================
# run.sh — AWS Secure Network Architecture Lab
# Author: Bilal Ansari
# Usage: chmod +x run.sh && ./run.sh
# Note: Runs the analysis scripts only (no real AWS deployment)
# ============================================================

set -e
GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

echo ""
echo -e "${CYAN}=================================================${NC}"
echo -e "${CYAN}   AWS Secure Network Architecture Lab${NC}"
echo -e "${CYAN}   github.com/bilxall/aws-secure-vpc${NC}"
echo -e "${CYAN}=================================================${NC}"
echo ""

echo -e "${YELLOW}[1/4] Checking Python 3...${NC}"
if ! command -v python3 &>/dev/null; then
    echo -e "${RED}[!] Python 3 not found.${NC}"; exit 1
fi
echo -e "${GREEN}[+] $(python3 --version) found${NC}"

echo ""
echo -e "${YELLOW}[2/4] Creating directories...${NC}"
mkdir -p output docs
echo -e "${GREEN}[+] Ready${NC}"

echo ""
echo -e "${YELLOW}[3/4] Analyzing VPC Flow Logs...${NC}"
echo ""
python3 scripts/flow_log_analyzer.py

echo ""
echo -e "${YELLOW}[4/4] Analyzing CloudTrail events...${NC}"
echo ""
python3 scripts/cloudtrail_monitor.py

echo ""
echo -e "${CYAN}=================================================${NC}"
echo -e "${GREEN}  Done! Output files:${NC}"
echo -e "${GREEN}    output/flow_log_findings.json     — VPC traffic anomalies${NC}"
echo -e "${GREEN}    output/cloudtrail_findings.json   — API audit findings${NC}"
echo -e "${CYAN}=================================================${NC}"
echo ""
echo -e "${YELLOW}  For Terraform deployment:${NC}"
echo "     cd terraform"
echo "     terraform init"
echo "     terraform plan"
echo "     terraform apply"
echo ""
echo -e "${YELLOW}  SCREENSHOT THIS OUTPUT for GitHub README${NC}"
echo ""
