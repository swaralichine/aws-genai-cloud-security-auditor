# AWS GenAI Cloud Security Auditor

An AI-powered AWS IAM security auditing tool that scans IAM users, roles, and policies for security misconfigurations, evaluates permissions against AWS security best practices, and generates intelligent remediation recommendations using Amazon Bedrock and Retrieval-Augmented Generation (RAG).

The project combines deterministic security scanning with Generative AI to produce professional security reports, interactive dashboards, and actionable recommendations.

---

## Features

- Audit AWS IAM Users, Roles, and Policies
- Detect risky IAM permissions and privilege escalation paths
- Evaluate IAM trust policies
- AI-powered security analysis using Amazon Bedrock
- Retrieval-Augmented Generation (RAG) using AWS security documentation
- Interactive Streamlit Dashboard
- Professional PDF Security Report generation
- Security Score and Risk Grading
- Policy Coverage Statistics
- Security Findings with Evidence
- Executive Summary and Recommendations

---

## Architecture

![Architecture](screenshots/architecture.png)

### Workflow

```
AWS IAM
     │
     ▼
Identity Discovery
     │
     ▼
IAM Security Scanner
     │
     ▼
Security Findings
     │
     ├────────► AWS Security Knowledge Base (RAG)
     │                      │
     │                      ▼
     └────────► Amazon Bedrock
                          │
                          ▼
AI Security Analysis
                          │
        ┌─────────────────┴────────────────┐
        ▼                                  ▼
 Streamlit Dashboard              PDF Security Report
```

---

# Dashboard

## Security Overview

![Dashboard](screenshots/dashboard-overview.png)

---

## Security Findings

![Findings](screenshots/findings-tab.png)

---

## Scan Details

![Scan Details](screenshots/scan-details.png)

---

## PDF Security Report

![PDF Report](screenshots/pdf-report.png)

---

# Tech Stack

### Cloud

- AWS IAM
- Amazon Bedrock
- AWS STS
- Boto3

### AI / ML

- Amazon Titan Embeddings
- Retrieval-Augmented Generation (RAG)
- Large Language Models
- Vector Search

### Backend

- Python
- Streamlit
- ReportLab
- JSON

### Security

- IAM Policy Analysis
- Least Privilege Validation
- Trust Policy Analysis
- Privilege Escalation Detection
- Identity Inventory
- Security Scoring

---

# Security Checks

The scanner evaluates IAM configurations against AWS security best practices, including:

- Administrator (`Action: "*"`)
- Wildcard IAM permissions
- Privilege escalation APIs
- IAM PassRole abuse
- Wildcard resources on sensitive actions
- Public trust relationships
- Cross-account trust validation
- Dangerous AssumeRole permissions
- High-risk policy statements

Each finding includes:

- Severity
- Risk Description
- Evidence
- Recommended Remediation
- AI-generated Explanation

---

# Project Structure

```
aws-genai-cloud-security-auditor/
│
├── aws/
├── dashboard/
├── knowledge_base/
├── llm/
├── models/
├── rag/
├── reports/
├── sample_data/
├── scanners/
├── scoring/
├── screenshots/
├── templates/
│
├── auditor.py
├── config.py
├── requirements.txt
├── test_scanner.py
├── README.md
```

---

# Installation

Clone the repository

```bash
git clone https://github.com/swaralichine/aws-genai-cloud-security-auditor.git

cd aws-genai-cloud-security-auditor
```

Create a virtual environment

```bash
python3 -m venv .venv

source .venv/bin/activate
```

Install dependencies

```bash
pip install -r requirements.txt
```

---

# Configure AWS Credentials

Configure AWS CLI

```bash
aws configure
```

or export credentials

```bash
export AWS_ACCESS_KEY_ID=<YOUR_KEY>

export AWS_SECRET_ACCESS_KEY=<YOUR_SECRET>

export AWS_REGION=us-east-1
```

---

# Running the Scanner

Run without AI analysis

```bash
python auditor.py --skip-ai
```

Run with Amazon Bedrock AI analysis

```bash
python auditor.py
```

---

# Launch Dashboard

```bash
streamlit run dashboard/app.py
```

---

# Running Tests

```bash
python test_scanner.py
```

---

# Example Output

The scanner generates:

- Security Score
- Executive Summary
- Identity Inventory
- IAM Policy Findings
- Trust Policy Findings
- AI Recommendations
- Coverage Metrics
- Professional PDF Report

---

# Future Improvements

- AWS Organizations support
- IAM Access Analyzer integration
- AWS Security Hub integration
- CIS AWS Foundations Benchmark checks
- AWS Config Rule evaluation
- Multi-account scanning
- Continuous monitoring
- Automated remediation suggestions
- Scheduled compliance reporting

---

# Disclaimer

This project currently focuses on **AWS IAM security posture assessment**. It is not intended to replace a full Cloud Security Posture Management (CSPM) solution. Results should be reviewed alongside AWS-native security services such as IAM Access Analyzer, Security Hub, AWS Config, and CloudTrail.

---

# License

This project is licensed under the MIT License.

---

# Author

**Swarali Chine**

MS Computer Science — Arizona State University

Senior Technical Support Engineer | AWS | Cloud Security | Generative AI | Python

LinkedIn: https://www.linkedin.com/in/swaralichine/

GitHub: https://github.com/swaralichine