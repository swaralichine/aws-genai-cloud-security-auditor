# AWS GenAI IAM Security Auditor

A focused IAM security-audit project that inventories IAM users and roles, resolves effective permission policies, evaluates role trust relationships, explains supported risks with Amazon Bedrock, and produces a Streamlit dashboard plus a PDF report.

## What it scans

- IAM users and roles
- Directly attached managed policies
- Inline user and role policies
- Group-inherited managed and inline policies
- IAM role trust policies

## Deterministic controls

- Unrestricted `Action: "*"` and `Resource: "*"`
- Wildcard actions and service-wide wildcards
- Broad `NotAction` Allow statements
- IAM privilege-escalation actions on wildcard resources
- High-impact actions such as `iam:PassRole` and `sts:AssumeRole` on wildcard resources
- Public role trust
- Whole-account root principals trusted without conditions

A wildcard resource is not automatically reported as a finding because many AWS List and Describe actions do not support resource-level ARNs. It is recorded for review when appropriate.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
aws sts get-caller-identity
```

## Run

Complete deterministic IAM scan without Bedrock cost:

```bash
python auditor.py --skip-ai
```

Complete IAM scan with Bedrock explanations:

```bash
python auditor.py
```

Limited test run:

```bash
python auditor.py --max-identities 1 --skip-ai
```

## Dashboard

```bash
python -m streamlit run dashboard/app.py
```

Outputs:

- `security_report.json`: structured dashboard data
- `security_report.pdf`: final human-readable report

## Tests

```bash
python test_scanner.py
```

## Scope limitation

The score is an IAM configuration score for resources successfully evaluated in the current run. It is not an overall AWS account security score. This version does not scan S3, EC2, VPC, KMS, CloudTrail, GuardDuty, RDS, Lambda, or other non-IAM services.
