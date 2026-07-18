"""Central configuration for the AWS GenAI Cloud Security Auditor."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
USER_AGENT = os.getenv("USER_AGENT", "aws-genai-cloud-security-auditor/1.0")

TITAN_EMBEDDING_MODEL_ID = os.getenv(
    "TITAN_EMBEDDING_MODEL_ID",
    "amazon.titan-embed-g1-text-02",
)
CLAUDE_MODEL_ID = os.getenv(
    "CLAUDE_MODEL_ID",
    "us.anthropic.claude-haiku-4-5-20251001-v1:0",
)

VECTOR_DB_PATH = Path(
    os.getenv(
        "VECTOR_DB_PATH",
        str(PROJECT_ROOT / "knowledge_base" / "aws_security_vectors"),
    )
)
JSON_REPORT_PATH = Path(
    os.getenv("JSON_REPORT_PATH", str(PROJECT_ROOT / "security_report.json"))
)
PDF_REPORT_PATH = Path(
    os.getenv("PDF_REPORT_PATH", str(PROJECT_ROOT / "security_report.pdf"))
)

# Backward-compatible alias used by the Streamlit dashboard.
REPORT_PATH = JSON_REPORT_PATH

RAG_TOP_K = int(os.getenv("RAG_TOP_K", "3"))
BEDROCK_MAX_RETRIES = int(os.getenv("BEDROCK_MAX_RETRIES", "5"))
