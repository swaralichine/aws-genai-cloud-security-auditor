"""Fetch current official AWS security documentation for RAG indexing."""

from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()
os.environ.setdefault("USER_AGENT", "aws-genai-cloud-security-auditor/1.0")

from langchain_community.document_loaders import WebBaseLoader  # noqa: E402

from config import USER_AGENT

AWS_SECURITY_DOCS = [
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html",
    "https://docs.aws.amazon.com/kms/latest/developerguide/security.html",
]


def load_aws_documents():
    print("Fetching AWS security documentation...")
    loader = WebBaseLoader(
        web_paths=AWS_SECURITY_DOCS,
        requests_kwargs={"headers": {"User-Agent": USER_AGENT}},
    )
    documents = loader.load()
    for document in documents:
        document.metadata.update(
            {
                "source_type": "AWS Documentation",
                "category": "Cloud Security",
                "project": "GenAI Cloud Security Auditor",
            }
        )
    return documents


if __name__ == "__main__":
    docs = load_aws_documents()
    print(f"Loaded {len(docs)} documents")
    for document in docs:
        print(document.metadata.get("source"), len(document.page_content))
