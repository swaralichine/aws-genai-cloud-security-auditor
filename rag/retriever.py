"""Load and query the persistent AWS security FAISS knowledge base."""

from __future__ import annotations

import time
from functools import lru_cache

import boto3
from botocore.exceptions import ClientError
from langchain_aws import BedrockEmbeddings
from langchain_community.vectorstores import FAISS

from config import (
    AWS_REGION,
    BEDROCK_MAX_RETRIES,
    RAG_TOP_K,
    TITAN_EMBEDDING_MODEL_ID,
    VECTOR_DB_PATH,
)

_VECTOR_STORE: FAISS | None = None


def load_vector_store() -> FAISS:
    global _VECTOR_STORE
    if _VECTOR_STORE is not None:
        return _VECTOR_STORE

    index_file = VECTOR_DB_PATH / "index.faiss"
    metadata_file = VECTOR_DB_PATH / "index.pkl"
    if not index_file.exists() or not metadata_file.exists():
        raise FileNotFoundError(
            f"Knowledge base missing at {VECTOR_DB_PATH}. "
            "Run: python -m rag.vector_store"
        )

    print("\nLoading AWS Security Knowledge Base...")
    client = boto3.client("bedrock-runtime", region_name=AWS_REGION)
    embeddings = BedrockEmbeddings(
        client=client,
        model_id=TITAN_EMBEDDING_MODEL_ID,
    )
    _VECTOR_STORE = FAISS.load_local(
        str(VECTOR_DB_PATH),
        embeddings,
        allow_dangerous_deserialization=True,
    )
    print("AWS Knowledge Base Loaded!")
    return _VECTOR_STORE


@lru_cache(maxsize=128)
def _search_cached(service: str, issue: str, description: str, k: int) -> str:
    vector_store = load_vector_store()
    query = (
        f"AWS {service} security finding. Issue: {issue}. "
        f"Description: {description}. Official AWS remediation and best practices."
    )

    for attempt in range(BEDROCK_MAX_RETRIES):
        try:
            documents = vector_store.similarity_search(query, k=k)
            return "\n\n".join(document.page_content for document in documents)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            if code != "ThrottlingException" or attempt == BEDROCK_MAX_RETRIES - 1:
                raise
            wait = 2 ** attempt
            print(f"Titan query throttled; retrying in {wait} seconds...")
            time.sleep(wait)

    return ""


def retrieve_security_guidance(finding: object, k: int = RAG_TOP_K) -> str:
    print(f"Retrieving AWS guidance for: {finding.issue}")
    return _search_cached(
        str(finding.service),
        str(finding.issue),
        str(finding.description),
        k,
    )
