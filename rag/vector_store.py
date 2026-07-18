"""Build the persistent FAISS knowledge base from current AWS documentation."""

from __future__ import annotations

import shutil

import boto3
from langchain_aws import BedrockEmbeddings
from langchain_community.vectorstores import FAISS
from langchain_text_splitters import RecursiveCharacterTextSplitter

from config import AWS_REGION, TITAN_EMBEDDING_MODEL_ID, VECTOR_DB_PATH
from rag.aws_docs_loader import load_aws_documents


def create_vector_store() -> FAISS:
    print("\nLoading AWS security documentation...")
    documents = load_aws_documents()
    if not documents:
        raise RuntimeError("No AWS security documents were loaded.")
    print(f"Loaded {len(documents)} AWS documents")

    splitter = RecursiveCharacterTextSplitter(chunk_size=2000, chunk_overlap=200)
    chunks = splitter.split_documents(documents)
    print(f"Created {len(chunks)} chunks")

    client = boto3.client("bedrock-runtime", region_name=AWS_REGION)
    embeddings = BedrockEmbeddings(
        client=client,
        model_id=TITAN_EMBEDDING_MODEL_ID,
    )

    print("Creating Titan embeddings and FAISS index...")
    vector_store = FAISS.from_documents(chunks, embeddings)

    if VECTOR_DB_PATH.exists():
        shutil.rmtree(VECTOR_DB_PATH)
    VECTOR_DB_PATH.mkdir(parents=True, exist_ok=True)
    vector_store.save_local(str(VECTOR_DB_PATH))
    print(f"FAISS knowledge base saved to: {VECTOR_DB_PATH}")
    return vector_store


if __name__ == "__main__":
    create_vector_store()
