"""Generate structured security analysis with Amazon Bedrock Claude."""

from __future__ import annotations

import json
import re
import time
from functools import lru_cache

import boto3
from botocore.exceptions import ClientError

from config import AWS_REGION, BEDROCK_MAX_RETRIES, CLAUDE_MODEL_ID

_client = boto3.client("bedrock-runtime", region_name=AWS_REGION)


def _extract_json(text: str) -> dict:
    clean = text.strip()
    clean = re.sub(r"^```(?:json)?\s*", "", clean, flags=re.IGNORECASE)
    clean = re.sub(r"\s*```$", "", clean)
    try:
        value = json.loads(clean)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    start, end = clean.find("{"), clean.rfind("}")
    if start >= 0 and end > start:
        try:
            value = json.loads(clean[start : end + 1])
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
    return {
        "risk_summary": clean,
        "technical_explanation": "",
        "attack_scenarios": [],
        "business_impact": [],
        "remediation_steps": [],
    }


@lru_cache(maxsize=128)
def _analyze_cached(
    service: str,
    severity: str,
    resource: str,
    issue: str,
    description: str,
    guidance: str,
) -> dict:
    prompt = f"""
You are an AWS security engineer. Analyze the finding using only the supplied
finding and AWS documentation context. Return one valid JSON object with these
keys: risk_summary, technical_explanation, attack_scenarios, business_impact,
remediation_steps. The final three values must be arrays of concise strings.
Do not use Markdown or code fences. Do not invent compliance claims, affected
resources, or account activity that is not present in the input.

Finding:
Service: {service}
Severity: {severity}
Resource: {resource}
Issue: {issue}
Description: {description}

AWS documentation context:
{guidance[:12000]}
"""
    request_body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 1400,
        "temperature": 0.1,
        "messages": [{"role": "user", "content": [{"type": "text", "text": prompt}]}],
    }

    for attempt in range(BEDROCK_MAX_RETRIES):
        try:
            response = _client.invoke_model(
                modelId=CLAUDE_MODEL_ID,
                body=json.dumps(request_body),
                accept="application/json",
                contentType="application/json",
            )
            body = json.loads(response["body"].read())
            text = body.get("content", [{}])[0].get("text", "")
            return _extract_json(text)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            if code != "ThrottlingException" or attempt == BEDROCK_MAX_RETRIES - 1:
                raise
            wait = 2 ** attempt
            print(f"Claude throttled; retrying in {wait} seconds...")
            time.sleep(wait)

    raise RuntimeError("Bedrock analysis failed after retries.")


def analyze_security_finding(finding: object, guidance: str) -> dict:
    return _analyze_cached(
        str(finding.service),
        str(finding.severity),
        str(finding.resource),
        str(finding.issue),
        str(finding.description),
        guidance,
    )
