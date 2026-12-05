
import os
import json
import time

from dotenv import load_dotenv
from google import genai
from google.genai import types


# --------------------------------------------------
# 1. Load API configuration
# --------------------------------------------------

load_dotenv()

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError(
        "GEMINI_API_KEY is missing. "
        "Please check your .env file."
    )


# --------------------------------------------------
# 2. Gemini client configuration
# --------------------------------------------------

client = genai.Client(
    api_key=api_key,
    http_options=types.HttpOptions(
        timeout=60000  # 60 seconds
    )
)

MODEL_NAME = "gemini-3.8-flash"

# Free-tier limit shown in your AI Studio:
# 5 requests per minute.
#
# We use 4 requests per minute to leave a margin.

MIN_REQUEST_INTERVAL = 15

_last_request_time = 0


# --------------------------------------------------
# 3. Expected JSON response schema
# --------------------------------------------------

LLM_RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "possible_cause": {
            "type": "STRING"
        },
        "suspicion_reason": {
            "type": "STRING"
        },
        "severity": {
            "type": "STRING",
            "enum": [
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL"
            ]
        },
        "confidence": {
            "type": "STRING",
            "enum": [
                "LOW",
                "MEDIUM",
                "HIGH"
            ]
        },
        "investigation_steps": {
            "type": "ARRAY",
            "items": {
                "type": "STRING"
            }
        },
        "impact": {
            "type": "STRING"
        },
        "conclusion": {
            "type": "STRING"
        }
    },
    "required": [
        "possible_cause",
        "suspicion_reason",
        "severity",
        "confidence",
        "investigation_steps",
        "impact",
        "conclusion"
    ],
    "propertyOrdering": [
        "possible_cause",
        "suspicion_reason",
        "severity",
        "confidence",
        "investigation_steps",
        "impact",
        "conclusion"
    ]
}


# --------------------------------------------------
# 4. Validate Gemini response
# --------------------------------------------------

def validate_response(result):

    required_fields = [
        "possible_cause",
        "suspicion_reason",
        "severity",
        "confidence",
        "investigation_steps",
        "impact",
        "conclusion"
    ]

    for field in required_fields:

        if field not in result:
            raise ValueError(
                f"Missing field in Gemini response: {field}"
            )

    allowed_severities = [
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ]

    allowed_confidence = [
        "LOW",
        "MEDIUM",
        "HIGH"
    ]

    if result["severity"] not in allowed_severities:
        raise ValueError("Invalid severity returned by Gemini.")

    if result["confidence"] not in allowed_confidence:
        raise ValueError("Invalid confidence returned by Gemini.")

    if not isinstance(result["investigation_steps"], list):
        raise ValueError(
            "investigation_steps must be a list."
        )

    if not all(
        isinstance(step, str)
        for step in result["investigation_steps"]
    ):
        raise ValueError(
            "Every investigation step must be a string."
        )

    return result


# --------------------------------------------------
# 5. Rate-limit protection
# --------------------------------------------------

def wait_for_rate_limit():

    global _last_request_time

    current_time = time.monotonic()

    elapsed = current_time - _last_request_time

    remaining = MIN_REQUEST_INTERVAL - elapsed

    if remaining > 0:

        print(
            f"Gemini rate protection: "
            f"waiting {remaining:.1f} seconds..."
        )

        time.sleep(remaining)

    _last_request_time = time.monotonic()


# --------------------------------------------------
# 6. Analyze log using Gemini
# --------------------------------------------------

def analyze_log(log_message):

    max_attempts = 3

    prompt = f"""
You are an expert server log investigation assistant
working inside LogHub.

Analyze the following selected server log context:

{log_message}

Your responsibilities:

1. Identify what the log may indicate.
2. Explain why it deserves investigation.
3. Estimate its operational severity.
4. Suggest practical investigation steps.
5. Explain its possible system impact.

Important rules:

- Do not invent facts that are not supported by the logs.
- Do not claim an attack was successful without evidence.
- Distinguish confirmed observations from possible causes.
- If evidence is insufficient, clearly state that.
- Do not automatically classify every unusual log as malicious.
- Severity must reflect potential operational impact.
- Confidence must reflect the strength of available evidence.
- Return only data matching the requested JSON schema.
"""

    for attempt in range(max_attempts):

        try:

            # Respect the configured request interval
            wait_for_rate_limit()

            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=LLM_RESPONSE_SCHEMA,
                    temperature=0.2
                )
            )

            if not response.text:
                raise ValueError(
                    "Gemini returned an empty response."
                )

            # Convert JSON text into Python dictionary
            result = json.loads(response.text)

            # Validate the returned structure
            result = validate_response(result)

            return result

        except Exception as error:

            error_message = str(error).upper()

            print(
                f"\nGemini API error: {error}"
            )

            # --------------------------------------
            # Rate limit / quota errors
            # --------------------------------------

            if (
                "429" in error_message
                or "RESOURCE_EXHAUSTED" in error_message
            ):

                print(
                    "Gemini quota or rate limit reached. "
                    "Skipping this investigation."
                )

                raise

            # --------------------------------------
            # Temporary server / timeout errors
            # --------------------------------------

            temporary_errors = [
                "503",
                "UNAVAILABLE",
                "500",
                "502",
                "504",
                "DEADLINE_EXCEEDED"
            ]

            is_temporary = any(
                code in error_message
                for code in temporary_errors
            )

            if is_temporary and attempt < max_attempts - 1:

                wait_time = 5 * (attempt + 1)

                print(
                    f"Temporary Gemini failure. "
                    f"Attempt {attempt + 1}/{max_attempts}. "
                    f"Retrying in {wait_time} seconds..."
                )

                time.sleep(wait_time)

                continue

            # --------------------------------------
            # Other errors: do not retry
            # --------------------------------------

            raise


# --------------------------------------------------
# 7. Local testing
# --------------------------------------------------

if __name__ == "__main__":

    suspicious_log = """
    Source File: Apache.log
    Line Number: 102
    Timestamp: 2026-12-05T10:30:00
    Level: ERROR
    Message: Child process initialization failed repeatedly
    """

    try:

        result = analyze_log(suspicious_log)

        print("\n========== GEMINI ANALYSIS ==========")

        print(
            json.dumps(
                result,
                indent=4,
                ensure_ascii=False
            )
        )

        print("\n========== TEST COMPLETE ==========")

    except Exception as error:

        print("\nGemini analysis failed:")
        print(error)
