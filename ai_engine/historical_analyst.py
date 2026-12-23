import json
from pathlib import Path
from datetime import datetime

from database.history_analyzer import analyze_history
from ai_engine.ai_client import check_ai_server
from ai_engine.ai_client import generate_response

# Section 1: Project configuration

project_root = Path(__file__).resolve().parent.parent

reports_directory = project_root / "reports"


# Section 2: Build historical analysis prompt


def build_historical_prompt(history):

    history_json = json.dumps(history, separators=(",", ":"))

    prompt = f"""
You are NetSentry AI, a defensive network security analyst.

Analyze the historical network statistics below.

RULES:
- Use only supplied statistics as evidence.
- Do not invent network events or attacks.
- Zero change means the measured values are unchanged.
- Repeated analysis of the same capture does not
  establish a real network traffic trend.
- Do not assume unchanged traffic means a safe network.
- Recommend defensive actions only.
- Complete all four sections.
- Keep the response under 120 words.

HISTORICAL DATA:
{history_json}

RESPONSE FORMAT:

1. Historical Summary
2. Significant Changes
3. Defensive Recommendations
4. Assessment Limitations
"""

    return prompt


# Section 3: Generate historical AI assessment


def analyze_historical_security(limit=10):

    history = analyze_history(limit)

    if history["status"] != "Analysis completed":

        raise RuntimeError("Insufficient historical data.")

    if not check_ai_server():

        raise RuntimeError("Ollama server is unavailable.")

    prompt = build_historical_prompt(history)

    result = generate_response(prompt)

    if not result["completed"]:

        raise RuntimeError("AI response did not complete.")

    assessment = {
        "application": "NetSentry AI",
        "report_type": "AI Historical Assessment",
        "timestamp": datetime.now().astimezone().isoformat(),
        "ai_model": result["model"],
        "sessions_analyzed": history["sessions_analyzed"],
        "historical_data": history,
        "ai_assessment": result["response"],
        "ai_performance": {
            "response_time": result["response_time"],
            "generated_tokens": result["generated_tokens"],
            "tokens_per_second": result["tokens_per_second"],
            "completion_reason": result["completion_reason"],
        },
        "disclaimer": (
            "AI-generated interpretation of stored analysis "
            "sessions. Repeated captures may be present. "
            "Findings require human verification."
        ),
    }

    return assessment


# Section 4: Save historical assessment


def save_historical_assessment(assessment):

    reports_directory.mkdir(parents=True, exist_ok=True)

    assessment_path = reports_directory / "ai_historical_assessment.json"

    with open(assessment_path, "w", encoding="utf-8") as file:

        json.dump(assessment, file, indent=4)

    return assessment_path


# Section 5: Standalone testing

if __name__ == "__main__":

    print("========================================")
    print("          NetSentry AI")
    print("       Historical AI Analyst")
    print("========================================")

    try:

        print("\nAnalyzing historical network data...")

        assessment = analyze_historical_security()

        assessment_path = save_historical_assessment(assessment)

        print("\n===== HISTORICAL AI ASSESSMENT =====\n")

        print(assessment["ai_assessment"])

        print("\n===== HISTORICAL INFORMATION =====")

        print("Sessions Analyzed:", assessment["sessions_analyzed"])

        print("AI Model:", assessment["ai_model"])

        print("\n===== AI PERFORMANCE =====")

        performance = assessment["ai_performance"]

        print("Response Time:", performance["response_time"], "seconds")

        print("Generated Tokens:", performance["generated_tokens"])

        print("Generation Speed:", performance["tokens_per_second"], "tokens/sec")

        if performance["completion_reason"] == "length":

            print("Warning: AI output may be truncated.")

        print("\n===== REPORT INFORMATION =====")

        print("Report Location:", assessment_path)

        print("\n", assessment["disclaimer"])

        print("\nHistorical AI analysis completed.")

    except Exception as error:

        print("Historical AI Error:", error)

        raise SystemExit(1)

    print("========================================")
