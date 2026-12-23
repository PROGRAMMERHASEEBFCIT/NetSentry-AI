import json
from pathlib import Path
from datetime import datetime

from ai_engine.ai_client import check_ai_server
from ai_engine.ai_client import generate_response

from ai_engine.prompt_builder import load_report
from ai_engine.prompt_builder import build_security_prompt

# Section 1: Project configuration

project_root = Path(__file__).resolve().parent.parent

reports_directory = project_root / "reports"


# Section 2: Generate AI security assessment


def analyze_security(report):

    if not check_ai_server():

        raise RuntimeError("Ollama server is unavailable.")

    prompt = build_security_prompt(report)

    result = generate_response(prompt)

    if not result["completed"]:

        raise RuntimeError("AI response did not complete.")

    security = report["security_summary"]

    packets = report["network_analysis"]["packet_analysis"]

    assessment = {
        "application": "NetSentry AI",
        "report_type": "AI Security Assessment",
        "timestamp": datetime.now().astimezone().isoformat(),
        "source_report_timestamp": report["timestamp"],
        "capture_file": report["capture_file"],
        "ai_model": result["model"],
        "network_summary": {
            "total_packets": packets["total_packets"],
            "total_bytes": packets["total_bytes"],
            "total_alerts": security["total_alerts"],
            "security_status": security["status"],
        },
        "ai_assessment": result["response"],
        "ai_performance": {
            "response_time": result["response_time"],
            "generated_tokens": result["generated_tokens"],
            "tokens_per_second": result["tokens_per_second"],
            "completion_reason": result["completion_reason"],
        },
        "disclaimer": (
            "AI-generated interpretation. " "Findings require human verification."
        ),
    }

    return assessment


# Section 3: Save AI assessment


def save_assessment(assessment):

    reports_directory.mkdir(parents=True, exist_ok=True)

    assessment_path = reports_directory / "ai_assessment.json"

    with open(assessment_path, "w", encoding="utf-8") as file:

        json.dump(assessment, file, indent=4)

    return assessment_path


# Section 4: Standalone testing

if __name__ == "__main__":

    print("========================================")
    print("          NetSentry AI")
    print("       AI Security Analyst")
    print("========================================")

    try:

        print("\nLoading network report...")

        report = load_report()

        print("Network report loaded.")

        print("\nGenerating AI security assessment...")

        assessment = analyze_security(report)

        assessment_path = save_assessment(assessment)

        print("\n===== AI SECURITY ASSESSMENT =====\n")

        print(assessment["ai_assessment"])

        print("\n===== AI PERFORMANCE =====")

        performance = assessment["ai_performance"]

        print("Response Time:", performance["response_time"], "seconds")

        print("Generated Tokens:", performance["generated_tokens"])

        print("Generation Speed:", performance["tokens_per_second"], "tokens/sec")

        if performance["completion_reason"] == "length":

            print("Warning: AI output may be truncated.")

        print("\n===== REPORT INFORMATION =====")

        print("AI Model:", assessment["ai_model"])

        print("Report Location:", assessment_path)

        print("\n", assessment["disclaimer"])

        print("\nAI assessment completed successfully.")

    except Exception as error:

        print("AI Analysis Error:", error)

        raise SystemExit(1)

    print("========================================")
