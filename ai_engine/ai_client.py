import json
import time
import urllib.request
import urllib.error

# Section 1: AI configuration

BASE_URL = "http://127.0.0.1:11434"
MODEL_NAME = "qwen2.5:3b"
TIMEOUT = 180


# Section 2: Local HTTP connection

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# Section 3: Check AI server availability


def check_ai_server():

    try:
        with opener.open(BASE_URL + "/api/tags", timeout=5) as response:

            return response.status == 200

    except (urllib.error.URLError, TimeoutError):

        return False


# Section 4: Generate AI response


def generate_response(prompt):

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "keep_alive": "10m",
        "options": {"temperature": 0.2, "num_ctx": 4096, "num_predict": 384},
    }

    request_data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        BASE_URL + "/api/generate",
        data=request_data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    start_time = time.perf_counter()

    with opener.open(request, timeout=TIMEOUT) as response:

        response_data = response.read()
        result = json.loads(response_data)

    end_time = time.perf_counter()

    response_time = end_time - start_time

    generated_tokens = result.get("eval_count", 0)

    generation_duration = result.get("eval_duration", 0)

    tokens_per_second = 0

    if generation_duration > 0:

        tokens_per_second = generated_tokens / (generation_duration / 1_000_000_000)

    return {
        "model": MODEL_NAME,
        "response": result["response"],
        "response_time": round(response_time, 2),

        "prompt_tokens": result.get("prompt_eval_count", 0),

        "model_load_time": round(
            result.get("load_duration", 0) / 1_000_000_000,
            4
        ),

        "prompt_processing_time": round(
            result.get("prompt_eval_duration", 0) / 1_000_000_000,
            4
        ),

        "generation_time": round(
            result.get("eval_duration", 0) / 1_000_000_000,
            4
        ),

        "server_total_time": round(
            result.get("total_duration", 0) / 1_000_000_000,
            4
        ),
        "generated_tokens": generated_tokens,
        "tokens_per_second": round(tokens_per_second, 2),
        "completed": result.get("done", False),
        "completion_reason": result.get("done_reason"),
    }


# Section 5: Standalone testing

if __name__ == "__main__":

    print("========================================")
    print("          NetSentry AI")
    print("       AI Communication Engine")
    print("========================================")

    if not check_ai_server():

        print("Error: Ollama server is unavailable.")

        raise SystemExit(1)

    print("AI Server: Connected")
    print("AI Model:", MODEL_NAME)

    prompt = "Explain the purpose of a firewall " "in three concise points."

    print("\nGenerating AI response...")

    try:

        result = generate_response(prompt)

        print("\n===== AI RESPONSE =====\n")
        print(result["response"])

        print("\n===== PERFORMANCE =====")

        print("Response Time:", result["response_time"], "seconds")

        print("Generated Tokens:", result["generated_tokens"])

        print("Generation Speed:", result["tokens_per_second"], "tokens/sec")

        print("Completed:", result["completed"])

        print("Completion Reason:", result["completion_reason"])

    except Exception as error:

        print("AI Communication Error:", error)

        raise SystemExit(1)

    print("\n========================================")
