import os
import json
import time
import shutil
import logging
import subprocess
import urllib.error
import fcntl

from pathlib import Path

from ai_engine.ai_client import (
    BASE_URL,
    MODEL_NAME,
    opener
)


# Section 1: Service configuration

PROJECT_ROOT = Path(__file__).resolve().parents[1]

LOG_DIRECTORY = PROJECT_ROOT / "logs"

SERVICE_LOG = LOG_DIRECTORY / "ai_service.log"

OLLAMA_LOG = LOG_DIRECTORY / "ollama.log"

LOCK_PATH = LOG_DIRECTORY / "ollama_startup.lock"

STARTUP_TIMEOUT = 20


# Section 2: Diagnostic logging

LOG_DIRECTORY.mkdir(
    parents=True,
    exist_ok=True
)

logging.basicConfig(
    filename=str(SERVICE_LOG),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("NetSentryAI")


# Section 3: Locate Ollama

def find_ollama():

    executable = shutil.which("ollama")

    if executable:

        return executable

    alternative = Path("/usr/local/bin/ollama")

    if alternative.is_file() and os.access(
        alternative, os.X_OK
    ):

        return str(alternative)

    return None


# Section 4: Check server availability

def get_installed_models():

    try:

        with opener.open(
            BASE_URL + "/api/tags",
            timeout=2
        ) as response:

            data = json.loads(response.read())

        models = data["models"]

        if not isinstance(models, list):

            return None

        return [
            model.get("name", "")
            for model in models
        ]

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError
    ):

        return None


def is_server_running():

    return get_installed_models() is not None


# Section 5: Verify model availability

def is_model_available():

    models = get_installed_models()

    return (
        models is not None
        and MODEL_NAME in models
    )


# Section 6: Wait for server readiness

def wait_for_server(timeout=STARTUP_TIMEOUT):

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        if is_server_running():

            return True

        time.sleep(0.5)

    return False


# Section 7: Standard service response

def build_status(
    status,
    message,
    server_running=False,
    model_available=False,
    started_by_manager=False
):

    return {
        "status": status,
        "message": message,
        "server_running": server_running,
        "model_available": model_available,
        "started_by_manager": started_by_manager,
        "model": MODEL_NAME
    }


# Section 8: Start Ollama

def start_ollama():

    executable = find_ollama()

    if executable is None:

        logger.error("Ollama installation not found.")

        return build_status(
            "unavailable",
            "Ollama is not installed."
        )

    environment = os.environ.copy()

    # Restrict the server to local connections

    environment["OLLAMA_HOST"] = "127.0.0.1:11434"

    # Disable Ollama cloud features

    environment["OLLAMA_NO_CLOUD"] = "1"

    try:

        with OLLAMA_LOG.open("a") as log_file:

            process = subprocess.Popen(
                [executable, "serve"],
                stdout=log_file,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=environment,
                start_new_session=True
            )

        logger.info(
            "Ollama startup requested. PID: %s",
            process.pid
        )

        if not wait_for_server():

            if process.poll() is None:

                process.terminate()

                try:

                    process.wait(timeout=3)

                except subprocess.TimeoutExpired:

                    process.kill()
                    process.wait()

            logger.error("Ollama startup timed out.")

            return build_status(
                "unavailable",
                "Ollama failed to become ready."
            )

        logger.info("Ollama server is responding.")

        return verify_ai_environment(
            started_by_manager=True
        )

    except OSError as error:

        logger.error("Ollama startup error: %s", error)

        return build_status(
            "unavailable",
            str(error)
        )


# Section 9: Verify AI environment

def verify_ai_environment(started_by_manager=False):

    models = get_installed_models()

    if models is None:

        return build_status(
            "unavailable",
            "Local AI server is unavailable."
        )

    if MODEL_NAME not in models:

        logger.warning(
            "Required model missing: %s",
            MODEL_NAME
        )

        return build_status(
            "model_missing",
            f"Required model not installed: {MODEL_NAME}",
            server_running=True,
            started_by_manager=started_by_manager
        )

    logger.info("Local AI environment ready.")

    return build_status(
        "ready",
        "Local AI environment is ready.",
        server_running=True,
        model_available=True,
        started_by_manager=started_by_manager
    )


# Section 10: Main service manager

def ensure_ai_service():

    try:

        with LOCK_PATH.open("a") as lock_file:

            # Prevent simultaneous startup attempts

            fcntl.flock(
                lock_file.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

            try:

                if is_server_running():

                    logger.info(
                        "Reusing existing Ollama server."
                    )

                    return verify_ai_environment()

                logger.info(
                    "Ollama offline. Starting server."
                )

                return start_ollama()

            finally:

                fcntl.flock(
                    lock_file.fileno(),
                    fcntl.LOCK_UN
                )

    except BlockingIOError:

        if wait_for_server():

            return verify_ai_environment()

        return build_status(
            "unavailable",
            "Another startup attempt is in progress."
        )

    except OSError as error:

        logger.error("Service manager error: %s", error)

        return build_status(
            "unavailable",
            str(error)
        )


# Section 11: Standalone testing

if __name__ == "__main__":

    print("=" * 55)
    print("NetSentry AI - Local AI Service Manager")
    print("=" * 55)

    start_time = time.perf_counter()

    result = ensure_ai_service()

    for key, value in result.items():

        print(f"{key}: {value}")

    elapsed = time.perf_counter() - start_time

    print(f"\nStartup time: {elapsed:.2f} seconds")

    print("=" * 55)

    raise SystemExit(
        0 if result["status"] == "ready" else 1
    )
