"""Measure live monitoring performance and resource consumption."""

import argparse
import csv
import json
import math
import os
import statistics
import time

from pathlib import Path
from threading import Thread, Event
from uuid import uuid4
from datetime import datetime, timezone

import psutil

from monitoring.capture_config import CaptureConfig
from monitoring.live_pipeline import LiveMonitoringPipeline


PROJECT_ROOT = Path(__file__).resolve().parent.parent

REPORT_ROOT = PROJECT_ROOT / "reports" / "benchmarks"

MIB = 1024 ** 2


def capture_storage(directory):

    if directory is None:
        return 0, 0

    count = 0
    total = 0

    for path in Path(directory).glob("*.pcapng"):

        try:

            if path.is_file() and not path.is_symlink():

                total += path.stat().st_size
                count += 1

        except FileNotFoundError:

            # Capture rotation can remove files during sampling.
            continue

    return count, total


class ResourceSampler:

    def __init__(self):

        self.process = psutil.Process()

        self.children = {}

        self.process.cpu_percent(interval=None)

        psutil.cpu_percent(interval=None)

    def sample(self):

        child_cpu = 0.0
        child_rss = 0
        child_count = 0

        new_children = {}

        for child in self.process.children(recursive=True):

            try:

                identity = (
                    child.pid,
                    child.create_time()
                )

                previous = self.children.get(identity)

                if previous is None:

                    child.cpu_percent(interval=None)

                else:

                    child = previous

                    child_cpu += child.cpu_percent(
                        interval=None
                    )

                child_rss += child.memory_info().rss

                child_count += 1

                new_children[identity] = child

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied
            ):

                continue

        self.children = new_children

        process_rss = self.process.memory_info().rss

        return {
            "process_cpu_percent": round(
                self.process.cpu_percent(interval=None),
                2
            ),
            "process_rss_mib": round(
                process_rss / MIB,
                3
            ),
            "child_cpu_percent": round(child_cpu, 2),
            "child_rss_mib": round(child_rss / MIB, 3),
            "combined_rss_mib": round(
                (process_rss + child_rss) / MIB,
                3
            ),
            "child_processes": child_count,
            "threads": self.process.num_threads(),
            "system_cpu_percent": psutil.cpu_percent(
                interval=None
            ),
            "available_ram_mib": round(
                psutil.virtual_memory().available / MIB,
                2
            )
        }


def collect_sample(pipeline, sampler, started_at):

    before = time.monotonic()

    resources = sampler.sample()

    stats = pipeline.statistics()

    statistics_ms = (
        time.monotonic() - before
    ) * 1000

    worker = stats.get("worker") or {}

    persistence = stats.get("persistence") or {}

    security = persistence.get("security") or {}

    queue = stats.get("event_queue") or {}

    files, storage = capture_storage(
        stats.get("capture_directory")
    )

    return {
        "elapsed_seconds": round(
            time.monotonic() - started_at,
            3
        ),
        "status": stats["status"],
        **resources,
        "sampling_ms": round(statistics_ms, 3),
        "capture_files": files,
        "capture_storage_mib": round(
            storage / MIB,
            3
        ),
        "pending_jobs": worker.get("pending", 0),
        "submitted_jobs": worker.get("submitted", 0),
        "processed_jobs": worker.get("processed", 0),
        "failed_jobs": worker.get("failed", 0),
        "rejected_jobs": worker.get("rejected", 0),
        "persisted_measurements": persistence.get(
            "persisted", 0
        ),
        "total_packets": persistence.get(
            "total_packets", 0
        ),
        "total_bytes": persistence.get(
            "total_bytes", 0
        ),
        "generated_alerts": security.get(
            "generated", 0
        ),
        "persisted_alerts": security.get(
            "persisted", 0
        ),
        "suppressed_alerts": security.get(
            "suppressed", 0
        ),
        "security_failures": security.get(
            "failures", 0
        ),
        "pending_events": queue.get("pending", 0),
        "rejected_events": queue.get("rejected", 0)
    }


def summarize(rows, field):

    values = [row[field] for row in rows]

    return {
        "minimum": round(min(values), 3),
        "maximum": round(max(values), 3),
        "mean": round(statistics.mean(values), 3),
        "median": round(statistics.median(values), 3),
        "first": values[0],
        "last": values[-1]
    }


def run_benchmark(interface, duration, interval):

    if os.geteuid() == 0:

        raise RuntimeError(
            "Benchmark must not run as root."
        )

    if (
        not math.isfinite(duration)
        or not 10 <= duration <= 3600
    ):

        raise ValueError(
            "Duration must be between 10 and 3600 seconds."
        )

    if (
        not math.isfinite(interval)
        or not 1 <= interval <= 60
    ):

        raise ValueError(
            "Interval must be between 1 and 60 seconds."
        )

    if interval > duration:

        raise ValueError(
            "Interval cannot exceed duration."
        )

    os.umask(0o077)

    REPORT_ROOT.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700
    )

    REPORT_ROOT.chmod(0o700)

    identifier = (
        datetime.now(timezone.utc).strftime(
            "%Y%m%d_%H%M%S"
        )
        + "_"
        + uuid4().hex[:8]
    )

    csv_path = REPORT_ROOT / (
        f"benchmark_{identifier}.csv"
    )

    json_path = REPORT_ROOT / (
        f"benchmark_{identifier}.json"
    )

    config = CaptureConfig(
        interface=interface,
        rotation_seconds=3,
        file_size_kb=5000,
        max_files=20
    )

    pipeline = LiveMonitoringPipeline()

    sampler = ResourceSampler()

    finished = Event()

    errors = []

    rows = []

    consumed_events = 0

    interrupted = False

    def monitor():

        try:

            pipeline.run(
                config,
                duration_seconds=duration
            )

        except Exception as error:

            errors.append(
                f"{type(error).__name__}: {error}"
            )

        finally:

            finished.set()

    thread = Thread(
        target=monitor,
        name="netsentry-benchmark-monitor",
        daemon=False
    )

    started_at = time.monotonic()

    print("=" * 65)
    print("NETSENTRY AI - LIVE PERFORMANCE BENCHMARK")
    print("=" * 65)
    print("Duration:", duration, "seconds")
    print("Sampling interval:", interval, "seconds")
    print("Capture rotation:", config.rotation_seconds)
    print("Maximum capture files:", config.max_files)
    print("Nominal storage budget:",
          config.storage_budget_mb, "MB")
    print("CSV report:", csv_path, flush=True)

    with csv_path.open(
        "x",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = None

        def save_sample():

            nonlocal writer

            row = collect_sample(
                pipeline,
                sampler,
                started_at
            )

            rows.append(row)

            if writer is None:

                writer = csv.DictWriter(
                    csv_file,
                    fieldnames=list(row)
                )

                writer.writeheader()

            writer.writerow(row)

            csv_file.flush()

            print(
                f"{row['elapsed_seconds']:7.1f}s | "
                f"{row['status']:8} | "
                f"CPU {row['process_cpu_percent']:6.1f}% | "
                f"RAM {row['process_rss_mib']:7.1f} MiB | "
                f"Packets {row['total_packets']:8} | "
                f"Jobs {row['pending_jobs']:2} | "
                f"Files {row['capture_files']:2}",
                flush=True
            )

        thread.start()

        next_sample = started_at

        try:

            while not finished.is_set():

                # Simulate regular dashboard event consumption.
                consumed_events += len(
                    pipeline.drain_events(limit=100)
                )

                now = time.monotonic()

                if now >= next_sample:

                    save_sample()

                    next_sample = (
                        time.monotonic() + interval
                    )

                finished.wait(0.2)

        except KeyboardInterrupt:

            interrupted = True

            print(
                "\nStop requested by user.",
                flush=True
            )

        finally:

            pipeline.request_stop()

            thread.join(timeout=90)

            if thread.is_alive():

                print(
                    "WARNING: Monitoring shutdown delayed.",
                    flush=True
                )

                # Preserve cooperative cleanup.
                # Day 7 will improve shutdown guarantees.
                thread.join()

            while True:

                events = pipeline.drain_events(
                    limit=100
                )

                consumed_events += len(events)

                if not events:
                    break

            save_sample()

    final = pipeline.statistics()

    worker = final.get("worker") or {}

    persistence = final.get("persistence") or {}

    security = persistence.get("security") or {}

    queue = final.get("event_queue") or {}

    final_files, final_storage = capture_storage(
        final.get("capture_directory")
    )

    checks = {
        "not_interrupted": not interrupted,
        "no_pipeline_errors": not errors,
        "pipeline_stopped": final["status"] == "stopped",
        "capture_stopped": not final["capture_active"],
        "worker_stopped": not worker.get("running", True),
        "measurements_processed": worker.get(
            "processed", 0
        ) > 0,
        "all_jobs_processed": worker.get(
            "submitted", -1
        ) == worker.get("processed", -2),
        "no_failed_jobs": worker.get("failed", -1) == 0,
        "no_rejected_jobs": worker.get("rejected", -1) == 0,
        "no_pending_jobs": worker.get("pending", -1) == 0,
        "all_measurements_persisted": worker.get(
            "processed", -1
        ) == persistence.get("persisted", -2),
        "all_windows_analyzed": persistence.get(
            "persisted", -1
        ) == security.get("analyzed_windows", -2),
        "no_security_failures": security.get(
            "failures", -1
        ) == 0,
        "no_rejected_events": queue.get("rejected", -1) == 0,
        "no_pending_events": queue.get("pending", -1) == 0,
        "events_accounted_for": consumed_events == queue.get(
            "published", -1
        ),
        "final_capture_file_limit": final_files <= config.max_files
    }

    measured_fields = [
        "process_cpu_percent",
        "process_rss_mib",
        "child_cpu_percent",
        "child_rss_mib",
        "combined_rss_mib",
        "system_cpu_percent",
        "available_ram_mib",
        "threads",
        "sampling_ms",
        "capture_files",
        "capture_storage_mib",
        "pending_jobs",
        "pending_events"
    ]

    # Exclude startup and shutdown observations from
    # steady-state resource statistics where possible.
    running_rows = [
        row for row in rows
        if row["status"] == "running"
    ]

    steady_rows = running_rows[1:] or running_rows or rows

    summary = {
        "requested_duration_seconds": duration,
        "actual_elapsed_seconds": round(
            time.monotonic() - started_at,
            3
        ),
        "sampling_interval_seconds": interval,
        "samples": len(rows),
        "steady_state_samples": len(steady_rows),
        "consumed_events": consumed_events,
        "final_capture_files": final_files,
        "final_capture_storage_mib": round(
            final_storage / MIB,
            3
        ),
        "resources": {
            field: summarize(steady_rows, field)
            for field in measured_fields
        },
        "checks": checks,
        "passed": all(checks.values()),
        "errors": errors,
        "final_pipeline": final
    }

    with json_path.open(
        "x",
        encoding="utf-8"
    ) as json_file:

        json.dump(
            summary,
            json_file,
            indent=2,
            allow_nan=False
        )

        json_file.write("\n")

    print("\n" + "=" * 65)
    print("FINAL PERFORMANCE REPORT")
    print("=" * 65)

    print("Samples:", len(rows))
    print("Steady-state samples:", len(steady_rows))
    print("Total packets:", persistence.get("total_packets"))
    print("Processed jobs:", worker.get("processed"))
    print("Persisted alerts:", security.get("persisted"))
    print("Consumed events:", consumed_events)

    print("\nRESOURCE SUMMARY")

    for field, result in summary["resources"].items():

        print(
            f"{field}: "
            f"min={result['minimum']} "
            f"max={result['maximum']} "
            f"mean={result['mean']}"
        )

    print("\nACCEPTANCE CHECKS")

    for name, passed in checks.items():

        print(
            "PASS" if passed else "FAIL",
            name
        )

    print("\nCSV:", csv_path)
    print("JSON:", json_path)

    if errors:

        print("Pipeline errors:", errors)

    if summary["passed"]:

        print("\nBENCHMARK CHECKS PASSED")

        return 0

    print("\nBENCHMARK CHECKS FAILED")

    return 1


def main():

    parser = argparse.ArgumentParser(
        description="Benchmark NetSentry AI live monitoring."
    )

    parser.add_argument(
        "--interface",
        required=True
    )

    parser.add_argument(
        "--duration",
        type=float,
        default=30
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=5
    )

    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm authorization to monitor this interface."
    )

    args = parser.parse_args()

    if not args.authorized:

        parser.error(
            "Confirm authorized monitoring with --authorized."
        )

    return run_benchmark(
        interface=args.interface,
        duration=args.duration,
        interval=args.interval
    )


if __name__ == "__main__":

    raise SystemExit(main())
