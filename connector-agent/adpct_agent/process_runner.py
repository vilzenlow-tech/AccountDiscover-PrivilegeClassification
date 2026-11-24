"""Isolate blocking drivers in a process that can be cancelled on every OS."""
from __future__ import annotations

import multiprocessing
import threading
import time
from collections.abc import Callable


def _entry(send, function: Callable, args: tuple) -> None:
    try:
        send.send(function(*args))
    except BaseException as exc:
        # Driver exception strings may contain connection URIs and credentials.
        send.send({"status": "failed", "error_code": "scanner_error",
                   "error": f"Scanner failed ({type(exc).__name__})"})
    finally:
        send.close()


def run_bounded(function: Callable, args: tuple, timeout: float, cancelled: Callable[[], bool]) -> dict:
    if timeout <= 0:
        return {"status": "failed", "error_code": "timeout", "error": "Scan deadline exceeded"}
    context = multiprocessing.get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    process = context.Process(target=_entry, args=(send, function, args), daemon=True)
    deadline = time.monotonic() + timeout
    stop_check = threading.Event()
    was_cancelled = threading.Event()
    check_failed = threading.Event()

    def check_cancellation():
        # Console HTTP retries must never block the worker's deadline enforcement.
        while not stop_check.is_set():
            try:
                if cancelled():
                    was_cancelled.set()
                    return
            except Exception:
                check_failed.set()
                return
            stop_check.wait(0.1)

    try:
        process.start()
        send.close()
        threading.Thread(target=check_cancellation, daemon=True, name="scan-cancellation").start()
        while True:
            if was_cancelled.is_set():
                return {"status": "failed", "error_code": "cancelled", "error": "Job cancelled"}
            if check_failed.is_set():
                return {"status": "failed", "error_code": "cancellation_check_failed", "error": "Cancellation check failed"}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"status": "failed", "error_code": "timeout", "error": "Scan deadline exceeded"}
            if receive.poll(min(0.1, remaining)):
                try:
                    return receive.recv()
                except EOFError:
                    return {"status": "failed", "error_code": "worker_exited", "error": "Scanner exited without a result"}
            if not process.is_alive():
                return {"status": "failed", "error_code": "worker_exited", "error": "Scanner exited without a result"}
    finally:
        stop_check.set()
        receive.close()
        send.close()
        if process.pid is not None:
            process.join(timeout=0.2)
            if process.is_alive():
                process.terminate()
                process.join(timeout=1)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)
            process.close()
