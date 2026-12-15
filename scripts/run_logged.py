"""Run a command while streaming combined stdout/stderr to a durable log file."""

from __future__ import annotations

import argparse
import os
import subprocess
import threading
import time
import sys
from pathlib import Path
from typing import Iterable, TextIO


BUILD_BUDGET_EXHAUSTED_CODE = 124


def _neutralize(line: str) -> str:
    stripped = line.lstrip(" \t")
    if stripped.startswith("::"):
        indent = line[: len(line) - len(stripped)]
        return f"{indent}[external] {stripped}"
    return line


def _budget_remaining(env: dict[str, str], started: float) -> float | None:
    """Remaining build budget (HQ-C-11 / HQ-M-12), or None if disabled.

    Anchored by BUILD_LEG_DEADLINE_UNIX when propagated, else by
    BUILD_RUN_TIMEOUT (default 2700 s) measured from ``started``.
    """
    raw_deadline = env.get("BUILD_LEG_DEADLINE_UNIX", "").strip()
    if raw_deadline:
        try:
            return float(raw_deadline) - time.time()
        except ValueError:
            pass
    try:
        budget = float(env.get("BUILD_RUN_TIMEOUT", "").strip() or 2700.0)
    except ValueError:
        budget = 2700.0
    if budget <= 0:
        return None
    return started + budget - time.monotonic()


def _run_once(
    command: list[str],
    env: dict[str, str],
    log: TextIO,
    *,
    timeout: float | None = None,
) -> tuple[int, str]:
    if timeout is not None and timeout <= 0:
        # Budget spent: refuse to start, recorded via the marker the
        # caller writes for this code -- never an unbounded wait.
        return BUILD_BUDGET_EXHAUSTED_CODE, ""
    captured: list[str] = []
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
        start_new_session=True,
    )
    timed_out = False
    watchdog = None
    if timeout is not None:
        def _expire() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                import signal as _signal
                os.killpg(process.pid, _signal.SIGKILL)
            except OSError:
                try:
                    process.kill()
                except OSError:
                    pass
        watchdog = threading.Timer(timeout, _expire)
        watchdog.daemon = True
        watchdog.start()
    assert process.stdout is not None
    try:
        for line in process.stdout:
            # P-77: child output is untrusted; a line starting with
            # "::" must not become a workflow command.  The durable
            # log keeps the raw bytes for evidence.
            sys.stdout.write(_neutralize(line))
            sys.stdout.flush()
            log.write(line)
            log.flush()
            captured.append(line)
        code = process.wait()
    finally:
        if watchdog is not None:
            watchdog.cancel()
    if timed_out:
        return BUILD_BUDGET_EXHAUSTED_CODE, "".join(captured)
    return code, "".join(captured)


def _write_marker(log: TextIO, message: str) -> None:
    line = f"\n{message}\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    log.write(line)
    log.flush()


def _load_morphe_toolchain_fallback():
    """Import the helper with repository package imports available in all modes."""
    if not __package__:
        # build.yml invokes this file as ``python3 scripts/run_logged.py``.
        # Direct-script mode starts sys.path at scripts/, which lets a sibling
        # import work but leaves the helper's later ``scripts.*`` and ``src.*``
        # imports unavailable. Normalize the repository root once so the helper
        # and every lazy dependency use the same package layout as module/tests.
        repository_root = str(Path(__file__).resolve().parent.parent)
        if repository_root not in sys.path:
            sys.path.insert(0, repository_root)

    from scripts import morphe_toolchain_fallback

    return morphe_toolchain_fallback


def run_logged(
    command: list[str],
    output: Path,
    *,
    unset_env: Iterable[str] = (),
) -> int:
    if not command:
        raise ValueError("command must not be empty")
    env = dict(os.environ)
    for name in unset_env:
        env.pop(name, None)

    started = time.monotonic()
    with output.open("w", encoding="utf-8") as log:
        return_code, first_output = _run_once(
            command, env, log, timeout=_budget_remaining(env, started)
        )
        if return_code == BUILD_BUDGET_EXHAUSTED_CODE:
            _write_marker(log, "❌ BUILD_BUDGET_EXHAUSTED: build budget exhausted; recorded failure (HQ-C-11).")
            return return_code

        # Import only when this wrapper is actually running the repository build
        # command, keeping unrelated uses lightweight.
        source = env.get("SOURCE", "")
        is_morphe_build = source == "morphe"
        morphe_toolchain_fallback = None
        if is_morphe_build:
            fallback_module = _load_morphe_toolchain_fallback()

            if fallback_module.is_morphe_build_command(command):
                morphe_toolchain_fallback = fallback_module
            else:
                is_morphe_build = False

        if return_code == 0:
            if morphe_toolchain_fallback is not None:
                # Capture the exact latest-first pair that really succeeded.
                # successful-state persistence can then advance the safety
                # anchor without racing a newer upstream release published
                # after this matrix job completed.
                morphe_toolchain_fallback.annotate_primary_success()
            return 0

        # The fallback hook is intentionally outside src.__main__: the normal
        # build path remains latest-first and source-agnostic. Only the exact
        # Morphe resource rebuild regression observed in Run #556 reaches this
        # retry path; other build failures keep their original non-zero result.
        if morphe_toolchain_fallback is None or not morphe_toolchain_fallback.should_retry(
            source, command, first_output
        ):
            return return_code

        reason = (
            "primary Morphe toolchain hit the known XmlEncodeException / "
            "Unexpected array value resource rebuild regression"
        )
        _write_marker(
            log,
            "⚠️  Detected known Morphe upstream resource-toolchain regression; "
            "retrying once with last-known-good toolchain.",
        )
        try:
            metadata = morphe_toolchain_fallback.activate_known_good_toolchain()
        except Exception as error:
            _write_marker(
                log,
                "❌ Could not prepare last-known-good Morphe toolchain: "
                f"{type(error).__name__}: {error}",
            )
            return return_code

        _write_marker(
            log,
            "↩️  Morphe fallback toolchain: "
            f"CLI={metadata.get('cli_tag')} patches={metadata.get('patch_tag')}",
        )
        retry_code, _ = _run_once(
            command, env, log, timeout=_budget_remaining(env, started)
        )
        if retry_code == BUILD_BUDGET_EXHAUSTED_CODE:
            _write_marker(log, "❌ BUILD_BUDGET_EXHAUSTED: build budget exhausted during retry; recorded failure (HQ-C-11).")
            return retry_code
        morphe_toolchain_fallback.annotate_build_report(
            metadata,
            reason=reason,
            retry_succeeded=retry_code == 0,
        )
        if retry_code == 0:
            _write_marker(
                log,
                "✅ Last-known-good Morphe toolchain recovered the build; "
                "latest remains the primary candidate for future runs.",
            )
        else:
            _write_marker(
                log,
                "❌ Last-known-good Morphe retry also failed; preserving the "
                "failure for normal reporting.",
            )
        return retry_code


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--unset-env", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    return run_logged(command, args.output, unset_env=args.unset_env)


if __name__ == "__main__":
    raise SystemExit(main())
