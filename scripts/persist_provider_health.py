"""Persist provider-health outcomes even when the release path failed.

E3-02 (round-3 audit, Auditor E): the circuit breaker's cross-run
memory (W2-01) advanced only inside persist-successful-state, which
requires create-release success AND skip_release == 'false'.  A
catastrophically failed run -- exactly the run whose provider
evidence matters most -- contributed nothing, so the next run
started from the last *publishing* run's health state.

The outcomes do not actually depend on the release: download legs
upload them to the run's draft as ``provider-outcomes`` transfer
assets.  This fallback therefore collects them from the draft and
merges them into ``provider-health-state.json`` on main, gated by
the workflow on ``persist-successful-state`` NOT having succeeded
(that job's merge and this one are mutually exclusive, serialized
by the shared ``main-branch-push`` concurrency group).  The gate
is now defense-in-depth rather than the only guard: the merge
itself is intrinsically idempotent -- ``provider_breaker`` stores
an ``applied_outcomes`` watermark in the state file and skips
records it has already applied (E3-02).

Known edge: if create-release PUBLISHED and persist then failed,
collect returns nothing for a published release (the resume path),
so this fallback no-ops -- the health advance for that run is lost,
but never corrupted.  Everywhere else (draft intact) it works.

Git handling mirrors save_successful_state.py: each retry resets
to the newest origin/main and re-applies the outcomes, so a
concurrent state commit cannot be clobbered.  The push uses the
one-shot credential helper the workflow step configured (AC-08).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _load_provider_breaker():
    """Load src/provider_breaker.py by path (R9-B-01, same class).

    This script runs in the no-deps ``persist-provider-health`` job
    (build.yml), so it deliberately does not import the ``src``
    package — ``src/__init__.py`` pulls in curl_cffi/PyGithub and
    would die at import time in that job, exactly like
    archive_job_logs.py did.  ``provider_breaker.py`` itself is
    stdlib-only (json/logging/os/datetime), so loading it by path
    keeps ``load_state`` / ``apply_outcome_records`` / ``save_state``
    available in the no-deps job.  Same by-path pattern as
    record_build_status's atomic-write loader.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "provider_breaker.py"
    spec = importlib.util.spec_from_file_location(
        "_morphe_provider_breaker", path
    )
    module = importlib.util.module_from_spec(spec)
    # Register before exec (see archive_job_logs._load_cache_policy):
    # dataclass processing in a by-path module resolves
    # sys.modules[cls.__module__], which is None otherwise.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


provider_breaker = _load_provider_breaker()

# PDCA P-86: repository-relative, never CWD-relative, so a run
# from another directory cannot read/write a different state file.
HEALTH_FILE = (
    Path(__file__).resolve().parent.parent / "provider-health-state.json"
)
OUTCOMES_DIR = Path("provider-outcomes")


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        check=check,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def load_outcome_records(directory: Path = OUTCOMES_DIR) -> list[dict]:
    """All outcome records collected from the draft, in file order."""
    records: list[dict] = []
    if not directory.is_dir():
        return records
    for path in sorted(directory.glob("*.json")):
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(f"::warning::Could not read provider outcomes {path}: {error}")
            continue
        if isinstance(loaded, list):
            records.extend(item for item in loaded if isinstance(item, dict))
    return records


def apply_records(
    records: list[dict], health_file: Path | None = None
) -> bool:
    """Merge records into the on-disk health file. True when changed.

    ``health_file`` defaults to the repository-root ``HEALTH_FILE``
    (P-86: never CWD-relative).  Tests pass a temp path explicitly
    so they cannot write into the real tree.
    """
    target = HEALTH_FILE if health_file is None else health_file
    before = target.read_text(encoding="utf-8") if target.is_file() else ""
    state = provider_breaker.load_state(target)
    provider_breaker.apply_outcome_records(state, records)
    provider_breaker.save_state(state, target)
    return before != target.read_text(encoding="utf-8")


def main() -> int:
    records = load_outcome_records()
    if not records:
        print("No provider outcomes collected; health state untouched.")
        return 0
    _git("config", "user.name", "github-actions[bot]")
    _git("config", "user.email", "github-actions[bot]@users.noreply.github.com")
    last_error = ""
    for attempt in range(1, 6):
        _git("fetch", "origin", "main")
        _git("reset", "--hard", "origin/main")
        if not apply_records(records):
            print("Provider health state already current on main.")
            return 0
        # -f: provider-health*.json is gitignored and the state file
        # is not tracked yet, so a plain add exits 1 ("paths are
        # ignored") and the fallback persist dies (2026-12-11 front
        # run 48649207823).
        _git("add", "-f", "--", str(HEALTH_FILE))
        _git(
            "commit",
            "-m",
            "chore: record provider health (failed-run fallback) [skip ci]",
        )
        push = _git("push", "origin", "main", check=False)
        if push.returncode == 0:
            print(
                "Advanced provider health state from "
                f"{len(records)} recorded outcome(s) "
                "(persist-successful-state did not run)."
            )
            return 0
        last_error = push.stdout.strip()
        print(f"::warning::Push attempt {attempt} failed: {last_error}")
    print(f"::error::Could not publish provider health state: {last_error}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
