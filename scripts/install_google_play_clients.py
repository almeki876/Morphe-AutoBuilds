"""Install checksum-pinned Google Play helper clients for CI jobs.

HQ-L-37: the playfetch/apkeep pins live in ``tools-manifest.json``
(the single source, shared with every other tool); this script only
maps manifest pins to client install metadata and reuses
``src.tool_manifest.sha256_file`` instead of re-implementing it.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import subprocess
from dataclasses import dataclass
from pathlib import Path


def _load_tool_manifest():
    """Load src/tool_manifest.py by path (never executes src/__init__)."""
    path = Path(__file__).resolve().parent.parent / "src" / "tool_manifest.py"
    spec = importlib.util.spec_from_file_location("tool_manifest_by_path", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool_manifest = _load_tool_manifest()
sha256_file = tool_manifest.sha256_file


@dataclass(frozen=True)
class Client:
    name: str
    url: str
    sha256: str
    version_args: tuple[str, ...]


_VERSION_ARGS = {"playfetch": ("version",), "apkeep": ("--version",)}


def _clients_from_manifest() -> tuple[Client, ...]:
    pins = tool_manifest.load_manifest()
    clients = []
    for name, version_args in _VERSION_ARGS.items():
        pin = pins[name]  # KeyError = manifest lost a pin: fail closed
        (asset,) = pin.assets.values()
        clients.append(
            Client(name=name, url=asset.url, sha256=asset.sha256, version_args=version_args)
        )
    return tuple(clients)


CLIENTS = _clients_from_manifest()


def install_client(client: Client, bin_dir: Path) -> Path:
    target = bin_dir / client.name
    bin_dir.mkdir(parents=True, exist_ok=True)
    # Digest-aware (E7-L3): the binaries are checksum-pinned, so a
    # target that already matches its pin needs no re-download — the
    # ~90 downloads per full run become version checks only. The
    # version check still runs as a liveness proof. A present but
    # mismatched binary is removed before re-downloading, and a
    # post-download mismatch still deletes the file and raises
    # (fail-closed, unchanged).
    if target.is_file() and sha256_file(target) == client.sha256:
        print(f"{client.name} already present with matching digest; skipping download.")
    else:
        if target.is_file():
            target.unlink()
        subprocess.run(["curl", "-fsSL", client.url, "-o", str(target)], check=True)
        actual = sha256_file(target)
        if actual != client.sha256:
            target.unlink(missing_ok=True)
            raise RuntimeError(
                f"checksum mismatch for {client.name}: expected {client.sha256}, got {actual}"
            )
    target.chmod(0o755)
    subprocess.run([str(target), *client.version_args], check=True)
    return target


def main() -> int:
    # Repo-local tools/bin (E7-L3): the binaries ride the shared
    # tools/ cache (download-tools saves tools/; matrix legs restore
    # it), so a warm cache means no download anywhere in the run.
    bin_dir = Path(__file__).resolve().parent.parent / "tools" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for client in CLIENTS:
        install_client(client, bin_dir)

    github_path = os.getenv("GITHUB_PATH")
    if github_path:
        with Path(github_path).open("a", encoding="utf-8") as handle:
            handle.write(str(bin_dir) + "\n")
    else:
        print(f"Add {bin_dir} to PATH")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
