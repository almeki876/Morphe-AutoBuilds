"""Install checksum-pinned Google Play helper clients for CI jobs."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Client:
    name: str
    url: str
    sha256: str
    version_args: tuple[str, ...]


CLIENTS = (
    Client(
        name="playfetch",
        url="https://github.com/Exmeaning/playfetch/releases/download/v0.9.1/playfetch-v0.9.1-linux-amd64",
        sha256="7c91fa249309ee2e4105b12a7dedcbdba5d8c20d2f978442d59669c3e5350293",
        version_args=("version",),
    ),
    Client(
        name="apkeep",
        url="https://github.com/EFForg/apkeep/releases/download/1.1.0/apkeep-x86_64-unknown-linux-gnu",
        sha256="badd7ad9fa7d2f32abe01eaf33b7ff086361a95bbc000a33bf44b630d4bf2140",
        version_args=("--version",),
    ),
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
