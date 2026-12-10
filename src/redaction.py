"""Shared secret redaction for text that leaves the workflow.

GitHub masks secrets in the Actions log UI, but that masking does NOT
apply to text copied elsewhere through the API -- e.g. a log excerpt
pasted into a public issue body by scripts/report_build_failure.py
(audit AC-04).  Anything that can carry credentials must pass through
:func:`redact_secrets` first.

The patterns cover the credential shapes this repository handles:
PEM blocks, JSON Web Tokens, Authorization headers, ``token=``
style parameters, GitHub token prefixes, Google Play AAS tokens
(``aas_et/...``), Google OAuth access tokens (``ya29.``), URL
userinfo passwords, and ``NAME=value`` assignments for variables
whose name marks them as secret-bearing.
Exact known secret values can be supplied via ``extra_secrets`` (the
gplaydl dispenser tracks the ephemeral secrets it minted that way).
"""

from __future__ import annotations

import re
import sys

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM blocks (RC3-02): a private key pasted into a log must not
    # survive in fragments -- mask the whole BEGIN..END block,
    # whatever the label (PRIVATE KEY, CERTIFICATE, ...).  Runs first
    # so the line-oriented patterns below cannot mangle the block
    # into unrecognisable -- but still secret-bearing -- pieces.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
            re.DOTALL,
        ),
        "***",
    ),
    # JSON Web Tokens (RC3-02): three base64url segments; the header
    # segment is a JSON object and therefore always starts "eyJ".
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "***",
    ),
    # Authorization: token/Bearer/Basic <value>
    (
        re.compile(r"(Authorization\s*:\s*(?:token|Bearer|Basic)\s+)[^\s\"']+", re.IGNORECASE),
        r"\1***",
    ),
    # Google Play AAS tokens: aas_et/<opaque>
    (re.compile(r"aas_et/[\w\-./+=]+"), "aas_et/***"),
    # Google OAuth access tokens: ya29.<opaque>
    (re.compile(r"ya29\.[\w\-./+=]+"), "ya29.***"),
    # GitHub tokens (classic + fine-grained prefixes)
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "***",
    ),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "***"),
    # URL userinfo: scheme://user:password@host -> mask the password
    (
        re.compile(r"(://[^\s/:@]+:)[^\s/@]+(@)"),
        r"\1***\2",
    ),
    # Query / form parameters: ?token=..., &access_token=..., api_key=...
    (
        re.compile(
            r"([?&](?:access_token|refresh_token|token|api[_-]?key|secret|password)=)[^&\s\"']+",
            re.IGNORECASE,
        ),
        r"\1***",
    ),
    # NAME=value assignments for secret-bearing variable names
    # (GPLAY_AAS_TOKEN=..., VIRUSTOTAL_API_KEY: ..., "client_secret": "...")
    (
        re.compile(
            r"((?:[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY|PRIVATE[_-]?KEY)"
            r"[A-Za-z0-9_]*\s*[\"']?\s*[:=]\s*[\"']?))[^\s\"',}&]+",
            re.IGNORECASE,
        ),
        r"\1***",
    ),
)


def redact_secrets(text: str, extra_secrets: object = ()) -> str:
    """Return ``text`` with every known credential shape masked.

    ``extra_secrets`` is an iterable of exact secret strings to mask
    wherever they appear (empty/short values are ignored so a stray
    empty string can never blank a whole document).
    """
    if not text:
        return text
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    for secret in extra_secrets:  # type: ignore[union-attr]
        value = str(secret)
        if len(value) >= 8:
            text = text.replace(value, "***")
    return text


def main() -> int:
    """Filter entry point: redact stdin to stdout.

    Used by the handle-build-failure job in build.yml (RC2-02): the
    failed-job log excerpt it appends to the fallback issue is copied
    out of the Actions log through the API, where GitHub's own secret
    masking does not apply, so it passes through here first::

        gh run view "$RUN_ID" --log-failed | tail -n 150 | python3 src/redaction.py
    """
    sys.stdout.write(redact_secrets(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
