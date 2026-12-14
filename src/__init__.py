import os
import logging


def create_http_session():
    """Create a fresh browser-impersonating session for public APK sites.

    HQ-L-38: ``curl_cffi`` is imported lazily here, not at package
    top level, so no-dependency steps that import ``src`` (or a
    submodule) do not die with ``ModuleNotFoundError`` before
    dependencies are installed.  Behaviour is unchanged when
    ``curl_cffi`` is installed.
    """
    from curl_cffi import requests
    from curl_cffi.requests.impersonate import DEFAULT_CHROME

    return requests.Session(impersonate=DEFAULT_CHROME)


try:
    session = create_http_session()
except ModuleNotFoundError:
    session = None  # type: ignore[assignment]


def __getattr__(name: str):
    # PEP 562 lazy attributes: ``src.requests`` / ``src.gh`` stay
    # available for existing callers/tests when curl_cffi / PyGithub
    # are installed, without top-level imports (HQ-L-38).  The
    # create-release job installs no third-party dependencies, yet
    # release_notes reaches src.versioning through this package;
    # an eager ``from github import ...`` killed it with
    # ModuleNotFoundError whenever the VT report was missing and
    # the notes fell back to the plain render path.
    if name == "requests":
        from curl_cffi import requests as _requests

        return _requests
    if name == "gh":
        from github import Auth, Github

        client = (
            Github(auth=Auth.Token(github_token)) if github_token else Github()
        )
        globals()["gh"] = client
        return client
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def reset_http_session():
    """Replace a session whose connection pool or DNS state became unhealthy."""
    global session
    try:
        if session is not None:
            session.close()
    except Exception:
        pass
    session = create_http_session()
    return session

# Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

# Env Vars
github_token = os.getenv('GITHUB_TOKEN')
repository = os.getenv('GITHUB_REPOSITORY')
# RC-B B-12: ENDPOINT_URL / AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
# BUCKET_NAME were read here but had no consumer anywhere in the repo —
# a credential surface that did nothing. Removed.

# APKmirror base url
base_url = "https://www.apkmirror.com"
# ``gh`` is created lazily by __getattr__ above (PyGithub may be absent).

# Canonical gplaydl locale policy. Explicit GPLAYDL_LOCALES remains authoritative.
DEFAULT_GPLAYDL_LOCALES = "en-US,ja"

# The APK cache namespace is part of the build input contract. Enforce it
# before any module imports src.apk_cache and snapshots CACHE_TAG.
from src import cache_contract as _cache_contract
_cache_contract.enforce()

# Gboard is the only normal-build exception that combines multiple Morphe
# bundles on one APK.  Install its command adapter after package globals are
# initialized so src.utils can import this module without a circular init race.
from src import gboard_multi as _gboard_multi
_gboard_multi.install()

# Derive patch/version behavior from the currently downloaded upstream bundle.
# This mutates only the ephemeral CI working copy: committed local options and
# provider fallback metadata remain intact, but they cannot override upstream
# recommendation/version policy for the current build.
from src import upstream_policy as _upstream_policy
_upstream_policy.prepare_runtime_policy()
