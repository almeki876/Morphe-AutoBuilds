import os
import logging
from curl_cffi import requests
from curl_cffi.requests.impersonate import DEFAULT_CHROME
from github import Auth, Github


def create_http_session():
    """Create a fresh browser-impersonating session for public APK sites."""
    return requests.Session(impersonate=DEFAULT_CHROME)


session = create_http_session()


def reset_http_session():
    """Replace a session whose connection pool or DNS state became unhealthy."""
    global session
    try:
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
gh = Github(auth=Auth.Token(github_token)) if github_token else Github()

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
