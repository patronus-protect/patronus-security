# shellcheck shell=bash
# Sourced by the deploy test scripts (e2e/run.sh, l3-triton/e2e.sh).

# A throwaway secret of one run.
secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }

# The SHA-256 hex digest of "$1", as an auth key_hash takes it after "sha256:".
digest() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
