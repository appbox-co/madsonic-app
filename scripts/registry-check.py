#!/usr/bin/env python3
"""Fail closed unless the authenticated registry confirms this new tag is absent."""
import subprocess
import sys

EXPECTED = 'repo.cylo.net/madsonic:6.3-5'
# The image catalogue version 6.3-2 runs (repo.cylo.net/madsonic:latest when
# 6.3-3 was built). Releases are built on it, and the upgrade test starts from it.
CURRENT = 'repo.cylo.net/madsonic@sha256:c26e81397beebc41b67937d65ae232d4771e7ce04b7debdac585477f63f66fdc'
# The image catalogue version 6.3-3 runs. Its setup fails when MAD_USERNAME is
# admin; the admin-retry and previous tests start from it.
PREVIOUS = 'repo.cylo.net/madsonic@sha256:b4600977318c8c5a0e5f2c618269495781ef5d3d00240a41bcfe80639ae0f67f'


def require_absent(image):
    if image != EXPECTED:
        raise RuntimeError('Unexpected image reference')
    known = subprocess.run(['docker', 'manifest', 'inspect', CURRENT], capture_output=True, text=True, timeout=90)
    if known.returncode:
        raise RuntimeError('Authenticated registry baseline read failed; state is indeterminate')
    result = subprocess.run(['docker', 'manifest', 'inspect', image], capture_output=True, text=True, timeout=90)
    if result.returncode == 0:
        raise RuntimeError('Release tag exists; refusing replacement')
    if result.stderr.strip() != 'no such manifest: ' + image:
        raise RuntimeError('Registry response is indeterminate; refusing publication')
    print('PASS registry: baseline readable and exact release tag definitively absent', flush=True)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: registry-check.py IMAGE')
    require_absent(sys.argv[1])
