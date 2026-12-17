#!/usr/bin/env bash
# Runs one pytest file inside the stratosphereips/slips_dependencies image,
# with the PR checkout mounted as the working directory.
#
# Why we need it: the image is pulled once per workflow and passed to the test
# jobs as an artifact, so the jobs can't use it as a `container:` job image
# (the runner always pulls those from Docker Hub). This script does inside
# `docker run` what the steps of the old container job did.
#
# Env vars it reads: TEST_FILE, TEST_PATH_PREFIX, PYTEST_WORKERS,
# INSTALL_PR_REQUIREMENTS ("true" to install the PR's install/requirements.txt).
set -euo pipefail

# the checkout is owned by the runner user, not by root in this container
git config --global --add safe.directory '*'

# zeek and redis are preinstalled, and the image's copies of their repo keys
# are outdated, so apt-get update fails on them
grep -rlE "security:/zeek|packages.redis.io" /etc/apt/sources.list.d/ 2>/dev/null \
  | xargs -r rm -f

redis-server --daemonize yes
for i in {1..20}; do
  redis-cli ping && break
  if [ "$i" = "20" ]; then
    echo "Redis did not start" >&2
    exit 1
  fi
  sleep 0.5
done

if [ "${INSTALL_PR_REQUIREMENTS:-false}" = "true" ]; then
  # the image only has whatever install/requirements.txt looked like when it
  # was last built, and may still be on an older python than the PR needs
  if ! command -v python3.12 >/dev/null \
    || ! python3.12 -c "import ensurepip, venv" 2>/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends software-properties-common
    add-apt-repository -y ppa:deadsnakes/ppa
    apt-get update
    apt-get install -y --no-install-recommends python3.12 python3.12-venv python3.12-dev
  fi
  python3.12 -m venv /tmp/pr-requirements-venv
  /tmp/pr-requirements-venv/bin/python3 -m pip install --upgrade pip
  /tmp/pr-requirements-venv/bin/python3 -m pip install --no-cache-dir -r install/requirements.txt
  export PATH="/tmp/pr-requirements-venv/bin:$PATH"
fi

if [[ "$TEST_FILE" == *p2p* ]]; then
  # the image's apt-installed go is too old to parse p2p4slips's go.mod
  GO_VERSION=1.26.8
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tar.gz
  rm -rf /tmp/go-toolchain
  mkdir -p /tmp/go-toolchain
  tar -C /tmp/go-toolchain -xzf /tmp/go.tar.gz
  export PATH="/tmp/go-toolchain/go/bin:$PATH"
fi

python3 -m pytest "${TEST_PATH_PREFIX}${TEST_FILE}" -p no:warnings -vv -s -n "$PYTEST_WORKERS"
