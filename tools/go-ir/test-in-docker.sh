#!/bin/sh
# Run the Go unit tests and the Python suite inside golang:1.26, network off.
# Usage: tools/go-ir/test-in-docker.sh [pytest args]   (default: -q)
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
if [ "$#" -eq 0 ]; then ARGS="-q"; else ARGS="$*"; fi
docker build -q -t appsec-review-go-test -f "$REPO/tools/go-ir/Dockerfile.test" "$REPO" >/dev/null
INNER='set -e; cd tools/go-ir; MOD=; if [ -d vendor ]; then MOD=-mod=vendor; fi; '
INNER="$INNER"'go vet $MOD ./...; go test -p 1 $MOD ./...; go build $MOD -o bin/go-ir .; cd /src; '
INNER="$INNER""exec /venv/bin/python -m pytest $ARGS"
docker run --rm --network none -v "$REPO":/src -w /src appsec-review-go-test sh -c "$INNER"
