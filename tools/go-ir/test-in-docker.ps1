# Run the Go unit tests and the Python suite inside golang:1.26, network off.
# Usage: tools/go-ir/test-in-docker.ps1 [pytest args]   (default: -q)
# Container memory cap: GO_IR_TEST_MEMORY (default 14g); Go is held to GOMEMLIMIT=5GiB.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pyArgs = if ($args.Count -gt 0) { $args -join ' ' } else { '-q' }
docker build -q -t appsec-review-go-test -f "$repo\tools\go-ir\Dockerfile.test" $repo | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$inner = 'set -e; cd tools/go-ir; MOD=; if [ -d vendor ]; then MOD=-mod=vendor; fi; ' +
  'go vet $MOD ./...; go test -p 1 -parallel 2 $MOD ./...; go build $MOD -o bin/go-ir .; cd /src; ' +
  "exec /venv/bin/python -m pytest $pyArgs"
$mem = if ($env:GO_IR_TEST_MEMORY) { $env:GO_IR_TEST_MEMORY } else { '14g' }
docker run --rm --network none -m $mem -e GOMEMLIMIT=5GiB -e GOGC=50 -v "${repo}:/src" -w /src appsec-review-go-test sh -c $inner
exit $LASTEXITCODE
