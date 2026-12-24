#!/bin/sh
# Runs every check the server must pass before a commit or release:
# formatting, vet (also for Windows), tests with the race detector, the
# vectors file, a short run of every fuzzer, and govulncheck.
#   scripts/check.sh            (from the repository root; FUZZTIME=20s by default)
set -eu
cd "$(dirname "$0")/.."
FUZZTIME="${FUZZTIME:-20s}"

echo "== gofmt"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then echo "$unformatted"; exit 1; fi

echo "== go vet"
go vet ./...
GOOS=windows go vet ./...

echo "== go test -race"
go test -race ./...

echo "== fuzz ($FUZZTIME each)"
for f in $(go test -list '^Fuzz' ./internal/api | grep '^Fuzz'); do
  go test ./internal/api -run '^$' -fuzz "^$f\$" -fuzztime "$FUZZTIME"
done

echo "== govulncheck"
# Installed for this machine, then run for this system and for Windows.
GOBIN="$(pwd)/build/bin" go install golang.org/x/vuln/cmd/govulncheck@latest
build/bin/govulncheck ./...
GOOS=windows build/bin/govulncheck ./...

echo "all checks passed"
