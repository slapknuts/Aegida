#!/bin/sh
# Builds aegida-setup.exe on any computer with Go 1.24 or newer. For a new version, raise "version" in agent.go;
# this script checks that res/winres.json says the same.
set -eu
cd "$(dirname "$0")"
v=$(sed -n 's/^\tversion *= "\(.*\)"$/\1/p' agent.go)
grep -q "\"file_version\": \"$v.0\"" res/winres.json || { echo "res/winres.json doesn't say version $v" >&2; exit 1; }
go run github.com/tc-hib/go-winres@v0.3.3 make --in res/winres.json --arch amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H windowsgui" -o aegida-setup.exe .
rm -f rsrc_windows_amd64.syso
ls -l aegida-setup.exe
sha256sum aegida-setup.exe 2>/dev/null || shasum -a 256 aegida-setup.exe
