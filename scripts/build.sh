#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

rm -rf out
mkdir -p out
# shellcheck disable=SC2046
javac -encoding UTF-8 -d out $(find PacketSniffer/src -name '*.java')
echo "Build OK: out/"