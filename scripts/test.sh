#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

rm -rf build-test
mkdir -p build-test
# shellcheck disable=SC2046
javac -encoding UTF-8 -d build-test $(find PacketSniffer/src -name '*.java')
javac -encoding UTF-8 -cp build-test -d build-test tests/SmokeTest.java
java -cp build-test SmokeTest