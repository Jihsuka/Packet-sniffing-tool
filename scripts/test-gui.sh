#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/build.sh
javac -encoding UTF-8 -cp out -d out tests/GuidedDemoSmoke.java
java -cp out GuidedDemoSmoke
