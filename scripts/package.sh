#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/build.sh >/dev/null
JAR_BIN="${JAR_BIN:-jar}"
"$JAR_BIN" --create --file PacketSniffer.jar --main-class com.packetsniffer.Main -C PacketSniffer/bin .
java -jar PacketSniffer.jar --help
echo "Built PacketSniffer.jar"