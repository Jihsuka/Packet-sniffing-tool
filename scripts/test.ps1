$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (Test-Path build-test) { Remove-Item -Recurse -Force build-test }
New-Item -ItemType Directory -Path build-test | Out-Null
$sources = Get-ChildItem -Path PacketSniffer/src -Recurse -Filter *.java | ForEach-Object { $_.FullName }
javac -encoding UTF-8 -d build-test $sources
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
javac -encoding UTF-8 -cp build-test -d build-test tests/SmokeTest.java
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
java -cp build-test SmokeTest