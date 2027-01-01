$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

& .\scripts\build.ps1
jar --create --file PacketSniffer.jar --main-class com.packetsniffer.Main -C PacketSniffer/bin .
java -jar PacketSniffer.jar --help
Write-Host "Built PacketSniffer.jar"