$ErrorActionPreference = "Stop"
& .\scripts\build.ps1
javac -encoding UTF-8 -cp out -d out tests\GuidedDemoSmoke.java
java -cp out GuidedDemoSmoke
