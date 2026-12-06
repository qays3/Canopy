$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (Get-Command rustc -ErrorAction SilentlyContinue) {
    rustc --edition 2021 -O beacon.rs -o beacon.exe
    Write-Output "built .\beacon.exe"
} else {
    Write-Output "rustc not found, skipping the compiled beacon"
}

Write-Output "python testers run directly: python http_test.py <host>"
