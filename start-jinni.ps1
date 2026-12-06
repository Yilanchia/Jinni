$ErrorActionPreference = "Stop"
$env:UV_LINK_MODE = "copy"
Set-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        throw "uv was not found. Install uv from https://docs.astral.sh/uv/getting-started/installation/ and run this launcher again."
    }
    & uv --version
    if ($LASTEXITCODE -ne 0) { throw "uv environment check failed." }
    & uv run jinni ui --data-dir data --host 127.0.0.1 --port 8080 --demo
    if ($LASTEXITCODE -ne 0) { throw "Jinni exited with code $LASTEXITCODE." }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 1
}
