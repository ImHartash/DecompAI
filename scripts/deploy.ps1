$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
    docker compose up -d --build --wait
    if ($LASTEXITCODE -ne 0) { throw "DecompAI deployment failed" }
    Write-Output "DecompAI API ready on http://127.0.0.1:8787"
    Write-Output "Read the private sign-in path with: docker compose exec -T api cat /data/admin-path"
} finally {
    Pop-Location
}
