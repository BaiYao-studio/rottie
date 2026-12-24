# Run from a trusted source checkout. Do not install or modify client settings.
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    & python -I -S -B -X utf8 -m unittest discover -s tests -p 'test_*.py' -v
    $result = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $result
