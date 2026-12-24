# Forward all CLI options, including repeated --client, and the legacy switch.
$cliArgs = @(foreach ($item in $args) {
    if ($item -eq '-AppendRulesOnly') { '--append-rules-only' } else { $item }
})
$entry = Join-Path $PSScriptRoot 'guardrails\cli.py'
foreach ($name in 'python', 'py', 'python3') {
    $exe = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $exe) { continue }
    & $exe.Source -I -S -X utf8 -c 'import sys; sys.exit(sys.version_info < (3, 10))'
    if ($LASTEXITCODE -eq 0) {
        & $exe.Source -I -S -X utf8 $entry install @cliArgs
        exit $LASTEXITCODE
    }
}
[Console]::Error.WriteLine('Rottie requires Python 3.10+ on PATH.')
exit 2
