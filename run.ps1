# PowerShell launcher for MuMu Anti-Emulator QA Harness
# Automatically discovers Python 3.11+ even if the user's PATH has formatting issues.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

function Find-PythonExe {
    $candidates = @(
        "C:\Users\$env:USERNAME\AppData\Local\Programs\Python\Python311\python.exe",
        "C:\Users\$env:USERNAME\AppData\Local\Programs\Python\Python312\python.exe",
        "C:\Users\$env:USERNAME\AppData\Local\Programs\Python\Python313\python.exe",
        "C:\Python311\python.exe",
        "C:\Python312\python.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd3 = Get-Command python3 -ErrorAction SilentlyContinue
    if ($cmd3) { return $cmd3.Source }
    throw "Khong tim thay Python 3.11+. Hay cai dat Python 3.11+ va thu lai."
}

$py = Find-PythonExe
$cliPath = Join-Path $PSScriptRoot "cli.py"
& $py $cliPath @args
exit $LASTEXITCODE
