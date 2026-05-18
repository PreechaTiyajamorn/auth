param(
    [switch]$Install
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VenvPath = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

Set-Location $ProjectRoot

if (-not (Test-Path $VenvPython)) {
    $PythonCommand = Get-Command py -ErrorAction SilentlyContinue
    if ($PythonCommand) {
        $Python = $PythonCommand.Source
        $PythonArgs = @("-3", "-m", "venv", $VenvPath)
    } else {
        $PythonCommand = Get-Command python -ErrorAction Stop
        $Python = $PythonCommand.Source
        $PythonArgs = @("-m", "venv", $VenvPath)
    }

    Write-Host "Creating virtual environment..."
    & $Python @PythonArgs
}

if ($Install) {
    Write-Host "Installing project dependencies..."
    & $VenvPython -m pip install -e ".[dev]"
}

Write-Host "Running tests..."
& $VenvPython -m pytest
