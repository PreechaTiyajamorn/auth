param(
    [int]$Port = 8010,
    [string]$HostAddress = "0.0.0.0",
    [switch]$Reload,
    [switch]$Install,
    [switch]$BootstrapDev,
    [switch]$PauseOnError
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VenvPath = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

Set-Location $ProjectRoot

try {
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

    if ($BootstrapDev) {
        Write-Host "Bootstrapping development database..."
        & $VenvPython scripts/bootstrap_dev.py
    }

    $UvicornArgs = @(
        "-m", "uvicorn",
        "crestview_auth.main:app",
        "--host", $HostAddress,
        "--port", $Port
    )

    if ($Reload) {
        $UvicornArgs += "--reload"
    }

    Write-Host "Starting CrestView Auth Service on http://${HostAddress}:$Port"
    & $VenvPython @UvicornArgs
} catch {
    Write-Error $_
    if ($PauseOnError) {
        Read-Host "Press Enter to close"
    }
    exit 1
}
