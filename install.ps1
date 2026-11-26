$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

$VenvDir = Join-Path $ScriptDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  CCTV Security Auditor - Windows Installation Script" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# 1. Locate Python 3.9+
$PythonCmd = $null
$PythonPrefixArgs = @()

if (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonCmd = "python"
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $PythonCmd = "py"
    $PythonPrefixArgs = @("-3")
} else {
    Write-Host "[ERROR] Python 3 is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Download Python 3.9+ from https://www.python.org/downloads/ and check 'Add Python to PATH'."
    exit 1
}

$VerCheck = & $PythonCmd @PythonPrefixArgs -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}'); sys.exit(0 if sys.version_info >= (3, 9) else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Python 3.9+ is required. Found: $VerCheck" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Found Python $VerCheck via '$PythonCmd'." -ForegroundColor Green

# 2. Create virtual environment
if (-not (Test-Path $VenvPython)) {
    Write-Host "[INFO] Creating virtual environment at $VenvDir..."
    & $PythonCmd @PythonPrefixArgs -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to create virtual environment." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[OK] Reusing existing virtual environment at $VenvDir." -ForegroundColor Green
}

# 3. Install dependencies
Write-Host "[INFO] Upgrading pip and installing dependencies from requirements.txt..."
& $VenvPython -m pip install --upgrade pip --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Host "[WARN] pip upgrade failed; continuing with existing pip..." -ForegroundColor Yellow
}
& $VenvPython -m pip install -r (Join-Path $ScriptDir "requirements.txt")
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Failed to install dependencies. Verify internet access or install wheels offline." -ForegroundColor Red
    exit 1
}

# 4. Ensure required directories exist
Write-Host "[INFO] Ensuring required directories exist..."
New-Item -ItemType Directory -Force -Path (Join-Path $ScriptDir "reports") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $ScriptDir "database") | Out-Null

# 5. Initialize SQLite database and verify configuration
Write-Host "[INFO] Initializing SQLite audit database and verifying configuration..."
@'
from config import AuditorConfig, DEVICE_PROFILES
from database.database import AuditDatabase

cfg = AuditorConfig()
cfg.validate_target()
db = AuditDatabase(cfg.db_path)
print(f"[OK] Database ready at: {db.db_path}")
print(f"[OK] Loaded profiles: {', '.join(DEVICE_PROFILES.keys())}")
'@ | & $VenvPython -
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Configuration/database initialization failed." -ForegroundColor Red
    exit 1
}

# 6. Run CLI sanity check and unit tests
Write-Host "[INFO] Verifying CLI entry point..."
& $VenvPython (Join-Path $ScriptDir "main.py") --version
& $VenvPython (Join-Path $ScriptDir "main.py") --audit complete --dry-run --export none | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Dry-run CLI verification failed." -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Dry-run sanity check passed." -ForegroundColor Green

Write-Host "[INFO] Running unit test suite..."
& $VenvPython -m unittest discover -s (Join-Path $ScriptDir "tests") -v
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Unit test suite failed." -ForegroundColor Red
    exit 1
}

# 7. Usage instructions
Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Installation Complete!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "To start the auditor in PowerShell:"
Write-Host "  cd `"$ScriptDir`""
Write-Host "  .\.venv\Scripts\Activate.ps1"
Write-Host "  python main.py"
Write-Host ""
Write-Host "Or run directly without activating:"
Write-Host "  .\.venv\Scripts\python.exe main.py"
Write-Host ""
Write-Host "To test safely against the local simulated CCTV server:"
Write-Host "  Start-Process .\.venv\Scripts\python.exe -ArgumentList 'examples\simulated_cctv_server.py --mode vulnerable'"
Write-Host "  .\.venv\Scripts\python.exe main.py --target 127.0.0.1 --profile simulated --audit complete --confirm-authorized"
Write-Host "============================================================" -ForegroundColor Green
