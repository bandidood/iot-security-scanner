@echo off
REM IoT Security Scanner - Setup Script for Windows

echo =========================================
echo IoT Security Scanner - Setup
echo =========================================
echo.

REM Check Python
echo [1/7] Checking Python version...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Python is not installed or not in PATH
    exit /b 1
)
for /f "tokens=2" %%i in ('python --version') do set PYTHON_VERSION=%%i
echo [OK] Python %PYTHON_VERSION% found
echo.

REM Check Nmap
echo [2/7] Checking Nmap installation...
nmap --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Nmap is not installed
    echo Please install Nmap from https://nmap.org/download.html
    echo Or use: choco install nmap
    exit /b 1
)
echo [OK] Nmap found
echo.

REM Create virtual environment
echo [3/7] Creating virtual environment...
if not exist "venv" (
    python -m venv venv
    echo [OK] Virtual environment created
) else (
    echo [OK] Virtual environment already exists
)
echo.

REM Activate virtual environment
echo [4/7] Activating virtual environment...
call venv\Scripts\activate.bat
echo [OK] Virtual environment activated
echo.

REM Install dependencies
echo [5/7] Installing Python dependencies...
python -m pip install --upgrade pip >nul 2>&1
pip install -r requirements.txt >nul 2>&1
echo [OK] Dependencies installed
echo.

REM Create directories
echo [6/7] Creating necessary directories...
if not exist "data" mkdir data
if not exist "logs" mkdir logs
if not exist "reports" mkdir reports
echo [OK] Directories created (data, logs, reports)
echo.

REM Setup environment
echo [7/7] Setting up environment configuration...
if not exist ".env" (
    copy .env.example .env >nul
    echo [OK] .env file created from template
    echo [!] Please edit .env and add your Shodan API key
) else (
    echo [OK] .env file already exists
)
echo.

echo =========================================
echo Setup Complete!
echo =========================================
echo.
echo Next steps:
echo   1. Edit .env and add your Shodan API key (optional)
echo   2. Activate the virtual environment:
echo      venv\Scripts\activate.bat
echo   3. Run a scan:
echo      python src\cli.py scan 192.168.1.0/24
echo   4. Generate a report:
echo      python src\cli.py report
echo.
echo For more information, see README.md
echo.
pause
