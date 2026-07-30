@echo off
REM setup_venv.bat — Windows virtual environment setup
REM Creates Python venv and installs dependencies for test vector verification

echo ============================================
echo  Setting up Python virtual environment
echo ============================================

REM Check if Python is available
where python >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Python not found. Please install Python 3.9+ first.
    exit /b 1
)

REM Create venv if it doesn't exist
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
    if %ERRORLEVEL% NEQ 0 (
        echo ERROR: Failed to create virtual environment.
        exit /b 1
    )
) else (
    echo Virtual environment already exists.
)

REM Activate and install dependencies
echo Installing dependencies...
call venv\Scripts\activate.bat
pip install --upgrade pip
pip install pycryptodome
if %ERRORLEVEL% NEQ 0 (
    echo WARNING: pycryptodome installation failed.
    echo Some test vector verification features will be unavailable.
)

echo.
echo ============================================
echo  Virtual environment setup complete!
echo.
echo  To activate: venv\Scripts\activate
echo ============================================
pause
