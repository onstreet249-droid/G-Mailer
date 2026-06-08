@echo off
REM Change directory to the location of this batch file
cd /d "%~dp0"

REM Try to run with python from PATH first
where python >nul 2>&1
if %errorlevel%==0 (
    python mailer.py dummy icann.html
    pause
    exit /b
)

REM If not in PATH, try default install locations (Windows)
if exist "%LocalAppData%\Programs\Python\Python313\python.exe" (
    "%LocalAppData%\Programs\Python\Python313\python.exe" mailer.py dummy icann.html
    pause
    exit /b
)

if exist "C:\Python313\python.exe" (
    "C:\Python313\python.exe" mailer.py dummy icann.html
    pause
    exit /b
)

echo Python not found. Please install Python or add it to PATH.
pause
exit /b
