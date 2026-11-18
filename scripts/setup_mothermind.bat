@echo off
chcp 65001 >nul
title HIVEMIND - Setup do Meta-Cortex Soberano (MotherMind)

echo =================================================================
echo   HIVEMIND — SETUP AUTOMATIZADO DO META-CÓRTEX (MOTHERMIND)
echo =================================================================
echo.

cd /d "%~dp0"
if exist "setup_mothermind.py" (
    python setup_mothermind.py
) else if exist "..\setup_mothermind.py" (
    cd ..
    python setup_mothermind.py
) else (
    python "%~dp0setup_mothermind.py"
)

echo.
pause
