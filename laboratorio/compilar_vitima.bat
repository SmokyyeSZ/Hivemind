@echo off
REM ============================================================================
REM compilar_vitima.bat — Script de Compilação do Alvo Nativo C (Degrau 3A)
REM HIVEMIND — FACOM/UFU
REM ============================================================================

where gcc >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERRO] O compilador GCC (MinGW-w64 x64) nao foi localizado no PATH do Windows.
    echo.
    echo Instrucoes para instalacao do MinGW-w64:
    echo   Opcao A (via Winget - MSYS2):
    echo     1. winget install -e --id MSYS2.MSYS2
    echo     2. Abra o terminal MSYS2 MinGW 64-bit e execute:
    echo        pacman -S mingw-w64-x86_64-gcc
    echo     3. Adicione 'C:\msys64\mingw64\bin' ao PATH do seu usuario.
    echo.
    echo   Opcao B (via Winget - Standalone MinGW):
    echo     winget install -e --id BrechtSanders.MinGW-w64
    echo.
    exit /b 1
)

echo [HIVEMIND] Compilando vitima_nativa.c com MinGW x64 (-m64 -O0 -fno-omit-frame-pointer)...
gcc -o vitima_nativa.exe vitima_nativa.c -m64 -O0 -fno-omit-frame-pointer

if %errorlevel% equ 0 (
    echo [HIVEMIND] Compilacao concluida com sucesso: vitima_nativa.exe gerado!
) else (
    echo [ERRO] Falha durante a compilacao de vitima_nativa.c (codigo de erro: %errorlevel%).
    exit /b %errorlevel%
)
