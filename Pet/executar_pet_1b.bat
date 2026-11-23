@echo off
chcp 65001 >nul
title HIVEMIND - Pet Sentinela Cordy (1B Ultraleve)

echo =================================================================
echo   HIVEMIND — INICIALIZADOR DO PET SENTINELA CORDY (1B)
echo   Modelo: llama3.2:1b (Inferência ultrarrápida na CPU)
echo =================================================================
echo.

cd /d "%~dp0"
if not exist "pet_desktop.py" (
    if exist "Pet\pet_desktop.py" (
        cd "Pet"
    ) else if exist "Hivemind\Hivemind\Pet\pet_desktop.py" (
        cd "Hivemind\Hivemind\Pet"
    ) else (
        echo [-] ERRO: Script 'pet_desktop.py' nao encontrado em "%~dp0".
        pause
        exit /b 1
    )
)

:: Verifica a imagem do pet
if not exist "pet_fungo.jpg" (
    echo [-] ERRO: Imagem 'pet_fungo.jpg' nao encontrada!
    pause
    exit /b 1
)

:: Executa o pet com o modelo 1B (repassa argumentos extras via %*)
python pet_desktop.py --foto pet_fungo.jpg --nome Cordy --modelo llama3.2:1b --velocidade 2 %*

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [-] O processo encerrou com codigo %ERRORLEVEL%.
    pause
)
