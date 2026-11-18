@echo off
setlocal enabledelayedexpansion
echo [HIVEMIND] Compilando vitima_sem_simbolos.exe (x64, sem exports / stripped)...

where gcc >nul 2>&1
if %errorlevel%==0 (
    echo [HIVEMIND] Compilador detectado: GCC MinGW-w64
    gcc -o vitima_sem_simbolos.exe vitima_sem_simbolos.c -m64 -O0 -fno-omit-frame-pointer -s
    if %errorlevel% neq 0 (
        echo [ERRO] Falha ao compilar com GCC.
        exit /b 1
    )
    echo [SUCESSO] vitima_sem_simbolos.exe compilado com GCC ^(-s^).
    exit /b 0
)

set "VCVARS="
for %%P in (
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
) do (
    if exist %%~P (
        set "VCVARS=%%~P"
        goto :found_msvc
    )
)

echo [ERRO] Nenhum compilador C x64 ^(gcc ou MSVC cl.exe^) encontrado no PATH.
exit /b 1

:found_msvc
echo [HIVEMIND] GCC ausente; utilizando MSVC x64: "%VCVARS%"
call "%VCVARS%" >nul 2>&1
cl /nologo /Od /Oy- /utf-8 vitima_sem_simbolos.c /Fe:vitima_sem_simbolos.exe /link /DEBUG:NONE
if %errorlevel% neq 0 (
    echo [ERRO] Falha ao compilar vitima_sem_simbolos.exe com MSVC.
    exit /b 1
)
if exist vitima_sem_simbolos.obj del /f /q vitima_sem_simbolos.obj
echo [SUCESSO] vitima_sem_simbolos.exe compilado com MSVC ^(/Od /Oy- /DEBUG:NONE^).
exit /b 0
