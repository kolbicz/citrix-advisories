@echo off
setlocal
cd /d "%~dp0"

if exist pipeclient.dll del /q pipeclient.dll

where tcc >nul 2>&1
if %errorlevel%==0 (
    tcc -shared -o pipeclient.dll pipeclient.c
    if errorlevel 1 exit /b 1
    echo Built pipeclient.dll with tcc.
    exit /b 0
)

where cl >nul 2>&1
if %errorlevel%==0 (
    cl /nologo /LD pipeclient.c /Fe:pipeclient.dll
    if errorlevel 1 exit /b 1
    echo Built pipeclient.dll with MSVC.
    exit /b 0
)

echo Need TinyCC (tcc) or MSVC (cl) in PATH.
exit /b 1
