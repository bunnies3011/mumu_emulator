@echo off
setlocal
chcp 65001 >nul 2>&1
set PYTHONIOENCODING=utf-8

set "PY_EXE="
if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY_EXE if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY_EXE if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY_EXE if exist "C:\Python311\python.exe" set "PY_EXE=C:\Python311\python.exe"
if not defined PY_EXE (
    for /f "delims=" %%I in ('where python 2^>nul') do (
        set "PY_EXE=%%I"
        goto :run
    )
)

:run
if not defined PY_EXE (
    echo [ERROR] Khong tim thay Python 3.11+. Hay cai dat Python 3.11+ va thu lai.
    exit /b 1
)

"%PY_EXE%" "%~dp0cli.py" %*
exit /b %ERRORLEVEL%
