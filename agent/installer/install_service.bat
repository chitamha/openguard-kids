@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ============================================================================
REM OpenGuard Kids - Bo cai dat Windows Service (SYSTEM) & SCM Recovery (M5)
REM Phan he: agent/installer/install_service.bat (TV1 - Thuc)
REM Cach dung:
REM   install_service.bat [OGK_SERVER_URL]
REM   Vi du Cloud VPS : install_service.bat https://ogk.example.com
REM   Vi du Localhost : install_service.bat http://127.0.0.1:8000
REM ============================================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [LOI] Vui long chay install_service.bat voi quyen Run as Administrator!
    exit /b 1
)

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..\..") do set "REPO_ROOT=%%~fI"
set "DATA_DIR=%ProgramData%\OpenGuardKids"
set "SERVICE_NAME=OpenGuardKidsAgent"

set "TARGET_URL=%~1"
if "%TARGET_URL%"=="" (
    if defined OGK_SERVER_URL (
        set "TARGET_URL=%OGK_SERVER_URL%"
    ) else (
        set "TARGET_URL=http://127.0.0.1:8000"
    )
)

echo [1/5] Thiet lap bien moi truong he thong OGK_SERVER_URL=%TARGET_URL%
setx OGK_SERVER_URL "%TARGET_URL%" /M >nul
set "OGK_SERVER_URL=%TARGET_URL%"

echo [2/5] Tao thu muc du lieu va khoa quyen Windows ACL (SYSTEM/Admins)...
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"
icacls "%DATA_DIR%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul
if %errorlevel% neq 0 (
    echo [CANH BAO] Khong the cap nhat ACL qua icacls cho %DATA_DIR%
)

set "PYTHON_EXE=python"
if exist "%REPO_ROOT%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%REPO_ROOT%\.venv\Scripts\python.exe"
)

echo [3/5] Dang ky Windows Service "%SERVICE_NAME%" bang %PYTHON_EXE%...
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.service --startup auto install
if %errorlevel% neq 0 (
    echo [THU LAI] Cap nhat cau hinh dich vu da ton tai...
    "%PYTHON_EXE%" -m agent.service --startup auto update
)
popd

sc.exe config "%SERVICE_NAME%" start= auto obj= LocalSystem >nul

echo [4/5] Cau hinh chinh sach tu phuc hoi SCM Recovery Options (M5)...
sc.exe failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul
sc.exe failureflag "%SERVICE_NAME%" 1 >nul

echo [5/5] Khoi dong dich vu %SERVICE_NAME%...
sc.exe start "%SERVICE_NAME%" >nul 2>&1

echo.
echo [HOAN TAT] Da cai dat %SERVICE_NAME% ket noi toi: %TARGET_URL%
echo Kiem tra trang thai : sc.exe query %SERVICE_NAME%
echo Kiem tra tu phuc hoi: sc.exe qfailure %SERVICE_NAME%
endlocal
exit /b 0
