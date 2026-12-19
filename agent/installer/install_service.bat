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
set "REG_SVC=HKLM\SYSTEM\CurrentControlSet\Services\%SERVICE_NAME%"

set "TARGET_URL=%~1"
if "%TARGET_URL%"=="" (
    if defined OGK_SERVER_URL (
        set "TARGET_URL=%OGK_SERVER_URL%"
    ) else (
        set "TARGET_URL=http://127.0.0.1:8000"
    )
)

set "PYTHON_EXE=python"
if exist "%REPO_ROOT%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%REPO_ROOT%\.venv\Scripts\python.exe"
)

echo [1/6] Tao va khoa quyen thu muc du lieu Windows ACL truoc khi ghi cau hinh...
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"
icacls "%DATA_DIR%" /inheritance:r /remove:g "*S-1-5-32-545" "*S-1-5-11" "*S-1-1-0" /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul
if %errorlevel% neq 0 (
    echo [LOI] Khong the khoa ACL qua icacls cho %DATA_DIR%!
    exit /b 1
)
if exist "%DATA_DIR%\*" (
    icacls "%DATA_DIR%\*" /reset /T >nul
    if %errorlevel% neq 0 (
        echo [LOI] Khong the dong bo ACL cho du lieu trong %DATA_DIR%!
        exit /b 1
    )
)

echo [2/6] Thiet lap bien moi truong OGK_SERVER_URL=%TARGET_URL% va luu config...
setx OGK_SERVER_URL "%TARGET_URL%" /M >nul
if %errorlevel% neq 0 (
    echo [CANH BAO] Khong the ghi bien he thong OGK_SERVER_URL qua setx.
)
set "OGK_SERVER_URL=%TARGET_URL%"
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.service --configure-url "%TARGET_URL%" --data-dir "%DATA_DIR%"
set "CFG_ERR=%errorlevel%"
popd
if %CFG_ERR% neq 0 (
    echo [LOI] Khong the luu cau hinh config.json voi URL=%TARGET_URL%!
    exit /b 1
)

echo [3/6] Dang ky Windows Service "%SERVICE_NAME%" bang %PYTHON_EXE%...
sc.exe query "%SERVICE_NAME%" >nul 2>&1
if %errorlevel% neq 0 goto wait_stop_done
sc.exe stop "%SERVICE_NAME%" >nul 2>&1
set /a _WAIT_STOP=0
:wait_stop_loop
sc.exe query "%SERVICE_NAME%" | findstr /C:"STOPPED" >nul 2>&1
if !errorlevel! equ 0 goto wait_stop_done
set /a _WAIT_STOP+=1
if !_WAIT_STOP! geq 10 goto wait_stop_done
ping -n 2 127.0.0.1 >nul
goto wait_stop_loop
:wait_stop_done

pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.service --startup auto install
if %errorlevel% neq 0 (
    echo [THU LAI] Cap nhat cau hinh dich vu da ton tai...
    "%PYTHON_EXE%" -m agent.service --startup auto update
    if !errorlevel! neq 0 (
        popd
        echo [LOI] Dang ky/cap nhat Windows Service that bai!
        exit /b 1
    )
)
popd

sc.exe config "%SERVICE_NAME%" start= auto obj= LocalSystem >nul
if %errorlevel% neq 0 (
    echo [LOI] Cau hinh LocalSystem/auto cho dich vu that bai!
    exit /b 1
)
reg.exe add "%REG_SVC%" /v Environment /t REG_MULTI_SZ /d "OGK_SERVER_URL=%TARGET_URL%\0PYTHONPATH=%REPO_ROOT%" /f >nul
if %errorlevel% neq 0 (
    echo [LOI] Khong the ghi Environment vao Registry cho Windows Service!
    exit /b 1
)

echo [4/6] Cau hinh chinh sach tu phuc hoi SCM Recovery Options (M5)...
sc.exe failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul
if %errorlevel% neq 0 (
    echo [LOI] Cau hinh sc.exe failure that bai!
    exit /b 1
)
sc.exe failureflag "%SERVICE_NAME%" 1 >nul
if %errorlevel% neq 0 (
    echo [LOI] Cau hinh sc.exe failureflag that bai!
    exit /b 1
)

echo [5/6] Dang ky tu khoi dong Tray UI (HKLM Run, pythonw.exe)...
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.tray_app --install-autostart --scope machine
set "TRAY_ERR=%errorlevel%"
popd
if %TRAY_ERR% neq 0 (
    echo [LOI] Khong the dang ky tu khoi dong Tray UI tai HKLM Run!
    exit /b 1
)

echo [6/6] Khoi dong dich vu %SERVICE_NAME%...
sc.exe start "%SERVICE_NAME%"
if %errorlevel% neq 0 (
    echo [LOI] Khong the khoi dong dich vu %SERVICE_NAME%!
    exit /b 1
)

echo.
echo [HOAN TAT] Da cai dat %SERVICE_NAME% ket noi toi: %TARGET_URL%
echo Kiem tra trang thai : sc.exe queryex %SERVICE_NAME%
echo Kiem tra tu phuc hoi: sc.exe qfailure %SERVICE_NAME%
endlocal
exit /b 0
