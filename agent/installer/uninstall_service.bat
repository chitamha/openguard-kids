@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ============================================================================
REM OpenGuard Kids - Quy trinh go cai dat hop phap (Xac thuc Phu huynh - F4)
REM Phan he: agent/installer/uninstall_service.bat (TV1 - Thuc)
REM ============================================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [LOI] Vui long chay uninstall_service.bat voi quyen Run as Administrator!
    exit /b 1
)

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..\..") do set "REPO_ROOT=%%~fI"
set "DATA_DIR=%ProgramData%\OpenGuardKids"
set "SERVICE_NAME=OpenGuardKidsAgent"
set "ENV_REG=HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

set "PYTHON_EXE=python"
if exist "%REPO_ROOT%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%REPO_ROOT%\.venv\Scripts\python.exe"
)

echo [1/5] Xac thuc mat khau phu huynh va ghi su kien go hop phap (F4)...
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.installer.uninstall_auth --data-dir "%DATA_DIR%" %*
set "AUTH_ERR=%errorlevel%"
popd
if %AUTH_ERR% neq 0 (
    echo [TU CHOI] Khong xac thuc duoc quyen phu huynh. Da huy go cai dat.
    exit /b 1
)

echo [2/5] Go autostart Tray UI va dung tien trinh khay he thong...
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.tray_app --remove-autostart >nul 2>&1
popd
powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1

echo [3/5] Vo hieu hoa SCM Recovery, dung va xoa Windows Service "%SERVICE_NAME%"...
sc.exe query "%SERVICE_NAME%" >nul 2>&1
if %errorlevel% neq 0 goto service_removed
sc.exe failure "%SERVICE_NAME%" reset= 0 actions= "" >nul 2>&1
sc.exe failureflag "%SERVICE_NAME%" 0 >nul 2>&1
sc.exe stop "%SERVICE_NAME%" >nul 2>&1
set /a _WAIT_STOP=0
:wait_stop_loop
sc.exe query "%SERVICE_NAME%" | findstr /C:"STOPPED" >nul 2>&1
if !errorlevel! equ 0 goto do_delete_service
set /a _WAIT_STOP+=1
if !_WAIT_STOP! geq 10 goto do_delete_service
ping -n 2 127.0.0.1 >nul
goto wait_stop_loop
:do_delete_service
sc.exe delete "%SERVICE_NAME%" >nul 2>&1
:service_removed

echo [4/5] Khoi phuc DNS DHCP, go luat Firewall DoH va khoa Registry...
if exist "%SCRIPT_DIR%setup_dns.ps1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%setup_dns.ps1" -Mode Rollback
)

echo [5/5] Don dep cau hinh cuc bo (giu lai uninstall_audit.log)...
if exist "%DATA_DIR%\config.json" del /f /q "%DATA_DIR%\config.json" >nul 2>&1
if exist "%DATA_DIR%\agent.db" del /f /q "%DATA_DIR%\agent.db" >nul 2>&1
if exist "%DATA_DIR%\agent.db-wal" del /f /q "%DATA_DIR%\agent.db-wal" >nul 2>&1
if exist "%DATA_DIR%\agent.db-shm" del /f /q "%DATA_DIR%\agent.db-shm" >nul 2>&1
reg.exe delete "%ENV_REG%" /v OGK_SERVER_URL /f >nul 2>&1

echo.
echo [HOAN TAT] Da go OpenGuard Kids an toan va ghi nhan nhat ky hop phap.
endlocal
exit /b 0
