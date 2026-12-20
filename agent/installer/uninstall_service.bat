@echo off
setlocal EnableExtensions DisableDelayedExpansion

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

set "OPT_EMAIL="
set "OGK_UNINSTALL_RECOVERY_CODE="
:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--email" (
    if not "%~2"=="" (
        set "OPT_EMAIL=%~2"
        shift
    )
    shift
    goto parse_args
)
if /i "%~1"=="--recovery-code" (
    if not "%~2"=="" (
        set "OGK_UNINSTALL_RECOVERY_CODE=%~2"
        shift
    )
    shift
    goto parse_args
)
echo [TU CHOI] Tham so khong duoc phep: %~1
exit /b 1
:args_done

echo [1/5] Xac thuc mat khau phu huynh va ghi su kien go hop phap (F4)...
pushd "%REPO_ROOT%"
if defined OPT_EMAIL (
    "%PYTHON_EXE%" -m agent.installer.uninstall_auth --data-dir "%DATA_DIR%" --email "%OPT_EMAIL%"
) else (
    "%PYTHON_EXE%" -m agent.installer.uninstall_auth --data-dir "%DATA_DIR%"
)
set "AUTH_ERR=%errorlevel%"
set "OGK_UNINSTALL_RECOVERY_CODE="
popd
if %AUTH_ERR% neq 0 (
    echo [TU CHOI] Khong xac thuc duoc quyen phu huynh. Da huy go cai dat.
    exit /b 1
)

echo [2/5] Go autostart Tray UI va dung tien trinh khay he thong...
pushd "%REPO_ROOT%"
"%PYTHON_EXE%" -m agent.tray_app --remove-autostart >nul 2>&1
popd
powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -like 'python*.exe') -and ($_.CommandLine -like '*tray_app*') -and ($_.CommandLine -notlike '*pytest*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1

echo [3/5] Vo hieu hoa SCM Recovery, dung va xoa Windows Service "%SERVICE_NAME%"...
sc.exe query "%SERVICE_NAME%" >nul 2>&1
if %errorlevel% neq 0 goto service_removed
sc.exe failure "%SERVICE_NAME%" reset= 0 actions= "" >nul 2>&1
sc.exe failureflag "%SERVICE_NAME%" 0 >nul 2>&1
sc.exe stop "%SERVICE_NAME%" >nul 2>&1
setlocal EnableDelayedExpansion
set /a _WAIT_STOP=0
set "SVC_STOPPED=0"
:wait_stop_loop
sc.exe query "%SERVICE_NAME%" | findstr /C:"STOPPED" >nul 2>&1
if !errorlevel! equ 0 (
    set "SVC_STOPPED=1"
    goto do_delete_service
)
set /a _WAIT_STOP+=1
if !_WAIT_STOP! geq 10 goto do_delete_service
ping -n 2 127.0.0.1 >nul
goto wait_stop_loop
:do_delete_service
if "!SVC_STOPPED!"=="0" (
    echo [CANH BAO] Dich vu "%SERVICE_NAME%" chua dung han sau 10 lan cho.
)
endlocal
sc.exe delete "%SERVICE_NAME%" >nul 2>&1
:service_removed

echo [4/5] Khoi phuc DNS DHCP, go luat Firewall DoH va khoa Registry...
if exist "%SCRIPT_DIR%setup_dns.ps1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%setup_dns.ps1" -Mode Rollback
)

echo [5/5] Don dep cau hinh cuc bo (giu lai uninstall_audit.log)...
for %%F in (config.json agent.db agent.db-wal agent.db-shm) do (
    if exist "%DATA_DIR%\%%F" (
        del /f /q "%DATA_DIR%\%%F" >nul 2>&1
        if exist "%DATA_DIR%\%%F" (
            echo [CANH BAO] Khong the xoa tep "%DATA_DIR%\%%F".
        )
    )
)
for %%V in (OGK_SERVER_URL OGK_SERVER_SPKI_PIN OGK_CA_BUNDLE OGK_FAIL_MODE OGK_OFFLINE_MAX_DAYS OGK_TLS_SPKI_PINS OGK_TLS_PIN_MODE OGK_VERIFY_TLS OGK_POLICY_TZ_OFFSET) do (
    reg.exe delete "%ENV_REG%" /v %%V /f >nul 2>&1
)

echo.
echo [HOAN TAT] Da go OpenGuard Kids an toan va ghi nhan nhat ky hop phap.
endlocal
exit /b 0
