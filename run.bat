@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "APP=%~dp0app"
set "RELEASE=%~dp0release"

call "%~dp0env.bat"
if errorlevel 1 goto :fail

echo [1/4] Building frontend...
pushd "%APP%"
call npm run build >nul
set "NPM_RC=%ERRORLEVEL%"
popd
if not "%NPM_RC%"=="0" goto :fail
echo       frontend OK

echo [2/4] Syncing sources...
if not exist "%BUILD%" mkdir "%BUILD%"
set "TOUCH_APP="
robocopy "%APP%\dist" "%BUILD%\dist" /MIR /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto :fail
if not errorlevel 1 goto :dist_same
set "TOUCH_APP=1"
:dist_same
robocopy "%APP%\windivert" "%BUILD%\windivert" /MIR /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto :fail
robocopy "%APP%\src-tauri" "%BUILD%\src-tauri" /MIR /XD target /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto :fail
copy /Y "%APP%\package.json" "%BUILD%\package.json" >nul
if defined TOUCH_APP "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "(Get-Item '%BUILD%\src-tauri\src\app.rs').LastWriteTime = Get-Date" >nul

echo [3/4] Compiling debug...
set "PATH=%PCP_PATH%"
pushd "%BUILD%\src-tauri"
"%TOOL_ROOT%\bin\cargo.exe" build --features custom-protocol
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" goto :fail

echo [4/4] Running...
if not exist "%RELEASE%" mkdir "%RELEASE%"
copy /Y "%TARGET%\debug\procproxy.exe" "%RELEASE%\procproxy-dev.exe" >nul
if errorlevel 1 goto :fail
"%RELEASE%\procproxy-dev.exe" %*
set "RC=%ERRORLEVEL%"
del /q "%RELEASE%\procproxy-dev.exe" >nul 2>nul
echo RUN EXIT %RC%
endlocal & exit /b %RC%

:fail
echo RUN FAILED
endlocal
exit /b 1
