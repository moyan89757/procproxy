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

echo [3/4] Compiling release...
set "PATH=%PCP_PATH%"
pushd "%BUILD%\src-tauri"
"%TOOL_ROOT%\bin\cargo.exe" build --release --features custom-protocol
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" goto :fail

echo [4/4] Deploying...
if not exist "%RELEASE%" mkdir "%RELEASE%"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference='Stop'; $n=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('5YWt5bqm6L+b56iL5Luj55CG5Lq6LmV4ZQ==')); Copy-Item -LiteralPath '%TARGET%\release\procproxy.exe' -Destination (Join-Path '%RELEASE%' $n) -Force"
if errorlevel 1 goto :fail
del /q "%RELEASE%\procproxy.exe" >nul 2>nul
if exist "%TARGET%\release\WebView2Loader.dll" copy /Y "%TARGET%\release\WebView2Loader.dll" "%RELEASE%\WebView2Loader.dll" >nul
if errorlevel 1 goto :fail
fc /b "%APP%\windivert\WinDivert.dll" "%RELEASE%\WinDivert.dll" >nul 2>nul
if errorlevel 1 copy /Y "%APP%\windivert\WinDivert.dll" "%RELEASE%\WinDivert.dll" >nul
if errorlevel 1 goto :fail
fc /b "%APP%\windivert\WinDivert64.sys" "%RELEASE%\WinDivert64.sys" >nul 2>nul
if errorlevel 1 copy /Y "%APP%\windivert\WinDivert64.sys" "%RELEASE%\WinDivert64.sys" >nul
if errorlevel 1 goto :fail
echo BUILD OK
endlocal
exit /b 0

:fail
echo BUILD FAILED
endlocal
exit /b 1
