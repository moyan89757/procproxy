@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "APP=%~dp0app"
set "RELEASE=%~dp0release"
set "TOOL_ROOT=D:\Rust\rustup\toolchains\stable-x86_64-pc-windows-gnu"
set "SELF=%TOOL_ROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
set "MINGW=C:\Users\Administrator\AppData\Local\Programs\mingw64\bin"
set "BUILD=D:\pcp_build"
set "TARGET=D:\pcp_target"

echo [1/4] Building frontend...
pushd "%APP%"
call npm run build >nul
set "NPM_RC=%ERRORLEVEL%"
popd
if not "%NPM_RC%"=="0" goto :fail
echo       frontend OK

if not exist "%BUILD%" mkdir "%BUILD%"
if not exist "D:\pcp_tools" mkdir "D:\pcp_tools"
for %%F in (as.exe windres.exe ar.exe ranlib.exe) do (
  if not exist "D:\pcp_tools\%%F" copy /Y "%MINGW%\%%F" "D:\pcp_tools\%%F" >nul
)
if not exist "%SELF%\as.exe" copy /Y "%MINGW%\as.exe" "%SELF%\as.exe" >nul
if not exist "%SELF%\windres.exe" copy /Y "%MINGW%\windres.exe" "%SELF%\windres.exe" >nul

echo [2/4] Syncing sources...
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
set "CARGO_HOME=D:\Rust\cargo"
set "RUSTUP_HOME=D:\Rust\rustup"
set "CARGO_TARGET_DIR=%TARGET%"
set "WINDIVERT_PATH=%BUILD%\windivert"
set "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=%SELF%\x86_64-w64-mingw32-gcc.exe"
set "PATH=D:\pcp_tools;%TOOL_ROOT%\bin;%SELF%;C:\Windows\System32;C:\Windows;C:\Program Files\Git\usr\bin;%MINGW%"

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
