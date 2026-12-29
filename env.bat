@echo off
rem Shared environment detection for run.bat / build.bat.
rem Keep this file pure ASCII with CRLF line endings.
rem
rem Optional overrides (environment variables):
rem   PCP_ROOT       cache root containing pcp_build / pcp_target / pcp_tools
rem                  (default: D: if D:\pcp_build exists, else %PUBLIC%)
rem   PCP_TOOL_ROOT  Rust GNU toolchain directory (contains bin\cargo.exe)
rem   PCP_MINGW      MinGW bin directory (contains gcc.exe + windres.exe)
rem   RUSTUP_HOME / CARGO_HOME are honored when already defined.

rem ---------- cache root ----------
if defined PCP_ROOT goto :root_done
if exist "D:\pcp_build" set "PCP_ROOT=D:"
if not defined PCP_ROOT if defined PUBLIC set "PCP_ROOT=%PUBLIC%"
if not defined PCP_ROOT for %%I in ("%~d0.") do set "PCP_ROOT=%%~dI\pcp_cache"
:root_done
set "BUILD=%PCP_ROOT%\pcp_build"
set "TARGET=%PCP_ROOT%\pcp_target"
set "TOOLS=%PCP_ROOT%\pcp_tools"

rem ---------- Rust GNU toolchain ----------
set "TOOL_ROOT="
if defined PCP_TOOL_ROOT call :tool_ok "%PCP_TOOL_ROOT%"
if defined TOOL_ROOT goto :tool_done

if defined RUSTUP_HOME call :find_tool "%RUSTUP_HOME%\toolchains"
if defined TOOL_ROOT goto :tool_done
if defined USERPROFILE call :find_tool "%USERPROFILE%\.rustup\toolchains"
if defined TOOL_ROOT goto :tool_done

for /f "delims=" %%C in ('where cargo.exe 2^>nul') do if not defined TOOL_ROOT call :tool_from_cargo "%%C"
if defined TOOL_ROOT goto :tool_done

for %%D in (C D E F G H) do if not defined TOOL_ROOT call :find_tool "%%D:\Rust\rustup\toolchains"
for %%D in (C D E F G H) do if not defined TOOL_ROOT call :find_tool "%%D:\.rustup\toolchains"
for %%D in (C D E F G H) do if not defined TOOL_ROOT call :find_tool "%%D:\rustup\toolchains"
if not defined TOOL_ROOT goto :no_tool

:tool_done
if not defined RUSTUP_HOME for %%I in ("%TOOL_ROOT%\..\..") do set "RUSTUP_HOME=%%~fI"
if not defined CARGO_HOME for %%I in ("%RUSTUP_HOME%\..\cargo") do set "CARGO_HOME=%%~fI"

rem ---------- full MinGW-w64 (gcc + windres + cc1) ----------
set "MINGW="
if defined PCP_MINGW call :check_mingw "%PCP_MINGW%"
if defined MINGW goto :mingw_done
call :check_mingw "C:\msys64\mingw64\bin"
call :check_mingw "C:\msys64\ucrt64\bin"
call :check_mingw "C:\mingw64\bin"
if defined ProgramFiles call :check_mingw "%ProgramFiles%\mingw64\bin"
call :check_mingw "C:\Users\Administrator\AppData\Local\Programs\mingw64\bin"
call :check_mingw "D:\pcp_mingw\mingw64\bin"
for /f "delims=" %%W in ('where windres.exe 2^>nul') do if not defined MINGW call :check_mingw "%%~dpW"
for /f "delims=" %%G in ('where gcc.exe 2^>nul') do if not defined MINGW call :check_mingw "%%~dpG"
if not defined MINGW goto :no_mingw

:mingw_done
set "CARGO_TARGET_DIR=%TARGET%"
set "WINDIVERT_PATH=%BUILD%\windivert"
if exist "%MINGW%\x86_64-w64-mingw32-gcc.exe" (
  set "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=%MINGW%\x86_64-w64-mingw32-gcc.exe"
) else (
  set "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=%MINGW%\gcc.exe"
)
set "SELF=%TOOL_ROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
set "PCP_PATH=%MINGW%;%TOOL_ROOT%\bin;C:\Windows\System32;C:\Windows;C:\Program Files\Git\usr\bin"
if exist "%TOOLS%" set "PCP_PATH=%TOOLS%;%PCP_PATH%"
if exist "%SELF%" set "PCP_PATH=%PCP_PATH%;%SELF%"
exit /b 0

:no_tool
echo [env] Rust GNU toolchain not found.
echo [env] Install: rustup toolchain install stable-x86_64-pc-windows-gnu
echo [env] Or set PCP_TOOL_ROOT to the toolchain directory containing bin\cargo.exe.
exit /b 1

:no_mingw
echo [env] Full MinGW-w64 (gcc + windres + cc1) not found.
echo [env] Install MinGW-w64 (e.g. MSYS2 mingw64) and ensure gcc.exe/windres.exe are in PATH,
echo [env] or extract it to D:\pcp_mingw\mingw64, or set PCP_MINGW to its bin directory.
exit /b 1

rem ---------- helpers ----------
:tool_ok
rem %1 = candidate toolchain root; must be a GNU-host toolchain
if "%~1"=="" exit /b 1
if not exist "%~1\bin\cargo.exe" exit /b 1
if not exist "%~1\lib\rustlib\x86_64-pc-windows-gnu" exit /b 1
for %%I in ("%~1") do set "TOOL_ROOT=%%~fI"
exit /b 0

:find_tool
rem %1 = rustup toolchains directory
if "%~1"=="" exit /b 1
if not exist "%~1" exit /b 1
if not defined TOOL_ROOT if exist "%~1\stable-x86_64-pc-windows-gnu\bin\cargo.exe" call :tool_ok "%~1\stable-x86_64-pc-windows-gnu"
for /d %%T in ("%~1\*x86_64-pc-windows-gnu") do if not defined TOOL_ROOT call :tool_ok "%%~fT"
exit /b 0

:tool_from_cargo
rem %1 = cargo.exe path found in PATH (rustup shim or direct toolchain cargo)
if "%~1"=="" exit /b 1
for %%I in ("%~dp1..") do set "PCP_CAND=%%~fI"
call :tool_ok "%PCP_CAND%"
if defined TOOL_ROOT exit /b 0
call :find_tool "%PCP_CAND%\..\rustup\toolchains"
if defined TOOL_ROOT exit /b 0
call :find_tool "%PCP_CAND%\..\.rustup\toolchains"
exit /b 0

:check_mingw
rem %1 = candidate bin directory; require windres + gcc + cc1 tree
if defined MINGW exit /b 0
if "%~1"=="" exit /b 1
if not exist "%~1\windres.exe" exit /b 1
if not exist "%~1\gcc.exe" if not exist "%~1\x86_64-w64-mingw32-gcc.exe" exit /b 1
if not exist "%~1\..\lib\gcc" if not exist "%~1\..\libexec\gcc" exit /b 1
for %%I in ("%~1") do set "MINGW=%%~fI"
exit /b 0
