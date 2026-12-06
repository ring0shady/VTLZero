@echo off
REM ================================================================
REM  build.bat - VTLZero Build Script (MSVC)
REM
REM  VTLZero - Windows VBS Security Assessment Framework
REM
REM  Prerequisites:
REM    - Visual Studio 2019+ or Build Tools with C/C++ workload
REM    - Run from a "Developer Command Prompt" or after calling
REM      vcvarsall.bat so that cl.exe is on PATH
REM
REM  Usage:
REM    build.bat              Build full release (default)
REM    build.bat release      Build full release (all modules)
REM    build.bat debug        Build full debug with symbols
REM    build.bat minimal      Build CLI + sysinfo only (no modules)
REM    build.bat clean        Remove build artifacts
REM    build.bat all          Build release, debug, and minimal
REM ================================================================

setlocal enabledelayedexpansion

set "PROJECT=VTLZero"
set "VERSION=2.0.0"
set "OUTDIR=build"
set "SRCDIR=src"

REM Core source files (always compiled)
set "CORE_SOURCES=%SRCDIR%\main.c %SRCDIR%\output.c %SRCDIR%\sysinfo.c"

REM Module source files (compiled in full build)
REM   Round 1: vbs_state, credguard, blocklist, hypercall
REM   Round 2: enclave, downgrade, dataonly, securekernel, trustlet, assess
set "MODULE_SOURCES=%SRCDIR%\vbs_state.c %SRCDIR%\credguard.c %SRCDIR%\blocklist.c %SRCDIR%\hypercall.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\enclave.c %SRCDIR%\downgrade.c %SRCDIR%\dataonly.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\securekernel.c %SRCDIR%\trustlet.c %SRCDIR%\assess.c"

REM Full set
set "ALL_SOURCES=%CORE_SOURCES% %MODULE_SOURCES%"

REM Libraries
REM   Core:   kernel32, advapi32 (registry, process, privilege APIs)
REM   Crypto: bcrypt, crypt32 (Authenticode hashing, cert parsing)
REM   NT:     ntdll (NtQuerySystemInformation, native API)
REM   Device: setupapi (device enumeration for enclave module)
REM   WMI:    wbemuuid, ole32, oleaut32 (WMI queries in assess/downgrade)
set "CORE_LIBS=kernel32.lib advapi32.lib"
set "MODULE_LIBS=bcrypt.lib crypt32.lib ntdll.lib setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib"
set "ALL_LIBS=%CORE_LIBS% %MODULE_LIBS%"

REM Common compiler flags
set "COMMON_FLAGS=/nologo /W4 /WX- /D_CRT_SECURE_NO_WARNINGS /DWIN32 /D_WINDOWS"

REM Release flags
set "RELEASE_FLAGS=%COMMON_FLAGS% /O2 /DNDEBUG /GL /DVTLZERO_FULL_BUILD"
set "RELEASE_LINK=/LTCG"

REM Debug flags
set "DEBUG_FLAGS=%COMMON_FLAGS% /Od /Zi /D_DEBUG /RTC1 /DVTLZERO_FULL_BUILD"
set "DEBUG_LINK=/DEBUG"

REM Minimal build flags (no VTLZERO_FULL_BUILD, stubs only)
set "MINIMAL_FLAGS=%COMMON_FLAGS% /O2 /DNDEBUG"

REM ----------------------------------------------------------------
REM  Parse argument
REM ----------------------------------------------------------------
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=release"

if /i "%TARGET%"=="clean"   goto :clean
if /i "%TARGET%"=="release" goto :build_release
if /i "%TARGET%"=="debug"   goto :build_debug
if /i "%TARGET%"=="minimal" goto :build_minimal
if /i "%TARGET%"=="all"     goto :build_all
if /i "%TARGET%"=="help"    goto :usage

echo Error: unknown target "%TARGET%"
goto :usage

REM ----------------------------------------------------------------
REM  Verify MSVC toolchain
REM ----------------------------------------------------------------
:check_cl
where cl.exe >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo.
    echo [!] Error: cl.exe not found on PATH.
    echo     Run this script from a Developer Command Prompt
    echo     or call vcvarsall.bat first.
    echo.
    echo     Example:
    echo       "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
    echo       build.bat
    exit /b 1
)
exit /b 0

REM ----------------------------------------------------------------
REM  Clean
REM ----------------------------------------------------------------
:clean
echo [*] Cleaning build artifacts...
if exist "%OUTDIR%" (
    rmdir /s /q "%OUTDIR%" 2>nul
)
del /q *.obj 2>nul
del /q %SRCDIR%\*.obj 2>nul
echo [+] Clean complete.
goto :done

REM ----------------------------------------------------------------
REM  Release build (full, all modules)
REM ----------------------------------------------------------------
:build_release
call :check_cl
if %ERRORLEVEL% neq 0 exit /b 1

echo.
echo ============================================================
echo  Building %PROJECT% v%VERSION% [Release]
echo  Modules: enum, probe, hypercall, blocklist, credguard,
echo           enclave, downgrade, dataonly, securekernel,
echo           trustlet, assess
echo  Source files: 13 (.c)
echo ============================================================
echo.

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo [*] Compiling all modules...
cl %RELEASE_FLAGS% ^
   /Fe:"%OUTDIR%\%PROJECT%.exe" ^
   /Fo:"%OUTDIR%\\" ^
   %ALL_SOURCES% ^
   /link %RELEASE_LINK% %ALL_LIBS%

if %ERRORLEVEL% neq 0 (
    echo.
    echo [-] Release build FAILED.
    exit /b 1
)

echo.
echo [+] Release build successful.
echo     Output: %OUTDIR%\%PROJECT%.exe
echo.
goto :done

REM ----------------------------------------------------------------
REM  Debug build (full, all modules)
REM ----------------------------------------------------------------
:build_debug
call :check_cl
if %ERRORLEVEL% neq 0 exit /b 1

echo.
echo ============================================================
echo  Building %PROJECT% v%VERSION% [Debug]
echo  Modules: enum, probe, hypercall, blocklist, credguard,
echo           enclave, downgrade, dataonly, securekernel,
echo           trustlet, assess
echo  Source files: 13 (.c)
echo ============================================================
echo.

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo [*] Compiling all modules (debug)...
cl %DEBUG_FLAGS% ^
   /Fe:"%OUTDIR%\%PROJECT%_debug.exe" ^
   /Fo:"%OUTDIR%\\" ^
   /Fd:"%OUTDIR%\%PROJECT%_debug.pdb" ^
   %ALL_SOURCES% ^
   /link %DEBUG_LINK% %ALL_LIBS%

if %ERRORLEVEL% neq 0 (
    echo.
    echo [-] Debug build FAILED.
    exit /b 1
)

echo.
echo [+] Debug build successful.
echo     Output: %OUTDIR%\%PROJECT%_debug.exe
echo     PDB:    %OUTDIR%\%PROJECT%_debug.pdb
echo.
goto :done

REM ----------------------------------------------------------------
REM  Minimal build (CLI infrastructure only, no modules)
REM ----------------------------------------------------------------
:build_minimal
call :check_cl
if %ERRORLEVEL% neq 0 exit /b 1

echo.
echo ============================================================
echo  Building %PROJECT% v%VERSION% [Minimal]
echo  CLI infrastructure only (stub commands)
echo ============================================================
echo.

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo [*] Compiling core files only...
cl %MINIMAL_FLAGS% ^
   /Fe:"%OUTDIR%\%PROJECT%_minimal.exe" ^
   /Fo:"%OUTDIR%\\" ^
   %CORE_SOURCES% ^
   /link %CORE_LIBS%

if %ERRORLEVEL% neq 0 (
    echo.
    echo [-] Minimal build FAILED.
    exit /b 1
)

echo.
echo [+] Minimal build successful.
echo     Output: %OUTDIR%\%PROJECT%_minimal.exe
echo.
echo     This build contains CLI infrastructure and system info
echo     queries. Module commands display skeleton placeholders.
echo     Use "build.bat release" for the full build.
echo.
goto :done

REM ----------------------------------------------------------------
REM  Build all targets
REM ----------------------------------------------------------------
:build_all
call :build_release
if %ERRORLEVEL% neq 0 exit /b 1
call :build_debug
if %ERRORLEVEL% neq 0 exit /b 1
call :build_minimal
if %ERRORLEVEL% neq 0 exit /b 1
echo.
echo [+] All builds completed successfully.
echo     %OUTDIR%\%PROJECT%.exe          (release)
echo     %OUTDIR%\%PROJECT%_debug.exe    (debug)
echo     %OUTDIR%\%PROJECT%_minimal.exe  (minimal)
echo.
goto :done

REM ----------------------------------------------------------------
REM  Usage
REM ----------------------------------------------------------------
:usage
echo.
echo Usage: build.bat [target]
echo.
echo Targets:
echo   release   Build full release with all modules (default)
echo   debug     Build full debug with symbols and runtime checks
echo   minimal   Build CLI infrastructure only (no assessment modules)
echo   all       Build release, debug, and minimal
echo   clean     Remove build artifacts
echo   help      Show this message
echo.
echo Source files (13 total):
echo   Core:    main.c output.c sysinfo.c
echo   Round 1: vbs_state.c credguard.c blocklist.c hypercall.c
echo   Round 2: enclave.c downgrade.c dataonly.c securekernel.c
echo            trustlet.c assess.c
echo.
echo Libraries:
echo   Core:    kernel32.lib advapi32.lib
echo   Crypto:  bcrypt.lib crypt32.lib
echo   NT:      ntdll.lib
echo   Device:  setupapi.lib
echo   WMI:     wbemuuid.lib ole32.lib oleaut32.lib
echo.
echo Quick compile (minimal, no build script):
echo   cl /W4 /O2 /Fe:VTLZero.exe src\main.c src\output.c src\sysinfo.c ^
echo      /link advapi32.lib
echo.
echo Quick compile (full):
echo   cl /W4 /O2 /DVTLZERO_FULL_BUILD /Fe:VTLZero.exe ^
echo      src\main.c src\output.c src\sysinfo.c ^
echo      src\vbs_state.c src\credguard.c src\blocklist.c src\hypercall.c ^
echo      src\enclave.c src\downgrade.c src\dataonly.c ^
echo      src\securekernel.c src\trustlet.c src\assess.c ^
echo      /link advapi32.lib bcrypt.lib crypt32.lib ntdll.lib ^
echo            setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib
echo.
goto :done

:done
endlocal
