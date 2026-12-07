@echo off
REM ================================================================
REM  build.bat - VTLZero Build Script (MSVC)
REM
REM  VTLZero - Windows VBS Security Assessment Framework
REM
REM  Prerequisites:
REM    - Visual Studio 2019+ or Build Tools with C/C++ workload
REM    - Windows 10/11 SDK
REM    - Run from any command prompt (auto-detects toolchain)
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
set "VERSION=3.0.0"
set "OUTDIR=build"
set "SRCDIR=src"

REM Core source files (always compiled)
set "CORE_SOURCES=%SRCDIR%\main.c %SRCDIR%\output.c %SRCDIR%\sysinfo.c"

REM Module source files (compiled in full build)
set "MODULE_SOURCES=%SRCDIR%\vbs_state.c %SRCDIR%\credguard.c %SRCDIR%\blocklist.c %SRCDIR%\hypercall.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\enclave.c %SRCDIR%\downgrade.c %SRCDIR%\dataonly.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\securekernel.c %SRCDIR%\trustlet.c %SRCDIR%\assess.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\sscn_auditor.c %SRCDIR%\enclave_auditor.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\clfs_parser.c %SRCDIR%\clfs_auditor.c"
set "MODULE_SOURCES=%MODULE_SOURCES% %SRCDIR%\clfs_fuzz.c %SRCDIR%\patchdiff.c"

REM Full set
set "ALL_SOURCES=%CORE_SOURCES% %MODULE_SOURCES%"

REM Libraries
set "CORE_LIBS=kernel32.lib advapi32.lib"
set "MODULE_LIBS=bcrypt.lib crypt32.lib ntdll.lib setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib version.lib psapi.lib shell32.lib shlwapi.lib"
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
if /i "%TARGET%"=="release" goto :pre_build
if /i "%TARGET%"=="debug"   goto :pre_build
if /i "%TARGET%"=="minimal" goto :pre_build
if /i "%TARGET%"=="all"     goto :pre_build
if /i "%TARGET%"=="help"    goto :usage

echo Error: unknown target "%TARGET%"
goto :usage

REM ----------------------------------------------------------------
REM  Auto-detect MSVC and Windows SDK
REM ----------------------------------------------------------------
:pre_build
call :setup_environment
if %ERRORLEVEL% neq 0 exit /b 1

if /i "%TARGET%"=="release" goto :build_release
if /i "%TARGET%"=="debug"   goto :build_debug
if /i "%TARGET%"=="minimal" goto :build_minimal
if /i "%TARGET%"=="all"     goto :build_all
goto :usage

:setup_environment
REM Check if cl.exe is already on PATH (running from Developer Command Prompt)
where cl.exe >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [*] cl.exe found on PATH.
    goto :check_sdk
)

echo [*] cl.exe not found, searching for Visual Studio...

REM Try to find vcvarsall.bat automatically
set "VCVARS_FOUND=0"

REM VS 2026 (v18)
if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2026 Community
    call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2026 Professional
    call "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2026 Enterprise
    call "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)

REM VS 2022 (v17)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2022 Community
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2022 Professional
    call "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2022 Enterprise
    call "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)

REM VS 2019
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Visual Studio 2019 Community
    call "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)

REM Build Tools (standalone)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Build Tools 2022
    call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)
if "!VCVARS_FOUND!"=="0" if exist "C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" (
    echo [*] Found Build Tools 2026
    call "C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>nul
    set "VCVARS_FOUND=1"
)

if "!VCVARS_FOUND!"=="0" (
    echo.
    echo [-] Error: Could not find Visual Studio or Build Tools.
    echo     Install Visual Studio 2019+ with "Desktop development with C++"
    echo     or run this script from a Developer Command Prompt.
    exit /b 1
)

where cl.exe >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [-] Error: cl.exe still not found after running vcvarsall.bat
    exit /b 1
)

:check_sdk
REM ----------------------------------------------------------------
REM  Verify Windows SDK is actually usable
REM
REM  VS 2026 (v18) has a known issue where vcvarsall.bat adds
REM  Windows SDK paths to INCLUDE even when the SDK files are NOT
REM  installed on disk. We verify windows.h actually exists.
REM ----------------------------------------------------------------

REM Try to compile a trivial test to see if windows.h is reachable
echo #include ^<windows.h^> > "%TEMP%\vtlzero_sdk_test.c"
echo int main(void){return 0;} >> "%TEMP%\vtlzero_sdk_test.c"
cl /nologo /c /Fo:"%TEMP%\vtlzero_sdk_test.obj" "%TEMP%\vtlzero_sdk_test.c" >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [+] Windows SDK verified: windows.h compiles OK.
    del /q "%TEMP%\vtlzero_sdk_test.c" 2>nul
    del /q "%TEMP%\vtlzero_sdk_test.obj" 2>nul
    exit /b 0
)
del /q "%TEMP%\vtlzero_sdk_test.c" 2>nul
del /q "%TEMP%\vtlzero_sdk_test.obj" 2>nul

echo [!] windows.h not found or not compilable, auto-detecting SDK...

REM Find Windows SDK installation
set "WINSDK_ROOT="
set "WINSDK_VER="

REM Check standard SDK locations
if exist "C:\Program Files (x86)\Windows Kits\10\Include" (
    set "WINSDK_ROOT=C:\Program Files (x86)\Windows Kits\10"
) else if exist "C:\Program Files\Windows Kits\10\Include" (
    set "WINSDK_ROOT=C:\Program Files\Windows Kits\10"
)

if "!WINSDK_ROOT!"=="" (
    echo.
    echo [-] Error: Windows SDK not found.
    echo     Install Windows 10/11 SDK from Visual Studio Installer
    echo     ^(Individual Components ^> SDKs, libraries, and frameworks^)
    echo.
    echo     Or download directly from:
    echo     https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/
    echo.
    exit /b 1
)

REM Find the latest SDK version
for /f "tokens=*" %%d in ('dir /b /ad /o-n "!WINSDK_ROOT!\Include" 2^>nul') do (
    if exist "!WINSDK_ROOT!\Include\%%d\um\windows.h" (
        set "WINSDK_VER=%%d"
        goto :sdk_found
    )
)

REM If no version folder has windows.h, SDK is incomplete
echo.
echo [-] Error: Windows SDK headers not found on disk.
echo     The SDK may be registered but not fully installed.
echo.
echo     Fix: Open Visual Studio Installer ^> Modify ^> Individual Components
echo     1. UNCHECK "Windows 11 SDK" and click Modify
echo     2. After it finishes, CHECK it again and click Modify
echo     3. This forces a reinstall of the SDK files.
echo.
echo     SDK root found at: !WINSDK_ROOT!
echo     But no Include\{version}\um\windows.h was found.
echo.
exit /b 1

:sdk_found
echo [+] Found Windows SDK !WINSDK_VER! at !WINSDK_ROOT!

REM Add SDK include paths
set "INCLUDE=!INCLUDE!;!WINSDK_ROOT!\Include\!WINSDK_VER!\ucrt"
set "INCLUDE=!INCLUDE!;!WINSDK_ROOT!\Include\!WINSDK_VER!\um"
set "INCLUDE=!INCLUDE!;!WINSDK_ROOT!\Include\!WINSDK_VER!\shared"
set "INCLUDE=!INCLUDE!;!WINSDK_ROOT!\Include\!WINSDK_VER!\winrt"
set "INCLUDE=!INCLUDE!;!WINSDK_ROOT!\Include\!WINSDK_VER!\cppwinrt"

REM Add SDK library paths
set "LIB=!LIB!;!WINSDK_ROOT!\Lib\!WINSDK_VER!\ucrt\x64"
set "LIB=!LIB!;!WINSDK_ROOT!\Lib\!WINSDK_VER!\um\x64"

echo [+] SDK include and library paths added to environment.

REM Final verification: try compiling with the new paths
echo #include ^<windows.h^> > "%TEMP%\vtlzero_sdk_test2.c"
echo int main(void){return 0;} >> "%TEMP%\vtlzero_sdk_test2.c"
cl /nologo /c /Fo:"%TEMP%\vtlzero_sdk_test2.obj" "%TEMP%\vtlzero_sdk_test2.c" >nul 2>nul
if %ERRORLEVEL% neq 0 (
    del /q "%TEMP%\vtlzero_sdk_test2.c" 2>nul
    echo.
    echo [-] Error: windows.h still not compilable after adding SDK paths.
    echo     The SDK headers may be corrupted or incomplete.
    echo.
    echo     Fix: Open Visual Studio Installer ^> Modify ^> Individual Components
    echo     1. UNCHECK "Windows 11 SDK" and click Modify
    echo     2. After it finishes, CHECK it again and click Modify
    echo     3. This forces a reinstall of the SDK files.
    echo.
    exit /b 1
)
del /q "%TEMP%\vtlzero_sdk_test2.c" 2>nul
del /q "%TEMP%\vtlzero_sdk_test2.obj" 2>nul
echo [+] Verified: windows.h compiles with manually added SDK paths.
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
echo.
echo ============================================================
echo  Building %PROJECT% v%VERSION% [Release]
echo  Modules: enum, probe, hypercall, blocklist, credguard,
echo           enclave, downgrade, dataonly, securekernel,
echo           trustlet, assess, sscn_audit, enclave_audit,
echo           clfs_parser, clfs_auditor, patchdiff
echo  Source files: 19 (.c)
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
echo.
echo ============================================================
echo  Building %PROJECT% v%VERSION% [Debug]
echo  Modules: enum, probe, hypercall, blocklist, credguard,
echo           enclave, downgrade, dataonly, securekernel,
echo           trustlet, assess, sscn_audit, enclave_audit,
echo           clfs_parser, clfs_auditor, patchdiff
echo  Source files: 19 (.c)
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
echo Source files (19 total):
echo   Core:    main.c output.c sysinfo.c
echo   Round 1: vbs_state.c credguard.c blocklist.c hypercall.c
echo   Round 2: enclave.c downgrade.c dataonly.c securekernel.c
echo            trustlet.c assess.c
echo   Round 3: sscn_auditor.c enclave_auditor.c
echo   Round 4: clfs_parser.c clfs_auditor.c clfs_fuzz.c patchdiff.c
echo.
echo Libraries:
echo   Core:    kernel32.lib advapi32.lib
echo   Crypto:  bcrypt.lib crypt32.lib
echo   NT:      ntdll.lib
echo   Device:  setupapi.lib
echo   WMI:     wbemuuid.lib ole32.lib oleaut32.lib
echo   Shell:   shell32.lib shlwapi.lib
echo   Info:    version.lib psapi.lib
echo.
echo Environment:
echo   The build script auto-detects Visual Studio (2019/2022/2026)
echo   and Windows SDK. You can run it from any command prompt.
echo   If auto-detection fails, run from a Developer Command Prompt.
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
echo      src\sscn_auditor.c src\enclave_auditor.c ^
echo      src\clfs_parser.c src\clfs_auditor.c src\patchdiff.c ^
echo      /link advapi32.lib bcrypt.lib crypt32.lib ntdll.lib ^
echo            setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib ^
echo            version.lib psapi.lib shell32.lib shlwapi.lib
echo.
goto :done

:done
endlocal
