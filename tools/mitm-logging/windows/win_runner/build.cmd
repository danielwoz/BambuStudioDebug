@echo off
rem Builds win_runner.exe with MSVC (/MD release CRT, matching the genuine plugin).
rem Usage: build.cmd <BambuStudioDebug source root>
setlocal
set SRCROOT=%~1
if "%SRCROOT%"=="" set SRCROOT=W:\w\s\BambuStudioDebug
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++17 /EHsc /O2 /MD /Zi /utf-8 /W3 /bigobj ^
   /DABI_VERSION=0x020902 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /FIwin_compat.hpp /Icompat /Iinclude /I. /I"%SRCROOT%\src" ^
   main.cpp plugin_loader.cpp print_params_io.cpp ^
   /Fe:win_runner.exe /Fd:win_runner.pdb /link /DEBUG ws2_32.lib advapi32.lib
exit /b %errorlevel%
