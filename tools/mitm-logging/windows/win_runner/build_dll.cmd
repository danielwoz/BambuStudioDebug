@echo off
rem Builds BambuStudio.dll: the runner's bambustu_main entry, so the official
rem signed bambu-studio.exe launcher hosts it and the process image is signed.
setlocal
set SRCROOT=%~1
if "%SRCROOT%"=="" set SRCROOT=W:\w\s\BambuStudioDebug
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++17 /EHsc /O2 /MD /Zi /utf-8 /W3 /bigobj /LD ^
   /DABI_VERSION=0x020902 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /FIwin_compat.hpp /Icompat /Iinclude /I. /I"%SRCROOT%\src" ^
   main.cpp plugin_loader.cpp print_params_io.cpp ^
   /Fe:BambuStudio.dll /Fd:BambuStudio_runner.pdb /link /DEBUG ws2_32.lib advapi32.lib
exit /b %errorlevel%
