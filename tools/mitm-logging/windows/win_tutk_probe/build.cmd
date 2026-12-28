@echo off
rem Builds win_tutk_probe.exe (MSVC, /MD) against the genuine Windows BambuSource.dll.
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++17 /EHsc /O2 /MD /utf-8 /W3 /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /FIwin_compat.hpp /I..\win_runner\compat main.cpp /Fe:win_tutk_probe.exe /link ws2_32.lib
exit /b %errorlevel%
