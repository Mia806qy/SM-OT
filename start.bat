@echo off
cd /d "%~dp0"
if not exist ot.exe (echo Build ot.exe first. & pause & exit /b 1)
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8711/"
ot.exe
if errorlevel 1 pause
