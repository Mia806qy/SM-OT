@echo off
cd /d "%~dp0"
chcp 65001 >nul
ot.exe lan
if errorlevel 1 pause
