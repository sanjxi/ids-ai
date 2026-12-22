@echo off
setlocal
cd /d "%~dp0"
if not exist "backend\.venv\Scripts\python.exe" goto setup
if not exist "frontend\node_modules\vite\bin\vite.js" goto setup
cd backend
.venv\Scripts\python.exe run_local.py
if errorlevel 1 (
  pause
  exit /b 1
)
exit /b 0
:setup
echo Install the backend and frontend dependencies using README.md first.
pause
exit /b 1
