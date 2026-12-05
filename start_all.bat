@echo off
title SecureCode AI Launcher
echo ===================================================
echo   Starting SecureCode AI (Backend + Frontend)
echo ===================================================

echo [1/2] Launching Django Backend on http://127.0.0.1:8000 ...
start "SecureCode AI - Backend" cmd /k "cd /d "%~dp0backend" && "..\.venv\Scripts\python.exe" manage.py runserver 127.0.0.1:8000"

echo [2/2] Launching Vite Frontend on http://localhost:3000 ...
start "SecureCode AI - Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"

timeout /t 3 /nobreak >nul
echo Opening browser at http://localhost:3000 ...
start http://localhost:3000

echo.
echo Both servers have been launched in separate terminal windows.
echo Frontend: http://localhost:3000
echo Backend:  http://127.0.0.1:8000
