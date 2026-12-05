# SecureCode AI Launcher for PowerShell
Write-Host "===================================================" -ForegroundColor Cyan
Write-Host "  Starting SecureCode AI (Backend + Frontend)      " -ForegroundColor Green
Write-Host "===================================================" -ForegroundColor Cyan

$root = $PSScriptRoot

# 1. Start Backend in separate window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; ..\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000"

# 2. Start Frontend in separate window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"

# 3. Wait a moment and launch browser
Start-Sleep -Seconds 3
Start-Process "http://localhost:3000"

Write-Host "`nBoth servers have been started in separate windows!" -ForegroundColor Green
Write-Host "Frontend: http://localhost:3000" -ForegroundColor Cyan
Write-Host "Backend:  http://127.0.0.1:8000" -ForegroundColor Cyan
