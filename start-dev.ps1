Write-Host "Starting Email Threat Detection Backend (FastAPI :8000) and Frontend (Vite :5173)..." -ForegroundColor Cyan
$backendJob = Start-Process -FilePath "backend\.venv\Scripts\uvicorn.exe" -ArgumentList "app.main:app --reload --port 8000" -WorkingDirectory "backend" -PassThru
$frontendJob = Start-Process -FilePath "npm.cmd" -ArgumentList "run dev" -WorkingDirectory "frontend" -PassThru
Write-Host "Backend PID: $($backendJob.Id) | Frontend PID: $($frontendJob.Id)" -ForegroundColor Green
Write-Host "Open http://localhost:5173 in your browser. Press Ctrl+C or close windows to stop." -ForegroundColor Yellow
