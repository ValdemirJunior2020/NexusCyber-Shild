@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>&1 || goto :node
node -e "process.exit(Number(process.versions.node.split('.')[0]) >= 24 ? 0 : 1)" || goto :node
if not exist .env copy .env.example .env >nul
if not exist node_modules\eslint\package.json (
  call npm ci
  if errorlevel 1 goto :failed
)
if not exist node_modules\.bin\vite.cmd (
  call npm ci
  if errorlevel 1 goto :failed
)
call npm run build
if errorlevel 1 goto :failed
echo Open the local address printed below. Keep this window open.
call npm start
if errorlevel 1 goto :failed
exit /b 0
:node
echo Install Node.js 24 LTS or newer and run this file again.
:failed
pause
exit /b 1
