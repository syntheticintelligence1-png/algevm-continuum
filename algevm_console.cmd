@echo off
chcp 65001 >nul
set PYTHONPATH=C:\Users\omara\.gemini\antigravity\scratch\algevm;C:\Users\omara\.gemini\antigravity\scratch\continuum-v6
where wt >nul 2>&1
if %ERRORLEVEL%==0 (
    wt -w new --title "ALGEVM // CONTINUUM V9 COMMAND DECK" cmd /k "chcp 65001 >nul && set PYTHONPATH=%PYTHONPATH% && python -m algevm tui %*"
) else (
    title ALGEVM // CONTINUUM V9 COMMAND DECK
    python -m algevm tui %*
)
