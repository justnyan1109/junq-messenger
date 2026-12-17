@echo off
setlocal
set "ROOT=%~dp0.."
if not defined JUNQ_WEB_DATA set "JUNQ_WEB_DATA=%ROOT%\web-state.json"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 "%ROOT%\tools\junq_web.py" --data "%JUNQ_WEB_DATA%" %*
) else (
  python "%ROOT%\tools\junq_web.py" --data "%JUNQ_WEB_DATA%" %*
)
