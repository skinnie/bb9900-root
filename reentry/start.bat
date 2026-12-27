@echo off
rem Windows launcher: double-click to open the BB 9900 Reentry GUI.
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
  start "" pythonw gui.py
  goto :eof
)
where pyw >nul 2>nul
if %errorlevel%==0 (
  start "" pyw -3 gui.py
  goto :eof
)
python gui.py
