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
where python >nul 2>nul
if %errorlevel%==0 (
  python gui.py
  goto :eof
)
echo.
echo Python 3 was not found.
echo Install Python 3 from https://www.python.org/downloads/windows/
echo Tick "Add python.exe to PATH" and "tcl/tk and IDLE" during setup.
echo Git for Windows (includes OpenSSL): https://git-scm.com/download/win
echo Then run start.bat again.
echo.
pause
