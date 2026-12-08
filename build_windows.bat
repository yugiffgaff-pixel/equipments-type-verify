@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    set "PY=py -3"
) else (
    set "PY=python"
)

echo Installing PyInstaller...
%PY% -m pip install --upgrade pyinstaller
if errorlevel 1 (
    echo Failed to install PyInstaller.
    exit /b 1
)

echo Building windowed program...
%PY% -m PyInstaller --noconfirm --clean --windowed --onefile --name LanDeviceProbe --add-data "lanprobe\data\manuf.gz;lanprobe\data" main.py
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)

echo.
echo Done: dist\LanDeviceProbe.exe
echo This exe has no console window. Run it by double-click.
endlocal
