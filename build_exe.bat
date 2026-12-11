@echo off
setlocal
cd /d "%~dp0"
REM Builds ONE file (dist\V.Lan.42.exe) that your friends can run - no Python needed.
REM Keep these next to this script: vplan42.py vlan42_server.py vlan42_host.py
REM and, if you have it, wintun.dll. There is no VPS: a player hosts the network.
REM
REM MODE: --onefile = a single exe (easy to send).
REM       --onedir  = a folder (starts faster, fewer antivirus false alarms).
set MODE=--onefile

echo Installing required packages...
pip install -q --upgrade pyinstaller customtkinter cryptography pillow
if errorlevel 1 (
    echo.
    echo ERROR: required packages could not be installed. Check your internet connection and run this again.
    pause
    exit /b 1
)
echo Installing optional packages (each one is skipped if it fails)...
pip install -q "qrcode[pil]" || echo   qrcode not installed - the QR button is disabled.

set ICON=
set DATA=
if exist V.Lan.42.ico (
    set ICON=--icon V.Lan.42.ico
    set DATA=--add-data "V.Lan.42.ico;."
    echo V.Lan.42.ico found - it becomes the exe icon and the app logo.
) else (
    echo WARNING: V.Lan.42.ico not found next to this script - a built-in icon is used instead.
    python vplan42.py --make-icon V.Lan.42.ico >nul 2>&1
    if exist V.Lan.42.ico set ICON=--icon V.Lan.42.ico
)

set EXTRA=
if exist text.mp3 (
    set DATA=%DATA% --add-data "text.mp3;."
    echo text.mp3 found - it becomes the sound a friend's message makes.
) else (
    echo NOTE: no text.mp3 here - the app will use the Windows ding for messages too.
)
if exist wintun.dll (
    set EXTRA=--add-binary "wintun.dll;."
    echo wintun.dll found - it will be bundled into the exe.
) else (
    echo WARNING: wintun.dll not found - run the app once first so it can find or download it!
)

REM No vlan42_servers.txt goes into the exe: the address of the PC that hosts is typed
REM on the login card, so the exe holds no address of anybody's server.
REM No --uac-admin either: a copy on a second drive or a network folder then opens
REM normally. Only the firewall rule for hosting needs Administrator, and host mode says
REM so in its log.
pyinstaller --noconfirm --clean %MODE% --windowed --noupx --collect-all customtkinter %ICON% %DATA% %EXTRA% --name V.Lan.42 vplan42.py
echo.
if "%MODE%"=="--onefile" (
    echo Done: dist\V.Lan.42.exe  ^(send only this file to your friends^)
) else (
    echo Done: dist\V.Lan.42\  ^(zip this folder and send it^)
)
echo The dist folder holds only the app - send that one file.
pause
