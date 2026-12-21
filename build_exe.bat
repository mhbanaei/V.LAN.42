@echo off
REM Builds ONE file (dist\VLan.exe) that your friends can run - no Python needed.
REM wintun.dll, VLan.ico and VLan_logo.png get bundled inside the exe.
pip install pyinstaller customtkinter cryptography paho-mqtt miniupnpc qrcode[pil] pillow
if not exist wintun.dll (
    echo WARNING: wintun.dll not found next to this script!
)
python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin --noupx ^
  --collect-all customtkinter --collect-all cryptography --collect-all PIL --collect-all paho ^
  --hidden-import tkinter.filedialog --hidden-import tkinter.simpledialog --hidden-import tkinter.messagebox ^
  --icon VLan.ico --add-data "VLan.ico;." --add-data "VLan_logo.png;." --add-binary "wintun.dll;." ^
  --name VLan vlan42_app.py
echo.
echo Done: dist\VLan.exe  (send only this file to your friends)
pause
