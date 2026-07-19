@echo off
echo Building BKH Dropper UI Executable...
pip install pyinstaller pymem
pyinstaller --noconfirm --onefile --windowed --name "BKHDropper" "bkh_dropper_ui.py"
echo Build complete! Executable is in the "dist" folder.
pause
