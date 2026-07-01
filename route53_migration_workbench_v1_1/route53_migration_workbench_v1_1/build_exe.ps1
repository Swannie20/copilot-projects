python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pyinstaller --noconfirm --onefile --windowed --name Route53MigrationWorkbench run_workbench.py
Write-Host "EXE created under dist\Route53MigrationWorkbench.exe"
