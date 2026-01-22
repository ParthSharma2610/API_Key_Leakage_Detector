# APIScan

APIScan is a lightweight API key / secret leakage detector for repositories and folders.
It uses regex patterns + entropy + context heuristics to find likely secrets, and provides:
- CLI scanner
- Simple Tkinter GUI
- GitHub public-repo scanning (shallow clones)
- Pre-commit hook example and GitHub Actions workflow

## Quickstart

1. Create venv:
   ```bash
   python -m venv .venv
   # Linux/macOS
   source .venv/bin/activate
   # Windows PowerShell
   .\.venv\Scripts\Activate.ps1
# API_Key_Leakage_Detector
