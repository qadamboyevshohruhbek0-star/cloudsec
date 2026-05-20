@echo off
chcp 65001 >nul
echo ================================================
echo   SecureCloud v9.0 — BMI Loyihasi
echo   AES-256-CBC + PBKDF2-HMAC-SHA256 + JWT
echo ================================================
echo.

:: Python tekshirish
python --version >nul 2>&1
if errorlevel 1 (
    echo [XATO] Python topilmadi! python.org dan yuklab oling.
    pause
    exit /b 1
)

:: Virtual muhit yaratish
if not exist "venv" (
    echo [1/3] Virtual muhit yaratilmoqda...
    python -m venv venv
)

:: Aktivatsiya
call venv\Scripts\activate.bat

:: Paketlar
echo [2/3] Kutubxonalar o'rnatilmoqda...
pip install -r requirements.txt -q

:: Ishga tushirish
echo [3/3] Server ishga tushirilmoqda...
echo.
echo   http://localhost:5000 — brauzerda oching
echo.
python server.py
pause
