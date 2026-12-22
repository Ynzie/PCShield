@echo off
REM Builds dist\PCShield.exe - needs Rust (rustup.rs), which also offers to install Microsoft's C++ build tools.
setlocal
cd /d "%~dp0"

where cargo >nul 2>&1 || (
  echo Couldn't find Rust. Install it from https://rustup.rs, open a new window and run this again.
  goto :err
)

REM PC Shield keeps running in the tray, and a running copy locks dist\PCShield.exe
tasklist /fi "imagename eq PCShield.exe" 2>nul | find /i "PCShield.exe" >nul && (
  echo Closing the running PC Shield so the new build can replace it...
  taskkill /f /im PCShield.exe >nul 2>&1
  ping -n 3 127.0.0.1 >nul
)

cargo build --release --locked -p pcshield || goto :err
if not exist dist mkdir dist
copy /y target\release\PCShield.exe dist\PCShield.exe >nul || goto :err

echo.
echo Built: %~dp0dist\PCShield.exe
if not defined CI pause
exit /b 0

:err
echo Build failed - scroll up for the error.
if not defined CI pause
exit /b 1
