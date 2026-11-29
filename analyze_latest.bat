@echo off
chcp 65001 >nul 2>&1
cd /d "%~dp0"

set "ZIP=%~1"
if not "%ZIP%"=="" goto run

set "REPORTS=%APPDATA%\Ableton\Live Reports"
for /f "delims=" %%i in ('dir /b /o-n "%REPORTS%\Ableton Crash Report *.zip" 2^>nul') do (
    set "ZIP=%REPORTS%\%%i"
    goto run
)

echo 未找到崩溃报告 ZIP：%REPORTS%
pause
exit /b 1

:run
echo 分析：%ZIP%
python main.py "%ZIP%"
pause
