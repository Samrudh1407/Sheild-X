@echo off
title Sheild-X AI Platform Backend

cd /d "%~dp0"

echo ========================================================
echo  Starting Sheild-X AI Cybersecurity Platform...
echo  Local AI: Ollama / Qwen 2.5 3B (http://127.0.0.1:11434)
echo  Web Dashboard: http://127.0.0.1:5000
echo ========================================================
echo.

python app.py

pause
