@echo off
rem Stop Dark Watch. Websites and scans are kept.
cd /d "%~dp0"
docker compose stop
