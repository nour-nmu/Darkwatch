@echo off
rem Scan from the command line, for example: scan.cmd shop.lab.local
cd /d "%~dp0"
docker compose exec app darkwatch scan %*
