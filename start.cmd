@echo off
rem Start Dark Watch and open it in the browser. Needs Docker Desktop and Git.
rem   start.cmd            start
rem   start.cmd -Rebuild   build again, for example after you changed the code
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1" %*
if errorlevel 1 pause
