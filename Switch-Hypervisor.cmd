@echo off
rem Double-click launcher for Switch-Hypervisor.ps1
rem Bypasses the execution policy for this run only; the script asks for admin rights itself.
rem Any arguments are passed through, e.g.:  Switch-Hypervisor.cmd -Mode Status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Switch-Hypervisor.ps1" %*
