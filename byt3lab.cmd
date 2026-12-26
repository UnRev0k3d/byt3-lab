@echo off
setlocal
python "%~dp0byt3lab.py" %*
exit /b %ERRORLEVEL%
