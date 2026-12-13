@echo off
python -I -S -X utf8 "%~dp0..\guardrails\explain_cli.py" %*
