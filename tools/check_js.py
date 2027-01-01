#!/usr/bin/env python3
"""Проверка синтаксиса JavaScript внутри index.html (нужен node). Запуск: python3 tools/check_js.py"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = __file__.rsplit("/tools/", 1)[0] if "/tools/" in __file__ else "."
html = open(f"{ROOT}/index.html", encoding="utf-8").read()
scripts = re.findall(r"<script(?![^>]*type=\"application/json\")[^>]*>(.*?)</script>", html, re.S)
bad = 0
for i, code in enumerate(scripts):
    if not code.strip():
        continue
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(code)
    r = subprocess.run(["node", "--check", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    if r.returncode != 0:
        bad += 1
        print(f"Ошибка в скрипте #{i}:\n{r.stderr}")
print(f"Скриптов проверено: {len(scripts)}, с ошибками: {bad}")
sys.exit(1 if bad else 0)
