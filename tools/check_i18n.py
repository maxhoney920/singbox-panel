#!/usr/bin/env python3
"""Проверка английского перевода интерфейса.

Берёт русские фрагменты из index.html (текст разметки, title/placeholder и строки в JS) и строки ответов сервера из app.py,
имитирует замену по словарю i18n-en и сообщает те, в которых после замены осталась кириллица.
Запуск: python3 tools/check_i18n.py [--all]. Без --all проверяются только фрагменты, которых нет в базовой версии (I18N_BASE, иначе origin/main, иначе HEAD~1).
Код выхода 1, если найдены непереведённые строки.
"""
import ast
import json
import os
import re
import subprocess
import sys

CYR = re.compile(r"[А-Яа-яЁё]")
ROOT = __file__.rsplit("/tools/", 1)[0] if "/tools/" in __file__ else "."


def read(path):
    with open(f"{ROOT}/{path}", encoding="utf-8") as f:
        return f.read()


def base(path):
    """Версия файла в origin/main (для режима «только новое»); пусто, если git недоступен."""
    for ref in (os.environ.get("I18N_BASE"), "origin/main", "HEAD~1"):
        if not ref:
            continue
        r = subprocess.run(["git", "-C", ROOT, "show", f"{ref}:{path}"], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
    return ""


def dictionary(html):
    m = re.search(r'<script id="i18n-en"[^>]*>(.*?)</script>', html, re.S)
    return json.loads(m.group(1))


def pieces_html(html):
    """Русские фрагменты из разметки и JS (куски между тегами, ${…} и кавычками)."""
    html = re.sub(r'<script id="i18n-en".*?</script>', "", html, flags=re.S)
    html = re.sub(r"<!--.*?-->", "", html, flags=re.S)
    html = re.sub(r"/\*.*?\*/", "", html, flags=re.S)
    html = re.sub(r"(?m)^\s*//.*$", "", html)
    html = re.sub(r"(?m)\s//\s.*$", "", html)
    out = []
    for chunk in re.split(r"<[^>]*>|\$\{[^}]*\}|`|\\n|\\'|[\"']\s*[+,;)]|[\"']\s+[?:]\s+[\"']|[+(,]\s*[\"']|[?:]\s+[\"']", html):
        for p in re.split(r"(?<=[.!?])\s+(?=[А-ЯA-Z«(])", chunk):
            p = p.strip(" \t\r\n'\"")
            if CYR.search(p):
                out.append(p)
    return list(dict.fromkeys(out))


def pieces_py(src):
    """Русские строки, которые уходят в интерфейс: константы и куски f-строк в app.py (без docstring и комментариев)."""
    tree = ast.parse(src)
    doc = set()
    for fn in ast.walk(tree):                      # справка и вывод консольной команды в интерфейс не попадают
        if isinstance(fn, ast.FunctionDef) and fn.name == "cli":
            doc.update(id(x) for x in ast.walk(fn))
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            b = n.body
            if b and isinstance(b[0], ast.Expr) and isinstance(getattr(b[0], "value", None), ast.Constant):
                doc.add(id(b[0].value))
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc and CYR.search(n.value):
            for p in n.value.split("\n"):
                if CYR.search(p):
                    out.append(p.strip())
    return list(dict.fromkeys(out))


def uncovered(pieces, rx):
    """Фрагмент считается переведённым, если словарь закрывает его целиком (пробелы по краям тоже считаются: рядом стоит подставляемое значение)."""
    return [p for p in pieces if all(CYR.search(rx.sub("", v)) for v in (p, p + " ", " " + p, " " + p + " "))]


def main():
    show_all = "--all" in sys.argv
    html, py = read("index.html"), read("app.py")
    d = dictionary(html)
    rx = re.compile("|".join(re.escape(k) for k in sorted(d, key=len, reverse=True)))
    ph, pp = pieces_html(html), pieces_py(py)
    if not show_all:
        bh, bp = base("index.html"), base("app.py")
        if not bh and not bp:
            print("ВНИМАНИЕ: базовая версия не найдена (нет git, I18N_BASE и origin/main), поэтому проверяется весь файл, "
                  "включая старые строки без перевода. Задайте базу: tools/ci.sh --base <ref>")
        if bh:
            old_html = set(pieces_html(bh))
            ph = [p for p in ph if p not in old_html]
        if bp:
            old_py = set(pieces_py(bp))
            pp = [p for p in pp if p not in old_py]
    bad = [("index.html", p) for p in uncovered(ph, rx)] + [("app.py", p) for p in uncovered(pp, rx)]
    for f, p in bad:
        print(f"нет перевода [{f}]: {p}")
    print(f"Проверено фрагментов: {len(ph) + len(pp)}, без перевода: {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
