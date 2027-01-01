#!/usr/bin/env bash
# Все проверки проекта одним скриптом: то же, что запускает GitHub Actions (.github/workflows/ci.yml), можно гонять локально.
#   tools/ci.sh                   все проверки и пробная сборка deb
#   tools/ci.sh --no-build        без сборки deb
#   tools/ci.sh --base <ref>      с чем сравнивать (новые строки перевода, версия CHANGELOG); по умолчанию I18N_BASE, origin/main, HEAD~1
#   tools/ci.sh --only <шаг>      один шаг: python | js | i18n | tests | changelog | deb
# Код выхода 0, если все выбранные шаги прошли.
set -u
cd "$(dirname "$0")/.."

BUILD=1; ONLY=""; BASE="${I18N_BASE:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) BUILD=0 ;;
    --base) BASE="${2:-}"; shift ;;
    --only) ONLY="${2:-}"; shift ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Неизвестный параметр: $1 (см. --help)" >&2; exit 2 ;;
  esac
  shift
done
export I18N_BASE="$BASE"

if [ -n "${GITHUB_ACTIONS:-}" ]; then ERR="::error::"; WARN="::warning::"; else ERR="ОШИБКА: "; WARN="ВНИМАНИЕ: "; fi
if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; N=$'\e[0m'; else G=""; R=""; Y=""; N=""; fi
FAILED=(); SKIPPED=()

# step <имя> <заголовок> <функция>: запускает шаг, запоминает результат
step() {
  local id="$1" title="$2" fn="$3"
  if [ -n "$ONLY" ] && [ "$ONLY" != "$id" ]; then return; fi
  echo; echo "=== $title"
  "$fn"; local rc=$?
  if [ $rc -eq 0 ]; then echo "${G}ok${N}  $title"
  elif [ $rc -eq 10 ]; then echo "${Y}пропущено${N}  $title"; SKIPPED+=("$title")
  else echo "${R}FAIL${N}  $title"; FAILED+=("$title"); fi
}
need() { command -v "$1" >/dev/null 2>&1 || { echo "${ERR}не найден «$1»: $2"; return 1; }; }
top() { sed -n 's/^## \([0-9][0-9.]*\)$/\1/p' "$1" | head -n1; }

s_python() {
  need python3 "нужен Python 3" || return 1
  python3 -I -c "import ast;ast.parse(open('app.py',encoding='utf-8').read(), feature_version=(3, 7))" \
    && echo "app.py разбирается как Python 3.7 (минимальная версия из deb/control)"
}
s_js()    { need node "нужен для проверки JavaScript (apt install nodejs)" || return 1; python3 tools/check_js.py; }
s_i18n()  { python3 tools/check_i18n.py; }
s_tests() { python3 tools/test_ssh_killswitch.py; }

s_changelog() {
  local ru en old
  ru="$(top CHANGELOG.md)"; en="$(top CHANGELOG.en.md)"
  [ -n "$ru" ] || { echo "${ERR}в CHANGELOG.md нет раздела «## X.Y.Z»: по нему release.yml берёт версию"; return 1; }
  [ "$ru" = "$en" ] || { echo "${ERR}версии в CHANGELOG.md ($ru) и CHANGELOG.en.md ($en) не совпадают"; return 1; }
  echo "Версия для релиза: $ru"
  if [ -n "$BASE" ] && git rev-parse -q --verify "$BASE^{commit}" >/dev/null 2>&1; then
    old="$(git show "$BASE:CHANGELOG.md" 2>/dev/null | sed -n 's/^## \([0-9][0-9.]*\)$/\1/p' | head -n1)"
    if [ "$old" = "$ru" ] && ! git diff --quiet "$BASE" -- app.py index.html; then
      echo "${WARN}код изменён, а версия осталась $ru: релиз после слияния не будет создан"
    fi
  fi
}

s_deb() {
  [ "$BUILD" = 1 ] || { echo "пропущено (--no-build)"; return 10; }
  need dpkg-deb "нужен пакет dpkg (на Debian/Ubuntu есть по умолчанию)" || return 1
  local ver; ver="$(top CHANGELOG.md)"
  ./build-deb.sh "$ver" || return 1
  dpkg-deb --info "singbox-panel_${ver}_all.deb" | sed -n '1,8p'
}

step python    "Синтаксис Python (3.7)"                         s_python
step js        "Синтаксис JavaScript"                           s_js
step i18n      "Английский перевод новых строк"                 s_i18n
step tests     "Автотесты SSH-туннелей, kill switch и TUN"      s_tests
step changelog "CHANGELOG и версия релиза"                      s_changelog
step deb       "Пробная сборка deb"                             s_deb

echo; echo "=================== итог"
[ ${#SKIPPED[@]} -eq 0 ] || echo "${Y}пропущено:${N} ${SKIPPED[*]}"
if [ ${#FAILED[@]} -eq 0 ]; then echo "${G}Все проверки пройдены${N}"; exit 0; fi
echo "${R}Не прошло:${N}"; printf '  - %s\n' "${FAILED[@]}"; exit 1
