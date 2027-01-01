#!/usr/bin/env python3
"""
singbox-panel — мини веб-панель для sing-box (клиент + TUN) на headless Debian.

Возможности:
  * вход по системным логину/паролю (PAM)
  * статус службы, аптайм, трафик TUN-интерфейса (график), логи
  * start / stop / restart / reload службы
  * редактор конфига: проверка `sing-box check`, бэкапы, откат при неудачном запуске
  * визуальный редактор маршрутизации (route.rules / route.final)
  * импорт узлов из подписки (sing-box JSON, base64-список ссылок:
    vless / vmess / trojan / ss / hysteria2), автообновление

Настройка через переменные окружения (см. блок ниже).
Запускать от root (нужны systemctl и запись в конфиг).
"""
import base64
import concurrent.futures
import ctypes
import ctypes.util
import grp
import hashlib
import inspect
import ipaddress
import json
import os
import platform
import pwd
import random
import re
import secrets
import shlex
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ----------------------------------------------------------------- настройки
CONFIG = os.environ.get("SBP_CONFIG", "/etc/sing-box/config.json")
SERVICE = os.environ.get("SBP_SERVICE", "sing-box")
BINARY = os.environ.get("SBP_BINARY", "sing-box")
HOST = os.environ.get("SBP_HOST", "0.0.0.0")
PORT = int(os.environ.get("SBP_PORT", "8088"))
DATA = os.environ.get("SBP_DATA", "/var/lib/singbox-panel")
TUN = os.environ.get("SBP_TUN", "")  # имя интерфейса; пусто = авто
# отдельная служба singbox-panel (без pam_securetty из login); если файла нет — прежний «login»
PAM_SERVICE = os.environ.get("SBP_PAM_SERVICE") or ("singbox-panel" if os.path.isfile("/etc/pam.d/singbox-panel") else "login")
# кому можно входить: члены групп ИЛИ перечисленные пользователи. Пусто в обоих = любой
ALLOWED_GROUPS = [g for g in os.environ.get("SBP_GROUPS", "sudo").split(",") if g]
ALLOWED_USERS = [u for u in os.environ.get("SBP_USERS", "").split(",") if u]
SESSION_TTL = 12 * 3600
APP_VERSION = "dev"  # подставляется при сборке пакета
PREFIX = "sub-"  # префикс тегов узлов, пришедших из подписки
BACKUP_KEEP = 30
SYSTEMD_DIR = os.environ.get("SBP_SYSTEMD_DIR", "/etc/systemd/system")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_FILE = os.path.abspath(__file__)
try:
    APP_MTIME = os.path.getmtime(APP_FILE)
except OSError:
    APP_MTIME = 0
BACKUPS = os.path.join(DATA, "backups")
STATE_FILE = os.path.join(DATA, "state.json")
LOCK = threading.RLock()
SESSIONS = {}


# ------------------------------------------- мини-веб-сервер (только stdlib)
# Заменяет FastAPI+uvicorn: пакету не нужны зависимости из PyPI.
# Обработчики объявляются как раньше: @app.get/@app.post, параметры:
#   body: dict (JSON тела), request: Request, response: Response,
#   user: str = Depends(auth), прочие параметры — query-строка (int/str/bool).
class HTTPException(Exception):
    def __init__(self, status_code, detail=""):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class Depends:
    def __init__(self, fn):
        self.fn = fn


class HTMLResponse(str):
    """Маркер: вернуть строку как text/html."""


class Request:
    def __init__(self, method, path, query, headers, body):
        self.method, self.path, self.query, self.headers, self._body = method, path, query, headers, body
        self.cookies = {}
        c = SimpleCookie()
        try:
            c.load(headers.get("Cookie", ""))
            self.cookies = {k: m.value for k, m in c.items()}
        except Exception:
            pass

    def json(self):
        if not self._body.strip():
            return {}
        try:
            v = json.loads(self._body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(422, "Тело запроса — не JSON")
        if not isinstance(v, dict):
            raise HTTPException(422, "Ожидался JSON-объект")
        return v


class Response:
    def __init__(self):
        self.set_cookies = []

    def set_cookie(self, key, value, httponly=False, samesite=None, max_age=None, path="/"):
        c = f"{key}={value}; Path={path}"
        if max_age is not None:
            c += f"; Max-Age={int(max_age)}"
        if httponly:
            c += "; HttpOnly"
        if samesite:
            c += f"; SameSite={samesite.capitalize()}"
        self.set_cookies.append(c)

    def delete_cookie(self, key, path="/"):
        self.set_cookies.append(f"{key}=; Path={path}; Max-Age=0")


class MiniApp:
    def __init__(self):
        self.routes = {}
        self.startup_hooks = []

    def _route(self, method, path):
        def deco(fn):
            self.routes[(method, path)] = (fn, inspect.signature(fn))
            return fn
        return deco

    def get(self, path, response_class=None):
        return self._route("GET", path)

    def post(self, path, response_class=None):
        return self._route("POST", path)

    def on_event(self, name):
        def deco(fn):
            if name == "startup":
                self.startup_hooks.append(fn)
            return fn
        return deco

    def _resolve(self, fn, sig, req, resp):
        kw = {}
        for name, p in sig.parameters.items():
            d, ann = p.default, p.annotation
            if isinstance(d, Depends):
                kw[name] = self._resolve(d.fn, inspect.signature(d.fn), req, resp)
            elif ann is Request:
                kw[name] = req
            elif ann is Response:
                kw[name] = resp
            elif ann is dict:
                kw[name] = req.json()
            else:
                raw = req.query.get(name)
                if raw is None:
                    if d is inspect.Parameter.empty:
                        raise HTTPException(422, f"Не задан параметр {name}")
                    kw[name] = d
                else:
                    try:
                        kw[name] = (raw.lower() in ("1", "true", "yes", "on")) if ann is bool \
                            else int(raw) if ann is int else raw
                    except ValueError:
                        raise HTTPException(422, f"Параметр {name} задан неверно")
        return fn(**kw)

    def dispatch(self, method, raw_path, headers, body):
        """-> (status, content_type, bytes, [set-cookie])"""
        u = urllib.parse.urlsplit(raw_path)
        query = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
        resp = Response()
        try:
            route = self.routes.get((method, u.path))
            if route is None:
                if any(p == u.path for (_m, p) in self.routes):
                    raise HTTPException(405, "Метод не поддерживается")
                raise HTTPException(404, f"Не найдено: {method} {u.path}")
            fn, sig = route
            out = self._resolve(fn, sig, Request(method, u.path, query, headers, body), resp)
            if isinstance(out, HTMLResponse) or (isinstance(out, str) and u.path == "/"):
                return 200, "text/html; charset=utf-8", out.encode("utf-8"), resp.set_cookies
            return 200, "application/json; charset=utf-8", json.dumps(out, ensure_ascii=False).encode("utf-8"), resp.set_cookies
        except HTTPException as e:
            return e.status_code, "application/json; charset=utf-8", \
                json.dumps({"detail": e.detail}, ensure_ascii=False).encode("utf-8"), resp.set_cookies
        except Exception as e:
            traceback.print_exc()
            return 500, "application/json; charset=utf-8", \
                json.dumps({"detail": f"Внутренняя ошибка: {e}"}, ensure_ascii=False).encode("utf-8"), []

    def make_server(self, host, port):
        app_ = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 120
            server_version = "singbox-panel"

            def log_message(self, *a):
                pass

            def _handle(self):
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = 0
                if n > 32 * 1024 * 1024:
                    self.send_error(413)
                    self.close_connection = True
                    return
                body = self.rfile.read(n) if n else b""
                st, ct, data, cookies = app_.dispatch(self.command, self.path, self.headers, body)
                try:
                    self.send_response(st)
                    self.send_header("Content-Type", ct)
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Panel-Version", APP_VERSION)
                    for c in cookies:
                        self.send_header("Set-Cookie", c)
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):   # браузер закрыл соединение (перезагрузка страницы)
                    self.close_connection = True

            do_GET = do_POST = do_HEAD = _handle

        class S(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 64

        return S((host, port), H)

    def run(self, host, port):
        for hook in self.startup_hooks:
            hook()
        srv = self.make_server(host, port)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()


app = MiniApp()


# ------------------------------------------------------------------- утилиты
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(cmd, timeout=30, cwd=None):
    if len(cmd) >= 3 and cmd[0] == "systemctl" and cmd[1] in ("start", "restart", "reload-or-restart", "try-restart") and cmd[2] == SERVICE:
        try:
            fb_release()                      # прямой режим держит прокси-порты sing-box — освободить до запуска
        except NameError:
            pass
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return p.returncode, ANSI_RE.sub("", (p.stdout + p.stderr)).strip()      # без цветовых кодов (sing-box красит FATAL)
    except FileNotFoundError:
        return 127, f"{cmd[0]}: команда не найдена"
    except OSError as e:                      # например, Exec format error у бинарника не той архитектуры
        return 126, f"{cmd[0]}: {e}"
    except subprocess.TimeoutExpired:
        return 124, "таймаут выполнения команды"


SUB_DEFAULTS = {"id": "", "name": "", "url": "", "groups": ["proxy"], "interval_h": 0, "prefix": "", "ua": "", "adopt": False,
                "last_attempt": 0, "last_update": 0, "last_count": 0, "last_error": "",
                "kind": "url", "links": "", "info": None}       # kind=links — ключи, вставленные вручную (vless:// и др.)
LEGACY_SUB_KEYS = ("url", "groups", "interval_h", "last_attempt", "last_update", "last_count", "last_error")


def load_state():
    st = {"subs": []}
    try:
        with open(STATE_FILE) as f:
            st.update(json.load(f))
    except (OSError, ValueError):
        pass
    legacy = {k: st.pop(k) for k in LEGACY_SUB_KEYS if k in st}       # прежний формат: одна подписка
    if legacy.get("url") and not st["subs"]:
        st["subs"].append({**SUB_DEFAULTS, "id": "main", "name": "Основная", "prefix": PREFIX, **legacy})
    st["subs"] = [{**SUB_DEFAULTS, **x} for x in st["subs"]]
    return st


def save_state(st):
    os.makedirs(DATA, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


# ---------------------------------------------------------------- авторизация
class _PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class _PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_void_p), ("resp_retcode", ctypes.c_int)]


_CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(_PamMessage)),
                         ctypes.POINTER(ctypes.POINTER(_PamResponse)), ctypes.c_void_p)


class _PamConv(ctypes.Structure):
    _fields_ = [("conv", _CONV), ("appdata_ptr", ctypes.c_void_p)]


_pam_libs = {}


def _pam_load():
    if not _pam_libs:
        pam = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so.0")
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")
        libc.calloc.restype = ctypes.c_void_p
        libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        libc.strdup.restype = ctypes.c_void_p
        libc.strdup.argtypes = [ctypes.c_char_p]
        pam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(_PamConv),
                                  ctypes.POINTER(ctypes.c_void_p)]
        pam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        pam.pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]
        pam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        _pam_libs.update(pam=pam, libc=libc)
    return _pam_libs["pam"], _pam_libs["libc"]


def pam_ok(user, password):
    """Проверка логина/пароля через libpam напрямую (без python-pam)."""
    try:
        pam, libc = _pam_load()
    except OSError:
        raise HTTPException(500, "Не найдена библиотека libpam (apt install libpam0g)")
    pw = password.encode("utf-8")

    def conv(n, msgs, resp, _data):
        arr = libc.calloc(n, ctypes.sizeof(_PamResponse))
        if not arr:
            return 5                                    # PAM_BUF_ERR
        ptr = ctypes.cast(arr, ctypes.POINTER(_PamResponse))
        for i in range(n):
            if msgs[i].contents.msg_style in (1, 2):    # PAM_PROMPT_ECHO_OFF / ON
                ptr[i].resp = libc.strdup(pw)
        resp[0] = ptr
        return 0

    cb = _CONV(conv)
    handle = ctypes.c_void_p()
    pc = _PamConv(cb, None)
    if pam.pam_start(PAM_SERVICE.encode(), user.encode("utf-8"), ctypes.byref(pc), ctypes.byref(handle)) != 0:
        return False
    try:
        rc = pam.pam_authenticate(handle, 0)
        if rc == 0:
            rc = pam.pam_acct_mgmt(handle, 0)
        return rc == 0
    finally:
        pam.pam_end(handle, 0)


def user_allowed(user):
    if user in ALLOWED_USERS:
        return True
    if not ALLOWED_GROUPS and not ALLOWED_USERS:
        return True
    try:
        if pwd.getpwnam(user).pw_uid == 0:     # root пускаем всегда: панель и так работает от root
            return True
    except KeyError:
        return False
    if not ALLOWED_GROUPS and not ALLOWED_USERS:
        return True
    try:
        pw = pwd.getpwnam(user)
        names = set()
        for gid in os.getgrouplist(user, pw.pw_gid):
            try:
                names.add(grp.getgrgid(gid).gr_name)
            except KeyError:
                pass
        return bool(names & set(ALLOWED_GROUPS))
    except KeyError:
        return False


def auth(request: Request):
    s = SESSIONS.get(request.cookies.get("sbp", ""))
    if not s or s[1] < time.time():
        raise HTTPException(401, "Требуется вход")
    return s[0]


@app.post("/api/login")
def login(body: dict, response: Response):
    user = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    if not user or not password or not pam_ok(user, password):
        time.sleep(1)
        print(f"login: отказ PAM для «{user}» (неверный пароль, заблокированная учётка или запрет в /etc/pam.d/{PAM_SERVICE})", file=sys.stderr, flush=True)
        raise HTTPException(401, "Неверный логин или пароль")
    if not user_allowed(user):
        time.sleep(1)
        print(f"login: пароль «{user}» верный, но вход не разрешён (SBP_GROUPS={ALLOWED_GROUPS}, SBP_USERS={ALLOWED_USERS})", file=sys.stderr, flush=True)
        raise HTTPException(403, f"Пароль верный, но пользователю «{user}» вход не разрешён. Разрешены группы: {', '.join(ALLOWED_GROUPS) or '—'}"
                                 f"{'; пользователи: ' + ', '.join(ALLOWED_USERS) if ALLOWED_USERS else ''} (настройка SBP_GROUPS / SBP_USERS в /etc/default/singbox-panel)")
    for k in [k for k, v in SESSIONS.items() if v[1] < time.time()]:
        SESSIONS.pop(k, None)
    tok = secrets.token_urlsafe(32)
    SESSIONS[tok] = (user, time.time() + SESSION_TTL)
    response.set_cookie("sbp", tok, httponly=True, samesite="strict", max_age=SESSION_TTL)
    return {"ok": True, "user": user}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    SESSIONS.pop(request.cookies.get("sbp", ""), None)
    response.delete_cookie("sbp")
    return {"ok": True}


@app.get("/api/me")
def me(user: str = Depends(auth)):
    lt = pu_fresh(_pu["latest"])
    return {"ok": True, "user": user, "version": APP_VERSION,
            "update": lt["version"] if lt and lt.get("newer") else ""}


# --------------------------------------------------------------------- статус
_version = {"v": None}


def sb_version():
    if not _version["v"]:
        rc, out = run([BINARY, "version"])
        _version["v"] = out.splitlines()[0] if rc == 0 and out else ""
    return _version["v"]


def parse_ver(s):
    """'sing-box version 1.12.4' -> (1, 12, 4); суффиксы alpha/rc отбрасываются."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def read_net():
    res = {}
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            name, rest = line.split(":", 1)
            v = rest.split()
            res[name.strip()] = (int(v[0]), int(v[8]))
    return res


def tun_name(net):
    if TUN:
        return TUN
    try:
        with open(CONFIG) as f:
            for ib in json.load(f).get("inbounds", []):
                if ib.get("type") == "tun" and ib.get("interface_name"):
                    return ib["interface_name"]
    except (OSError, ValueError):
        pass
    for n in net:
        if n.startswith(("tun", "sing")):
            return n
    return "tun0"


def has_tun():
    try:
        return any(ib.get("type") == "tun" for ib in _cfg_read().get("inbounds", []))
    except (OSError, ValueError, AttributeError):
        return True        # конфиг не прочитан — не делаем вид, что TUN отсутствует


PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"]


TUN_ADDR_CANDIDATES = ["198.18.0.1/30", "100.127.255.1/30", "172.31.255.1/30", "192.0.0.1/30"]
_tunc = {"t": 0.0, "v": None}


def local_v4_nets():
    """[(интерфейс, IPv4Interface)] всех адресов устройства (docker-мосты, wg, LAN)."""
    rc, out = run(["ip", "-4", "-o", "addr", "show"], timeout=5)
    res = []
    if rc != 0:
        return res
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4 and p[2] == "inet":
            try:
                res.append((p[1].split("@")[0], ipaddress.ip_interface(p[3])))
            except ValueError:
                pass
    return res


def _tun_v4(ib):
    """IPv4-адреса TUN-входа (address или inet4_address) как список IPv4Interface."""
    raw = ib.get("address", ib.get("inet4_address", []))
    out = []
    for a in ([raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []):
        try:
            x = ipaddress.ip_interface(str(a))
            if x.version == 4:
                out.append(x)
        except ValueError:
            pass
    return out


def tun_free_addr(nets=None):
    """Первый адрес /30 для TUN, не пересекающийся ни с одной сетью устройства."""
    nets = local_v4_nets() if nets is None else nets
    for c in TUN_ADDR_CANDIDATES:
        n = ipaddress.ip_interface(c).network
        if not any(n.overlaps(x.network) for _, x in nets):
            return c
    return None


def tun_conflict(cfg, nets=None):
    """Адрес TUN пересекается с сетью другого интерфейса (например, docker-мост 172.19.0.0/16) —
    тогда ответы контейнерам уходят в туннель. None, если конфликта нет."""
    nets = local_v4_nets() if nets is None else nets
    for ib in cfg.get("inbounds", []):
        if not isinstance(ib, dict) or ib.get("type") != "tun":
            continue
        own = ib.get("interface_name")
        for a in _tun_v4(ib):
            for name, x in nets:
                if name == own or name.startswith(("tun", "sing-tun")) and x.ip == a.ip and x.network == a.network:
                    continue
                if a.network.overlaps(x.network):
                    return {"addr": str(a), "iface": name, "with": str(x), "suggest": tun_free_addr(nets)}
    return None


def tun_conflict_cached():
    if time.time() - _tunc["t"] > 30:
        try:
            _tunc["v"] = tun_conflict(_cfg_read())
        except (OSError, ValueError, AttributeError):
            _tunc["v"] = None
        _tunc["t"] = time.time()
    return _tunc["v"]


@app.post("/api/tun")
def tun_toggle(body: dict, user: str = Depends(auth)):
    """Добавляет/убирает TUN-вход (по кнопке). Свои записи помечены тегом panel-tun."""
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        ibs = cfg.setdefault("inbounds", [])
        if body.get("action") == "fix_addr":
            c = tun_conflict(cfg)
            if not c:
                return {"ok": True, "message": "Адрес TUN не пересекается с другими сетями"}
            if not c["suggest"]:
                return {"ok": False, "error": "Не нашёл свободную подсеть для TUN — задайте адрес вручную в конфиге"}
            for ib in ibs:
                if ib.get("type") != "tun":
                    continue
                key = "address" if "address" in ib else "inet4_address"
                cur = ib.get(key)
                if isinstance(cur, list):
                    ib[key] = [c["suggest"] if (":" not in str(x)) else x for x in cur]
                else:
                    ib[key] = c["suggest"]
            _tunc["t"] = 0.0
            return apply_config(json.dumps(cfg), "apply")
        if not body.get("enable"):
            if (load_state().get("killswitch") or {}).get("enabled") and any(i.get("type") == "tun" for i in ibs):
                return {"ok": False, "error": "Включён kill switch: без TUN весь интернет будет заблокирован. Сначала выключите kill switch"}
            before = len(ibs)
            ibs[:] = [i for i in ibs if i.get("type") != "tun"]
            if len(ibs) == before:
                return {"ok": True, "message": "TUN в конфиге и так нет"}
            return apply_config(json.dumps(cfg), "apply")
        if any(i.get("type") == "tun" for i in ibs):
            return {"ok": True, "message": "TUN уже настроен"}
        ver = parse_ver(sb_version()) or (1, 12, 0)
        tun = {"type": "tun", "tag": "panel-tun", "interface_name": "tun0", "auto_route": True, "stack": "mixed"}
        taddr = tun_free_addr() or "172.19.0.1/30"      # не пересекаться с docker-мостами и т.п.
        if ver >= (1, 10, 0):
            tun["address"] = [taddr]
        else:
            tun["inet4_address"] = taddr
        ibs.insert(0, tun)
        route = cfg.setdefault("route", {})
        route["auto_detect_interface"] = True          # иначе исходящие sing-box зациклятся в собственный TUN
        rules = route.setdefault("rules", [])
        new = ver >= (1, 11, 0)
        lan = {"ip_cidr": PRIVATE_NETS, **({"action": "route"} if new else {}), "outbound": "direct"}
        if not any(isinstance(r, dict) and r.get("ip_cidr") == PRIVATE_NETS for r in rules):
            i = _lead_idx(rules)                        # локальная сеть (SSH, эта панель) мимо туннеля, но после sniff/hijack-dns
            rules.insert(i, lan)
        if new and not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
            rules.insert(0, {"action": "sniff"})
        if not any(o.get("tag") == "direct" for o in cfg.get("outbounds", [])):
            cfg.setdefault("outbounds", []).append({"type": "direct", "tag": "direct"})
        return apply_config(json.dumps(cfg), "apply")


@app.get("/api/status")
def status(user: str = Depends(auth)):
    rc, out = run(["systemctl", "show", SERVICE, "-p",
                   "ActiveState,SubState,MainPID,ActiveEnterTimestampMonotonic,MemoryCurrent,NRestarts,CPUUsageNSec,LoadState"])
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    uptime = None
    if d.get("ActiveState") == "active":
        try:
            uptime = max(0, time.monotonic() - int(d["ActiveEnterTimestampMonotonic"]) / 1e6)
        except (KeyError, ValueError):
            pass
    mem = d.get("MemoryCurrent", "")
    mem = int(mem) if mem.isdigit() and int(mem) < 2 ** 60 else None
    try:
        net = read_net()
    except OSError:
        net = {}
    iface = tun_name(net)
    src, rx, tx, conns = traffic_counters(d.get("ActiveState") == "active", net, iface)
    tot = traffic_feed(src, rx, tx, d.get("MainPID", "0"))
    dev = device_stats(d)
    return {
        "ok": True, "state": d.get("ActiveState", "unknown"), "substate": d.get("SubState", ""),
        "load_state": d.get("LoadState", ""),
        "pid": d.get("MainPID", "0"), "uptime": uptime, "memory": mem,
        "restarts": d.get("NRestarts", ""), "version": sb_version(),
        "iface": iface, "iface_found": iface in net, "tun_configured": has_tun(), "tun_conflict": tun_conflict_cached(), "fallback": bool(FB["servers"]), "localself": localself_cached(), "src": src, "conns": conns, "rx": rx, "tx": tx, "ts": time.time(), "dev": dev,
        "total": tot,
    }


# ------------------------------------------------- трафик за всё время (переживает перезапуски sing-box)
TRAFFIC_FILE = os.path.join(DATA, "traffic.json")
TRAFFIC_LOCK = threading.Lock()
_traffic = {"loaded": False, "since": 0, "rx": 0, "tx": 0, "last": None, "saved": 0.0}


def traffic_counters(active, net=None, iface=None):
    """Счётчики текущей сессии sing-box: из Clash API (TUN + прокси-порты) или с TUN-интерфейса."""
    if net is None:
        try:
            net = read_net()
        except OSError:
            net = {}
        iface = tun_name(net)
    rx, tx = net.get(iface, (None, None))
    src, conns = "iface", None
    if active and clash_conf():
        try:
            cj = clash_call("GET", "/connections", timeout=3)
            rx, tx, src = int(cj.get("downloadTotal", 0)), int(cj.get("uploadTotal", 0)), "clash"
            conns = len(cj.get("connections") or [])
        except (RuntimeError, ValueError, TypeError):
            pass
    return src, rx, tx, conns


def _traffic_load():
    if _traffic["loaded"]:
        return
    try:
        with open(TRAFFIC_FILE) as f:
            d = json.load(f)
        _traffic.update(since=int(d.get("since") or 0), rx=int(d.get("rx") or 0), tx=int(d.get("tx") or 0), last=d.get("last"))
    except (OSError, ValueError, TypeError):
        pass
    if not _traffic["since"]:
        _traffic["since"] = int(time.time())
    _traffic["loaded"] = True


def _traffic_save():
    try:
        os.makedirs(DATA, exist_ok=True)
        _write_bytes(TRAFFIC_FILE, json.dumps({k: _traffic[k] for k in ("since", "rx", "tx", "last")}).encode())
        _traffic["saved"] = time.time()
    except OSError:
        pass


def traffic_feed(src, rx, tx, pid, save_every=300):
    """Прибавляет прирост счётчиков сессии к общему итогу. Новая сессия (другой PID или счётчик меньше) —
    прибавляется целиком: счётчики начинаются с нуля. Смена источника — только новая точка отсчёта."""
    with TRAFFIC_LOCK:
        _traffic_load()
        if rx is None or tx is None:
            return {"rx": _traffic["rx"], "tx": _traffic["tx"], "since": _traffic["since"]}
        cur = {"src": src, "rx": int(rx), "tx": int(tx), "pid": str(pid)}
        last = _traffic["last"]
        if last and last.get("src") == src:
            if last.get("pid") == cur["pid"] and cur["rx"] >= last["rx"] and cur["tx"] >= last["tx"]:
                _traffic["rx"] += cur["rx"] - last["rx"]
                _traffic["tx"] += cur["tx"] - last["tx"]
            else:
                _traffic["rx"] += cur["rx"]
                _traffic["tx"] += cur["tx"]
        _traffic["last"] = cur
        if time.time() - _traffic["saved"] >= save_every:
            _traffic_save()
        return {"rx": _traffic["rx"], "tx": _traffic["tx"], "since": _traffic["since"]}


def traffic_loop():
    """Считает трафик и когда панель никто не открывает: раз в 30 секунд."""
    while True:
        time.sleep(30)
        try:
            rc, out = run(["systemctl", "show", SERVICE, "-p", "ActiveState,MainPID"])
            d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
            src, rx, tx, _ = traffic_counters(d.get("ActiveState") == "active")
            traffic_feed(src, rx, tx, d.get("MainPID", "0"))
        except Exception:
            pass


@app.post("/api/traffic")
def traffic_reset(body: dict, user: str = Depends(auth)):
    if body.get("action") != "reset":
        raise HTTPException(400, "Недопустимое действие")
    with TRAFFIC_LOCK:
        _traffic_load()
        _traffic.update(rx=0, tx=0, since=int(time.time()))
        _traffic_save()
    return {"ok": True, "message": "Счётчик трафика за всё время обнулён"}


# ------------------------------------------------- прямой режим: пока sing-box остановлен, прокси-порты не закрываются
# Клиенты, у которых в настройках стоит прокси «адрес устройства:1080/1081», при остановке sing-box остаются без интернета.
# Если включено (по умолчанию выключено), панель сама держит эти порты и пропускает трафик напрямую, без VPN.
FB = {"servers": [], "ports": [], "conns": set(), "inactive": 0, "t0": time.time()}
FB_LOCK = threading.Lock()


def fb_ports():
    """[(host, port)] прокси-входов sing-box (socks/http/mixed) из конфига."""
    res = []
    try:
        for ib in _cfg_read().get("inbounds", []):
            if ib.get("type") in ("socks", "http", "mixed") and isinstance(ib.get("listen_port"), int):
                res.append((str(ib.get("listen") or "0.0.0.0"), ib["listen_port"]))
    except (OSError, ValueError, AttributeError):
        pass
    return res


def _fb_pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _fb_relay(c, r, early=b""):
    if early:
        r.sendall(early)
    t = threading.Thread(target=_fb_pipe, args=(r, c), daemon=True)
    t.start()
    _fb_pipe(c, r)
    t.join(5)


def _fb_recv(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            raise OSError("eof")
        buf += d
    return buf


def fb_handle(c, addr):
    r = None
    try:
        try:
            if not ipaddress.ip_address(addr[0]).is_private:      # только из локальной сети
                return
        except ValueError:
            return
        c.settimeout(20)
        first = c.recv(1, socket.MSG_PEEK)
        if not first:
            return
        if first == b"\x05":                                       # SOCKS5, без авторизации, только CONNECT
            _fb_recv(c, 1)
            n = _fb_recv(c, 1)[0]
            _fb_recv(c, n)
            c.sendall(b"\x05\x00")
            ver, cmd, _, at = _fb_recv(c, 4)
            if cmd != 1:
                c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if at == 1:
                host = socket.inet_ntoa(_fb_recv(c, 4))
            elif at == 3:
                host = _fb_recv(c, _fb_recv(c, 1)[0]).decode("idna")
            elif at == 4:
                host = socket.inet_ntop(socket.AF_INET6, _fb_recv(c, 16))
            else:
                return
            port = int.from_bytes(_fb_recv(c, 2), "big")
            try:
                r = socket.create_connection((host, port), timeout=10)
            except OSError:
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            c.settimeout(None); r.settimeout(None)
            _fb_relay(c, r)
            return
        buf = b""                                                  # HTTP-прокси
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            d = c.recv(4096)
            if not d:
                return
            buf += d
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = lines[0].split(" ")
        if len(m) != 3:
            return
        meth, target, ver = m
        if meth.upper() == "CONNECT":
            host, _, port = target.rpartition(":")
            r = socket.create_connection((host.strip("[]"), int(port or 443)), timeout=10)
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            c.settimeout(None); r.settimeout(None)
            _fb_relay(c, r, rest)
            return
        u = urllib.parse.urlsplit(target)
        if u.scheme != "http" or not u.hostname:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        r = socket.create_connection((u.hostname, u.port or 80), timeout=10)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        hdr = [f"{meth} {path} {ver}"] + [l for l in lines[1:] if not l.lower().startswith(("proxy-connection:", "connection:"))] + ["Connection: close"]
        c.settimeout(None); r.settimeout(None)
        _fb_relay(c, r, ("\r\n".join(hdr) + "\r\n\r\n").encode("latin-1") + rest)
    except (OSError, ValueError, UnicodeError):
        pass
    finally:
        for x in (c, r):
            try:
                if x:
                    x.close()
            except OSError:
                pass
        FB["conns"].discard(c)


class _FbServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    address_family = socket.AF_INET

    def process_request(self, request, client_address):
        FB["conns"].add(request)
        super().process_request(request, client_address)

    def finish_request(self, request, client_address):
        fb_handle(request, client_address)


def fb_start():
    """Занимает прокси-порты sing-box. Возвращает список реально занятых."""
    with FB_LOCK:
        if FB["servers"]:
            return FB["ports"]
        got = []
        for host, port in fb_ports():
            try:
                srv = _FbServer((host if ":" not in host else "0.0.0.0", port), socketserver.BaseRequestHandler)
            except OSError:
                continue
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True).start()
            FB["servers"].append(srv); got.append(port)
        FB["ports"] = got
        return got


def fb_release():
    """Освобождает порты (перед запуском sing-box)."""
    with FB_LOCK:
        srvs, FB["servers"], FB["ports"] = FB["servers"], [], []
        for srv in srvs:
            try:
                srv.shutdown(); srv.server_close()
            except OSError:
                pass
        for c in list(FB["conns"]):
            try:
                c.close()
            except OSError:
                pass
        FB["conns"].clear()


def fb_loop():
    while True:
        time.sleep(2)
        try:
            want = bool(load_state().get("direct_fallback"))
            rc, out = run(["systemctl", "show", SERVICE, "-p", "ActiveState"], timeout=10)
            state = out.split("=", 1)[-1].strip()
            if want and state in ("inactive", "failed") and time.time() - FB["t0"] > 20:
                FB["inactive"] += 1                       # два подряд опроса: не перехватываем порт при загрузке системы
                if FB["inactive"] >= 2:
                    fb_start()
            else:
                FB["inactive"] = 0
                if FB["servers"]:
                    fb_release()
        except Exception:
            pass


@app.get("/api/fallback")
def fallback_get(user: str = Depends(auth)):
    return {"ok": True, "enabled": bool(load_state().get("direct_fallback")), "active": bool(FB["servers"]), "ports": FB["ports"] or [p for _, p in fb_ports()]}


@app.post("/api/fallback")
def fallback_set(body: dict, user: str = Depends(auth)):
    with LOCK:
        st = load_state()
        if body.get("enable") and (st.get("killswitch") or {}).get("enabled"):
            return {"ok": False, "error": "Включён kill switch: прямой режим при остановке sing-box с ним несовместим (интернет без туннеля заблокирован)"}
        st["direct_fallback"] = bool(body.get("enable"))
        save_state(st)
    if not st["direct_fallback"]:
        fb_release()
    return {"ok": True, "message": "Прямой режим при остановке включён" if st["direct_fallback"] else "Прямой режим при остановке выключен"}


# ------------------------------------------- внешний IP устройства (определяется автоматически при открытии панели)
IPSVC = [("https://ipwho.is/", "ipwho"), ("https://api.ipify.org?format=json", "ipify")]
EXITIP = {"ip": "", "country": "", "cc": "", "t": 0.0, "error": "", "via": ""}
EXITIP_LOCK = threading.Lock()
EXITIP_MIN = 5                                       # не чаще раза в 5 секунд


def exitip_fetch(url, kind):
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # как обычный трафик устройства (через TUN, если он включён)
    op.addheaders = [("User-Agent", "singbox-panel/" + APP_VERSION), ("Accept", "application/json")]
    with op.open(url, timeout=7) as r:
        d = json.loads(r.read(20000).decode("utf-8", "replace"))
    ip = str(d.get("ip") or "").strip()
    ipaddress.ip_address(ip)                                               # ValueError, если пришло что-то другое
    if kind == "ipwho" and d.get("success") is False:
        raise ValueError(str(d.get("message") or "отказ сервиса"))
    return ip, str(d.get("country") or "") if kind == "ipwho" else "", str(d.get("country_code") or "") if kind == "ipwho" else ""


def exitip_check():
    with EXITIP_LOCK:
        if time.time() - EXITIP["t"] < EXITIP_MIN and EXITIP["ip"]:
            return
        errs = []
        for url, kind in IPSVC:
            try:
                ip, country, cc = exitip_fetch(url, kind)
                EXITIP.update(ip=ip, country=country, cc=cc, t=time.time(), error="", via=kind)
                return
            except (OSError, ValueError) as e:
                errs.append(f"{kind}: {e}")
        EXITIP.update(t=time.time(), error="Не удалось определить IP: " + "; ".join(errs)[:200])


def exitip_view():
    return {"ok": True, **EXITIP}


@app.get("/api/exitip")
def exitip_get(user: str = Depends(auth)):
    return exitip_view()


@app.post("/api/exitip")
def exitip_post(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act != "check":
        raise HTTPException(400, "Неизвестное действие")
    exitip_check()
    v = exitip_view()
    if v["error"] and not v["ip"]:
        v["ok"] = False
        v["message"] = v["error"]
    return v


# ------------------------------------------- перезапуск sing-box при нехватке ОЗУ
MW_DEF = {"enabled": False, "threshold": 85}
MW = {"hits": 0, "last_try": 0.0, "skipped": "", "used": None, "sb": None}
MW_SAMPLES, MW_COOLDOWN, MW_SHARE = 3, 600, 10        # подряд замеров; пауза между перезапусками, с; доля sing-box от ОЗУ, %


def mw_cfg(st=None):
    c = dict(MW_DEF)
    c.update((st if st is not None else load_state()).get("memwd") or {})
    try:
        c["threshold"] = max(50, min(95, int(c["threshold"])))
    except (TypeError, ValueError):
        c["threshold"] = MW_DEF["threshold"]
    c["enabled"] = bool(c["enabled"])
    return c


def mw_used_pct(m):
    tot = m.get("MemTotal") or 0
    if tot <= 0:
        return None
    return 100.0 * (tot - m.get("MemAvailable", m.get("MemFree", 0))) / tot


def mw_decide(cfg, used, sb, total, now):
    """Чистая функция решения. Возвращает 'restart' | 'wait' | 'skip' | 'ok'; меняет счётчик MW."""
    if not cfg["enabled"] or used is None:
        MW["hits"] = 0
        MW["skipped"] = ""
        return "ok"
    if used < cfg["threshold"]:
        MW["hits"] = 0
        MW["skipped"] = ""
        return "ok"
    MW["hits"] += 1
    if MW["hits"] < MW_SAMPLES:
        return "wait"
    if now - MW["last_try"] < MW_COOLDOWN:
        return "wait"
    if sb is None or total <= 0 or 100.0 * sb / total < MW_SHARE:
        MW["skipped"] = "память занята не sing-box: перезапуск не поможет"
        return "skip"
    MW["skipped"] = ""
    return "restart"


def mw_step(now=None):
    now = time.time() if now is None else now
    cfg = mw_cfg()
    m = read_meminfo()
    used = mw_used_pct(m)
    rc, out = run(["systemctl", "show", SERVICE, "-p", "ActiveState,MemoryCurrent"], timeout=10)
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    sb = int(d["MemoryCurrent"]) if d.get("MemoryCurrent", "").isdigit() and int(d["MemoryCurrent"]) < 2 ** 60 else None
    MW["used"], MW["sb"] = used, sb
    if d.get("ActiveState") != "active":
        MW["hits"] = 0
        return "ok"
    act = mw_decide(cfg, used, sb, m.get("MemTotal", 0), now)
    if act == "restart":
        MW["last_try"] = now
        MW["hits"] = 0
        rc, out = run(["systemctl", "restart", SERVICE], timeout=60)
        with LOCK:
            st = load_state()
            st.setdefault("memwd", {})["last"] = {"t": now, "used": round(used, 1), "sb": sb, "ok": rc == 0}
            save_state(st)
    return act


def mw_loop():
    while True:
        time.sleep(20)
        try:
            mw_step()
        except Exception:
            pass


def mw_view():
    st = load_state()
    cfg = mw_cfg(st)
    try:
        m = read_meminfo()
        total, used = m["MemTotal"], mw_used_pct(m)
    except (OSError, KeyError, ValueError):
        total, used = 0, None
    return {"ok": True, **cfg, "total": total, "used_pct": None if used is None else round(used, 1),
            "sb": MW["sb"], "skipped": MW["skipped"], "last": (st.get("memwd") or {}).get("last"),
            "samples": MW_SAMPLES, "cooldown": MW_COOLDOWN, "share": MW_SHARE}


@app.get("/api/memwd")
def memwd_get(user: str = Depends(auth)):
    return mw_view()


@app.post("/api/memwd")
def memwd_set(body: dict, user: str = Depends(auth)):
    try:
        th = int(body.get("threshold", MW_DEF["threshold"]))
    except (TypeError, ValueError):
        raise HTTPException(400, "Порог должен быть числом")
    if not 50 <= th <= 95:
        raise HTTPException(400, "Порог должен быть от 50 до 95 %")
    with LOCK:
        st = load_state()
        w = st.setdefault("memwd", {})
        w["enabled"] = bool(body.get("enabled"))
        w["threshold"] = th
        save_state(st)
    MW["hits"] = 0
    MW["skipped"] = ""
    return {**mw_view(), "message": ("Автоперезапуск при нехватке ОЗУ включён (порог %d %%)" % th) if body.get("enabled") else "Автоперезапуск при нехватке ОЗУ выключен"}


@app.post("/api/service")
def service(body: dict, user: str = Depends(auth)):
    action = body.get("action")
    if action not in ("start", "stop", "restart", "reload"):
        raise HTTPException(400, "Недопустимое действие")
    rc, out = run(["systemctl", action, SERVICE], timeout=60)
    if rc != 0:
        return {"ok": False, "error": out or f"systemctl {action} завершился с кодом {rc}"}
    return {"ok": True, "message": f"{action}: выполнено"}


@app.get("/api/logs")
def logs(lines: int = 200, user: str = Depends(auth)):
    lines = max(10, min(lines, 1000))
    rc, out = run(["journalctl", "-u", SERVICE, "-n", str(lines), "--no-pager", "-o", "short-iso"])
    return {"ok": True, "text": out}


# --------------------------------------------------------------------- конфиг
def _active():
    return run(["systemctl", "is-active", SERVICE])[1] == "active"


def _backup_list():
    try:
        return sorted(os.listdir(BACKUPS), reverse=True)
    except OSError:
        return []


def apply_config(text, mode="apply"):
    """mode: check — только проверить, save — сохранить, apply — сохранить и перезапустить."""
    try:
        cfg = json.loads(text)
    except json.JSONDecodeError as e:
        return {"ok": False, "error": f"Некорректный JSON: {e}"}
    if not isinstance(cfg, dict):
        return {"ok": False, "error": "Конфиг должен быть JSON-объектом"}
    pretty = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    cdir = os.path.dirname(os.path.abspath(CONFIG))

    with LOCK:
        check_path = os.path.join(cdir, ".panel-check.json")
        with open(check_path, "w") as f:
            f.write(pretty)
        try:
            rc, out = run([BINARY, "check", "-c", check_path], cwd=cdir)
        finally:
            try:
                os.remove(check_path)
            except OSError:
                pass
        if rc != 0:
            return {"ok": False, "error": "sing-box check:\n" + out}
        if mode == "check":
            return {"ok": True, "message": "Конфиг корректен"}

        # The firewall must follow every configuration writer (routing, subscriptions,
        # SSH, and raw JSON), not only the SSH form. Keep the old endpoints until restart succeeds.
        ks = load_state().get("killswitch") or {}
        old_plan = new_plan = None
        if ks.get("enabled"):
            try:
                old_plan = _ks_saved() or _ks_params(_cfg_read(), ks.get("allow") or [])
                new_plan = _ks_params(cfg, ks.get("allow") or [], old_plan)
            except (OSError, ValueError):
                return {"ok": False, "error": "Не удалось подготовить правила Kill switch"}
            if not new_plan["valid"]:
                return {"ok": False, "error": "Основной выход должен вести к доступному прокси-серверу"}
            if new_plan["tun"] != old_plan["tun"]:
                return {"ok": False, "error": "Нельзя менять интерфейс TUN при включённом Kill switch"}
            if mode == "save" and new_plan["endpoints"] != old_plan["endpoints"] and _active():
                return {"ok": False, "error": "При включённом Kill switch изменение серверов требует применения с перезапуском"}
        os.makedirs(BACKUPS, exist_ok=True)
        bk_name = None
        mode_bits = 0o600
        if os.path.exists(CONFIG):
            bk_name = datetime.now().strftime("config-%Y%m%d-%H%M%S.json")
            shutil.copy2(CONFIG, os.path.join(BACKUPS, bk_name))
            mode_bits = os.stat(CONFIG).st_mode & 0o777
        new_path = CONFIG + ".panel-new"
        with open(new_path, "w") as f:
            f.write(pretty)
        os.chmod(new_path, mode_bits)

        changed = new_plan is not None and (new_plan != old_plan or _ks_saved() is None)
        if changed:
            union = dict(new_plan)
            union["endpoints"] = [list(x) for x in sorted({tuple(x) for x in old_plan["endpoints"] + new_plan["endpoints"]})]
            if not _ks_install(union):
                os.remove(new_path)
                return {"ok": False, "error": "Не удалось обновить правила Kill switch"}
        try:
            os.replace(new_path, CONFIG)
        except OSError:
            if changed:
                _ks_install(old_plan)
            raise
        for old in _backup_list()[BACKUP_KEEP:]:
            try:
                os.remove(os.path.join(BACKUPS, old))
            except OSError:
                pass

        if mode == "save":
            if changed and not _ks_install(new_plan):
                if bk_name:
                    shutil.copy2(os.path.join(BACKUPS, bk_name), CONFIG)
                _ks_install(old_plan)
                return {"ok": False, "error": "Не удалось обновить правила Kill switch"}
            return {"ok": True, "message": "Сохранено. Служба не перезапускалась"}

        rc, out = run(["systemctl", "restart", SERVICE], timeout=60)
        good = False
        if rc == 0:
            time.sleep(2.5)
            good = _active()
            if good:
                time.sleep(2)
                good = _active()
        if good and (not changed or _ks_install(new_plan)):
            return {"ok": True, "message": "Применено, служба работает"}

        # rollback both config and firewall, even when the daemon started but the
        # final firewall update failed. Never call down.sh during a reconfiguration.
        tail = run(["journalctl", "-u", SERVICE, "-n", "15", "--no-pager"])[1]
        msg = "Не удалось обновить правила Kill switch" if good else "Служба не запустилась с новым конфигом"
        if bk_name:
            shutil.copy2(os.path.join(BACKUPS, bk_name), CONFIG)
            run(["systemctl", "restart", SERVICE], timeout=60)
            msg += ", прежний конфиг восстановлен"
        if changed and not _ks_install(old_plan):
            msg += ". Не удалось восстановить прежние правила Kill switch"
        return {"ok": False, "error": f"{msg}\n\n{tail}"}


@app.get("/api/config")
def get_config(user: str = Depends(auth)):
    try:
        with open(CONFIG) as f:
            return {"ok": True, "text": f.read(), "path": CONFIG}
    except OSError as e:
        return {"ok": False, "error": f"Не удалось прочитать {CONFIG}: {e}"}


@app.post("/api/config")
def set_config(body: dict, user: str = Depends(auth)):
    mode = body.get("mode", "check")
    if mode not in ("check", "save", "apply"):
        raise HTTPException(400, "bad mode")
    return apply_config(str(body.get("text", "")), mode)


@app.get("/api/backups")
def backups(user: str = Depends(auth)):
    return {"ok": True, "items": _backup_list()}


@app.post("/api/backups/restore")
def restore(body: dict, user: str = Depends(auth)):
    name = os.path.basename(str(body.get("name", "")))
    path = os.path.join(BACKUPS, name)
    if not name or not os.path.isfile(path):
        return {"ok": False, "error": "Бэкап не найден"}
    with open(path) as f:
        return apply_config(f.read(), "apply")


# -------------------------------------------------------------------- подписка
SKIP_TYPES = {"direct", "block", "dns", "selector", "urltest"}


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


def q1(qs, key, default=""):
    return qs.get(key, [default])[0]


def tls_block(qs, sec, host=""):
    if sec not in ("tls", "reality"):
        return None
    t = {"enabled": True}
    sni = q1(qs, "sni") or q1(qs, "peer") or ""
    if sni:
        t["server_name"] = sni
    if q1(qs, "allowInsecure") in ("1", "true") or q1(qs, "insecure") in ("1", "true"):
        t["insecure"] = True
    if q1(qs, "alpn"):
        t["alpn"] = q1(qs, "alpn").split(",")
    fp = q1(qs, "fp")
    if fp or sec == "reality":
        t["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
    if sec == "reality":
        t["reality"] = {"enabled": True, "public_key": q1(qs, "pbk"), "short_id": q1(qs, "sid")}
    return t


def transport_block(typ, path="", host="", service=""):
    if typ == "ws":
        tr = {"type": "ws", "path": path or "/"}
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if typ == "grpc":
        return {"type": "grpc", "service_name": service}
    if typ in ("http", "h2"):
        return {"type": "http", "host": [host] if host else [], "path": path or "/"}
    if typ == "httpupgrade":
        return {"type": "httpupgrade", "path": path or "/", "host": host}
    return None


def xhttp_params(qs):
    """Параметры транспорта XHTTP из ссылки vless:// (sing-box его не поддерживает — такие узлы идут через Xray)."""
    extra = {}
    if q1(qs, "extra"):
        try:
            extra = json.loads(q1(qs, "extra"))
        except ValueError:
            extra = {}
        if not isinstance(extra, dict) or len(json.dumps(extra)) > 20000:
            extra = {}
    return {"path": q1(qs, "path") or "/", "host": q1(qs, "host"), "mode": q1(qs, "mode") or "auto", "extra": extra,
            "security": q1(qs, "security") or "none", "sni": q1(qs, "sni") or q1(qs, "peer"), "fp": q1(qs, "fp"),
            "alpn": q1(qs, "alpn"), "insecure": q1(qs, "allowInsecure") in ("1", "true") or q1(qs, "insecure") in ("1", "true"),
            "pbk": q1(qs, "pbk"), "sid": q1(qs, "sid"), "spx": q1(qs, "spx"), "encryption": q1(qs, "encryption") or "none",
            "flow": q1(qs, "flow")}


def parse_vless(u):
    p = urllib.parse.urlsplit(u)
    qs = urllib.parse.parse_qs(p.query)
    o = {"type": "vless", "tag": urllib.parse.unquote(p.fragment) or p.hostname,
         "server": p.hostname, "server_port": p.port, "uuid": urllib.parse.unquote(p.username or "")}
    if q1(qs, "type") in ("xhttp", "splithttp"):
        o["_xhttp"] = xhttp_params(qs)             # узел отдельного вида: см. xray_split()
        return o
    if q1(qs, "flow"):
        o["flow"] = q1(qs, "flow")
    tls = tls_block(qs, q1(qs, "security"))
    if tls:
        o["tls"] = tls
    tr = transport_block(q1(qs, "type", "tcp"), q1(qs, "path"), q1(qs, "host"), q1(qs, "serviceName"))
    if tr:
        o["transport"] = tr
    return o


def parse_trojan(u):
    p = urllib.parse.urlsplit(u)
    qs = urllib.parse.parse_qs(p.query)
    o = {"type": "trojan", "tag": urllib.parse.unquote(p.fragment) or p.hostname,
         "server": p.hostname, "server_port": p.port, "password": urllib.parse.unquote(p.username or "")}
    tls = tls_block(qs, q1(qs, "security", "tls"))
    if tls:
        o["tls"] = tls
    tr = transport_block(q1(qs, "type", "tcp"), q1(qs, "path"), q1(qs, "host"), q1(qs, "serviceName"))
    if tr:
        o["transport"] = tr
    return o


def parse_ss(u):
    body = u[len("ss://"):]
    name = ""
    if "#" in body:
        body, name = body.split("#", 1)
        name = urllib.parse.unquote(name)
    body = body.split("?")[0].rstrip("/")
    if "@" not in body:
        body = b64d(body)
    userinfo, hostport = body.rsplit("@", 1)
    userinfo = urllib.parse.unquote(userinfo)
    if ":" not in userinfo:
        userinfo = b64d(userinfo)
    method, password = userinfo.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    host = host.strip("[]")
    return {"type": "shadowsocks", "tag": name or host, "server": host,
            "server_port": int(port), "method": method, "password": password}


def parse_vmess(u):
    j = json.loads(b64d(u[len("vmess://"):]))
    o = {"type": "vmess", "tag": j.get("ps") or j["add"], "server": j["add"],
         "server_port": int(j["port"]), "uuid": j["id"],
         "security": j.get("scy") or "auto", "alter_id": int(j.get("aid") or 0)}
    if j.get("tls") == "tls":
        t = {"enabled": True}
        if j.get("sni") or j.get("host"):
            t["server_name"] = j.get("sni") or j.get("host")
        if j.get("alpn"):
            t["alpn"] = j["alpn"].split(",")
        if j.get("fp"):
            t["utls"] = {"enabled": True, "fingerprint": j["fp"]}
        o["tls"] = t
    tr = transport_block(j.get("net", "tcp"), j.get("path", ""), j.get("host", ""), j.get("path", ""))
    if tr:
        o["transport"] = tr
    return o


def parse_hy2(u):
    p = urllib.parse.urlsplit(u)
    qs = urllib.parse.parse_qs(p.query)
    pw = urllib.parse.unquote(p.username or "")
    if p.password:
        pw += ":" + urllib.parse.unquote(p.password)
    o = {"type": "hysteria2", "tag": urllib.parse.unquote(p.fragment) or p.hostname,
         "server": p.hostname, "server_port": p.port, "password": pw,
         "tls": {"enabled": True}}
    if q1(qs, "sni"):
        o["tls"]["server_name"] = q1(qs, "sni")
    if q1(qs, "insecure") in ("1", "true"):
        o["tls"]["insecure"] = True
    if q1(qs, "obfs"):
        o["obfs"] = {"type": q1(qs, "obfs"), "password": q1(qs, "obfs-password")}
    return o


PARSERS = {"vless": parse_vless, "trojan": parse_trojan, "ss": parse_ss,
           "vmess": parse_vmess, "hysteria2": parse_hy2, "hy2": parse_hy2}


def parse_subscription(raw):
    raw = raw.strip()
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if data is not None:
        obs = data.get("outbounds") if isinstance(data, dict) else data
        if not isinstance(obs, list):
            raise ValueError("В JSON нет списка outbounds")
        return [o for o in obs if isinstance(o, dict) and o.get("tag") and o.get("type") not in SKIP_TYPES], 0
    if "://" not in raw:
        raw = b64d(raw)
    nodes, bad = [], 0
    for line in raw.splitlines():
        line = line.strip()
        scheme = line.split("://", 1)[0].lower() if "://" in line else ""
        if scheme not in PARSERS:
            continue
        try:
            nodes.append(PARSERS[scheme](line))
        except Exception:
            bad += 1
    return nodes, bad


def xhttp_extra(sub, nodes, st):
    """Сервер подписки на User-Agent sing-box отдаёт готовый JSON и молча пропускает узлы XHTTP (sing-box их не умеет).
    Если Xray включён, подписка запрашивается ещё раз в виде ссылок, и узлы XHTTP добавляются к списку.
    Только при включённом Xray и без своего User-Agent; ошибки второго запроса не мешают обновлению."""
    xs = st.get("xray") or {}
    if (sub.get("ua") or "").strip() or any("_xhttp" in n for n in nodes) or not xs.get("enabled") or not xray_find():
        return nodes
    for ua in FALLBACK_UAS:
        try:
            more, _ = parse_subscription(fetch(sub["url"], ua))
        except Exception:
            continue
        if more:
            return nodes + [n for n in more if "_xhttp" in n]
    return nodes


def finalize(nodes, prefix=PREFIX):
    seen, out = set(), []
    for n in nodes:
        base = prefix + re.sub(r"\s+", " ", str(n["tag"])).strip()
        tag, i = base, 2
        while tag in seen:
            tag = f"{base} #{i}"
            i += 1
        seen.add(tag)
        n = dict(n)
        n["tag"] = tag
        out.append(n)
    return out


DEFAULT_UA = "sing-box/1.12.0 (singbox-panel)"
# часть панелей (Marzban/PasarGuard/Remnawave и др.) отвечает 404/403 или другим форматом на неизвестный User-Agent
FALLBACK_UAS = ["v2rayN/7.0.0", "clash-verge/v2.0.0", "Hiddify/2.5.0", "Happ/1.0"]


_LAST_HDRS = {}           # url -> заголовки последнего ответа (subscription-userinfo и др.)


def fetch(url, ua=None):
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("URL подписки должен начинаться с http:// или https://")
    req = urllib.request.Request(url, headers={"User-Agent": ua or DEFAULT_UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        _LAST_HDRS[url] = {k.lower(): v for k, v in r.headers.items()}
        return r.read().decode("utf-8", "replace")


def parse_userinfo(hdrs):
    """Заголовок subscription-userinfo: upload=…; download=…; total=…; expire=… (+ profile-title)."""
    if not hdrs:
        return None
    raw = hdrs.get("subscription-userinfo", "")
    info = {}
    for part in raw.split(";"):
        k, _, v = part.strip().partition("=")
        if k.strip().lower() in ("upload", "download", "total", "expire"):
            try:
                info[k.strip().lower()] = int(float(v.strip()))
            except ValueError:
                pass
    title = hdrs.get("profile-title", "").strip()
    if title.lower().startswith("base64:"):
        try:
            title = base64.b64decode(title[7:] + "===").decode("utf-8", "replace")
        except (ValueError, TypeError):
            title = ""
    if title:
        info["title"] = title[:100]
    if not info:
        return None
    info["checked"] = int(time.time())
    return info


def fetch_nodes(sub):
    """Скачивает подписку; если сервер отвечает ошибкой или без узлов — пробует другие User-Agent."""
    custom = (sub.get("ua") or "").strip()
    uas = [custom] if custom else [None] + FALLBACK_UAS
    tried = []
    for ua in uas:
        label = ua or DEFAULT_UA
        try:
            _LAST_HDRS.pop(sub["url"], None)
            raw = fetch(sub["url"]) if ua is None else fetch(sub["url"], ua)
            nodes, bad = parse_subscription(raw)
            if nodes:
                sub["info"] = parse_userinfo(_LAST_HDRS.get(sub["url"])) or {"checked": int(time.time())}
                return nodes, bad
            tried.append(f"{label} → в ответе нет узлов")
        except urllib.error.HTTPError as e:
            tried.append(f"{label} → HTTP {e.code}")
        except urllib.error.URLError as e:
            raise ValueError(f"Не удалось подключиться к серверу подписки: {e.reason}")
        except Exception as e:
            tried.append(f"{label} → {e}")
    raise ValueError("Сервер подписки не отдал узлы. Пробовали User-Agent: " + "; ".join(tried)
                     + ". Проверьте ссылку или укажите свой User-Agent в настройках подписки")


def _owned(tag, prefix, other_prefixes):
    """Тег принадлежит подписке с этим префиксом (побеждает самый длинный совпавший префикс)."""
    t = str(tag or "")
    return t.startswith(prefix) and not any(t.startswith(p) and len(p) > len(prefix) for p in other_prefixes)


def _replace_refs(cfg, mapping):
    """Заменяет теги в ссылках: группы, default, правила, final, detour."""
    def fix(t):
        return mapping.get(t, t)
    for o in (cfg.get("outbounds") or []) + (cfg.get("endpoints") or []):
        if isinstance(o.get("outbounds"), list):
            seen, out = set(), []
            for t in o["outbounds"]:
                t = fix(t)
                if t not in seen:
                    seen.add(t)
                    out.append(t)
            o["outbounds"] = out
        for k in ("default", "detour"):
            if isinstance(o.get(k), str):
                o[k] = fix(o[k])
    route = cfg.get("route") or {}
    if isinstance(route.get("final"), str):
        route["final"] = fix(route["final"])
    for r in route.get("rules") or []:
        if isinstance(r, dict) and isinstance(r.get("outbound"), str):
            r["outbound"] = fix(r["outbound"])
    for sv in (cfg.get("dns") or {}).get("servers") or []:
        if isinstance(sv, dict) and isinstance(sv.get("detour"), str):
            sv["detour"] = fix(sv["detour"])


def merge_nodes(cfg, nodes, groups, prefix=PREFIX, other_prefixes=(), adopt=False):
    outs = cfg.setdefault("outbounds", [])
    old = {o.get("tag") for o in outs if _owned(o.get("tag"), prefix, other_prefixes)}
    outs[:] = [o for o in outs if o.get("tag") not in old]
    outs.extend(nodes)
    new = [n["tag"] for n in nodes]
    if adopt:       # узлы, добавленные вручную с теми же именами, заменяются узлами подписки (ссылки переписываются)
        base = {n["tag"][len(prefix):]: n["tag"] for n in nodes if n["tag"].startswith(prefix)}
        mine = [prefix, *other_prefixes]
        plain = {"selector", "urltest", "direct", "block", "dns"}
        mapping = {o["tag"]: base[o["tag"]] for o in outs
                   if o.get("tag") in base and o.get("type") not in plain and not any(o["tag"].startswith(p) for p in mine)}
        if mapping:
            outs[:] = [o for o in outs if o.get("tag") not in mapping]
            _replace_refs(cfg, mapping)
    gone = old - set(new)
    for o in outs:                                  # свои группы пользователя теряют только исчезнувшие узлы
        if o.get("type") in ("selector", "urltest") and o.get("tag") not in groups:
            o["outbounds"] = [t for t in o.get("outbounds", []) if t not in gone]
            if o.get("default") in gone:
                o.pop("default")
    for g in groups:
        existing = next((o for o in outs if o.get("tag") == g), None)
        if existing and existing.get("type") in ("selector", "urltest"):
            kept = [t for t in existing.get("outbounds", []) if t not in old]
            existing["outbounds"] = kept + [t for t in new if t not in kept]
            if existing.get("default") in old:
                existing.pop("default")
        elif existing is None:
            if not any(o.get("tag") == "direct" for o in outs):
                outs.append({"type": "direct", "tag": "direct"})
            outs.insert(0, {"type": "selector", "tag": g, "outbounds": new + ["direct"]})
            route = cfg.setdefault("route", {})
            if route.get("final") in (None, "", "direct"):      # иначе новая группа не использовалась бы: весь трафик шёл бы direct
                route["final"] = g


def dangling_refs(cfg):
    """Ссылки route.final / route.rules на несуществующие outbound."""
    tags = {o.get("tag") for o in (cfg.get("outbounds") or [])} | {e.get("tag") for e in (cfg.get("endpoints") or [])}
    route = cfg.get("route") or {}
    bad = []
    if route.get("final") and route["final"] not in tags:
        bad.append(f"route.final → {route['final']}")
    for i, r in enumerate(route.get("rules") or []):
        t = r.get("outbound") if isinstance(r, dict) else None
        if t and t not in tags:
            bad.append(f"правило №{i + 1} → {t}")
    return bad


def update_subscriptions(sids=None, restart=True, dry=False, auto=False):
    """Обновляет выбранные подписки (None = все с URL) и применяет конфиг один раз."""
    with LOCK:
        st = load_state()
        subs = [x for x in st["subs"] if (sids is None or x["id"] in sids) and (sids is not None or x["url"] or x.get("links"))]
        if not subs:
            return {"ok": False, "error": "URL подписки не задан" if not st["subs"] else "Подписка не найдена"}
        now = time.time()
        loaded, failed, xalloc = [], [], set()
        for sub in subs:
            sub["last_attempt"] = now
            try:
                if sub.get("kind") == "links":
                    nodes, bad = parse_subscription(sub.get("links") or "")
                    if not nodes:
                        raise ValueError("Не удалось разобрать ни одной ссылки (поддерживаются: " + ", ".join(f"{p}://" for p in PARSERS) + ")")
                elif not sub["url"]:
                    raise ValueError("URL подписки не задан")
                else:
                    nodes, bad = fetch_nodes(sub)
                    nodes = xhttp_extra(sub, nodes, st)
                nodes = finalize(nodes, sub["prefix"])
                if not nodes:
                    raise ValueError("В подписке не найдено ни одного поддерживаемого узла")
                total = len(nodes)
                nodes, xdefs, xrej = xray_split(nodes, sub["id"], st, xalloc)       # узлы XHTTP → локальные socks через Xray
                # каждый узел проверяется вашим sing-box отдельно: что версия не понимает, отбрасывается с причиной
                nodes, rejected, checked = validate_nodes(nodes) if nodes else ([], [], True)
                rejected = xrej + rejected
                if not nodes:
                    if xrej and len(xrej) == total and all(r["reason"] == XHTTP_NEED for r in xrej):
                        raise ValueError(XHTTP_NEED)
                    raise ValueError(f"Ни один из {total} узлов не подходит вашей версии sing-box "
                                     f"({sb_version() or '?'}). Пример причины: {rejected[0]['reason']}")
                xdefs = [d for d in xdefs if d[0] in {n["tag"] for n in nodes}]
                loaded.append({"sub": sub, "nodes": nodes, "bad": bad, "rejected": rejected, "checked": checked, "total": total,
                               "xdefs": xdefs})
            except Exception as e:
                sub["last_error"] = str(e)
                failed.append({"id": sub["id"], "name": sub["name"], "ok": False, "error": str(e)})
        if not loaded:
            save_state(st)
            return {"ok": False, "error": "; ".join(f"{f['name']}: {f['error']}" for f in failed), "results": failed}
        summary = [{"tag": n["tag"], "type": n["type"], "server": n.get("server", ""), "sub": L["sub"]["name"]}
                   for L in loaded for n in L["nodes"]]
        rejected_all = [r for L in loaded for r in L["rejected"]]
        skipped = sum(L["bad"] for L in loaded)
        count = sum(len(L["nodes"]) for L in loaded)
        total = sum(L["total"] for L in loaded)
        note = (f", отклонено вашей версией: {len(rejected_all)}" if rejected_all else "") + \
               ("" if all(L["checked"] for L in loaded) else ", проверка узлов версией НЕ выполнялась (sing-box не найден?)")
        results = failed + [{"id": L["sub"]["id"], "name": L["sub"]["name"], "ok": True, "count": len(L["nodes"])} for L in loaded]
        fail_note = ("; не обновились: " + "; ".join(f"{f['name']} ({f['error']})" for f in failed)) if failed else ""
        if dry:
            save_state(st)
            return {"ok": True, "nodes": summary, "skipped": skipped, "rejected": rejected_all,
                    "checked": all(L["checked"] for L in loaded), "results": results,
                    "message": f"Подходит узлов: {count} из {total}" + (f", не разобрано: {skipped}" if skipped else "") + note + fail_note}
        try:
            with open(CONFIG) as f:
                cfg = json.load(f)
            before = json.dumps(cfg, sort_keys=True)
            bad_before = set(dangling_refs(cfg))
            prefixes = [x["prefix"] for x in st["subs"]]
            for L in loaded:
                for gs in group_status(cfg, set(), L["sub"]["groups"] or ["proxy"]):
                    if not gs["ok"]:
                        raise ValueError(f"Группа «{gs['name']}» имеет тип {gs['type']}: узлы можно добавлять только в selector или urltest")
            for L in loaded:
                sub = L["sub"]
                merge_nodes(cfg, L["nodes"], sub["groups"] or ["proxy"], sub["prefix"], [q for q in prefixes if q != sub["prefix"]],
                            adopt=bool(sub.get("adopt")))
            broken = [x for x in dangling_refs(cfg) if x not in bad_before]
            if broken:
                raise ValueError("Обновление отменено: после него пропали серверы, на которые ведут правила маршрутизации: "
                                 + ", ".join(broken) + ". Измените эти правила (вкладка «Маршрутизация») или направьте их в группу.")
            xerr = xray_commit(st, cfg, loaded)             # конфиг и служба Xray, правило «Xray напрямую» в sing-box
            if auto and json.dumps(cfg, sort_keys=True) == before and not (load_state().get("killswitch") or {}).get("enabled"):
                for L in loaded:
                    L["sub"]["last_update"], L["sub"]["last_error"] = time.time(), ""
                save_state(st)
                return {"ok": True, "message": "Без изменений" + (f". ⚠ Xray: {xerr}" if xerr else "")}
            gnote = []
            for L in loaded:
                tags = {n["tag"] for n in L["nodes"]}
                gnote += [f"{L['sub']['name']} → {g['name']}: {g['have']} из {len(tags)}" + ("" if g["exists"] else "")
                          for g in group_status(cfg, tags, L["sub"]["groups"] or ["proxy"])]
            # автообновление не должно запускать службу, которую владелец остановил
            res = apply_config(json.dumps(cfg), "apply" if restart and not (auto and not _active()) else "save")
        except Exception as e:
            for L in loaded:
                L["sub"]["last_error"] = str(e)
            save_state(st)
            return {"ok": False, "error": str(e), "results": results}
        for L in loaded:
            sub = L["sub"]
            if res["ok"]:
                sub["last_update"], sub["last_count"], sub["last_error"] = time.time(), len(L["nodes"]), ""
            else:
                sub["last_error"] = res["error"]
        save_state(st)
        res["nodes"], res["skipped"], res["rejected"], res["results"] = summary, skipped, rejected_all, results
        if res["ok"]:
            res["message"] = (f"Импортировано узлов: {count}{note}. " + res["message"] + fail_note
                              + ". В группах: " + "; ".join(gnote)
                              + ("" if restart else ". Сохранено БЕЗ перезапуска: на вкладке «Серверы» изменения появятся после перезапуска sing-box"))
            res["groups"] = gnote
            if xerr:
                res["message"] += f". ⚠ Xray: {xerr}"
        return res


def update_subscription(restart=True, dry=False, auto=False, sid=None):
    return update_subscriptions([sid] if sid else None, restart=restart, dry=dry, auto=auto)


def group_status(cfg, tags, groups):
    """Для каждой целевой группы: есть ли она в конфиге, какого типа и сколько узлов подписки в ней."""
    outs = (cfg or {}).get("outbounds", [])
    res = []
    for g in groups:
        o = next((x for x in outs if x.get("tag") == g), None)
        res.append({"name": g, "exists": o is not None, "type": (o or {}).get("type", ""),
                    "have": sum(1 for t in (o or {}).get("outbounds", []) if t in tags),
                    "ok": o is None or (o or {}).get("type") in ("selector", "urltest")})
    return res


def _sub_view(st, cfg):
    prefixes = [x["prefix"] for x in st["subs"]]
    outs = [o.get("tag") for o in (cfg or {}).get("outbounds", [])] if cfg else []
    res = []
    for x in st["subs"]:
        others = [q for q in prefixes if q != x["prefix"]]
        mine = {t for t in outs if _owned(t, x["prefix"], others)}
        res.append({**x, "node_count": len(mine), "group_status": group_status(cfg, mine, x["groups"] or ["proxy"])})
    return res


@app.get("/api/subs")
def get_subs(user: str = Depends(auth)):
    try:
        cfg = _cfg_read()
    except (OSError, ValueError):
        cfg = None
    st = load_state()
    return {"ok": True, "subs": _sub_view(st, cfg),
            "xray": {"installed": bool(xray_find()), "enabled": bool((st.get("xray") or {}).get("enabled"))}}


def _legacy_sub(st):
    return next((x for x in st["subs"] if x["id"] == "main"), None) or (st["subs"][0] if st["subs"] else None)


@app.get("/api/sub")
def get_sub_legacy(user: str = Depends(auth)):
    """Для старой (закэшированной) страницы: одна подписка в прежнем формате."""
    x = _legacy_sub(load_state()) or SUB_DEFAULTS
    return {"ok": True, **{k: x[k] for k in LEGACY_SUB_KEYS}}


@app.post("/api/sub")
def set_sub_legacy(body: dict, user: str = Depends(auth)):
    with LOCK:
        st = load_state()
        x = _legacy_sub(st)
        if x is None:
            x = {**SUB_DEFAULTS, "id": "main", "name": "Основная", "prefix": PREFIX}
            st["subs"].append(x)
        x["url"] = str(body.get("url", "")).strip()
        x["groups"] = _parse_groups(body.get("groups"))
        x["interval_h"] = max(0, int(body.get("interval_h") or 0))
        save_state(st)
    return {"ok": True, "message": "Настройки подписки сохранены"}


@app.post("/api/sub/update")
def sub_update_legacy(body: dict, user: str = Depends(auth)):
    x = _legacy_sub(load_state())
    if x is None:
        return {"ok": False, "error": "URL подписки не задан"}
    return update_subscription(restart=bool(body.get("restart", True)), dry=bool(body.get("dry", False)), sid=x["id"])


def _parse_groups(v):
    return [g.strip() for g in str(v or "proxy").split(",") if g.strip()] or ["proxy"]


@app.post("/api/subs")
def set_subs(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act == "info":
        res = sub_info_refresh(body.get("id"))
        bad = [r for r in res if not r["ok"]]
        return {"ok": not bad or len(bad) < len(res), "results": res,
                "message": "Данные подписок обновлены", "error": "; ".join(r["error"] for r in bad)}
    if act == "update":
        sid = body.get("id")
        return update_subscriptions([sid] if sid else None, restart=bool(body.get("restart", True)), dry=bool(body.get("dry", False)))
    with LOCK:
        st = load_state()
        if act == "save":
            name, url = str(body.get("name", "")).strip(), str(body.get("url", "")).strip()
            kind = "links" if body.get("kind") == "links" else "url"
            links = "\n".join(l.strip() for l in str(body.get("links") or "").splitlines() if l.strip())[:200000]
            if not name:
                return {"ok": False, "error": "Укажите имя подписки"}
            if kind == "links":
                url = ""
                good, bad = parse_subscription(links) if "://" in links else ([], 0)
                if not good:
                    return {"ok": False, "error": "Вставьте хотя бы одну ссылку вида vless://… (поддерживаются: "
                                                  + ", ".join(f"{p}://" for p in PARSERS) + ")"}
            elif not url.lower().startswith(("http://", "https://")):
                return {"ok": False, "error": "URL подписки должен начинаться с http:// или https://"}
            try:
                interval = max(0, int(body.get("interval_h") or 0))
            except ValueError:
                return {"ok": False, "error": "Автообновление: число часов"}
            sub = next((x for x in st["subs"] if x["id"] == body.get("id")), None) if body.get("id") else None
            if any(x["name"].lower() == name.lower() and x is not sub for x in st["subs"]):
                return {"ok": False, "error": "Подписка с таким именем уже есть"}
            if sub is None:
                prefix = str(body.get("prefix") or f"{name} · ")
                if len(prefix.strip()) < 2:
                    return {"ok": False, "error": "Префикс тегов слишком короткий"}
                if any(x["prefix"] == prefix for x in st["subs"]):
                    return {"ok": False, "error": "Такой префикс тегов уже используется другой подпиской"}
                try:
                    tags = [o.get("tag", "") for o in _cfg_read().get("outbounds", [])]
                except (OSError, ValueError):
                    tags = []
                clash = [t for t in tags if t.startswith(prefix)]
                if clash:
                    return {"ok": False, "error": f"Префикс «{prefix}» совпадает с уже существующими тегами ({clash[0]}…). Задайте другой префикс"}
                sub = {**SUB_DEFAULTS, "id": secrets.token_hex(3), "prefix": prefix}
                st["subs"].append(sub)
            sub.update(name=name, url=url, groups=_parse_groups(body.get("groups")), interval_h=interval if kind == "url" else 0,
                       ua=str(body.get("ua") or "").strip()[:200], adopt=bool(body.get("adopt")), kind=kind, links=links)
            if kind == "links":
                sub["info"] = None
            save_state(st)
            return {"ok": True, "id": sub["id"], "message": "Ключи сохранены" if kind == "links" else "Подписка сохранена"}

        if act == "delete":
            sub = next((x for x in st["subs"] if x["id"] == body.get("id")), None)
            if not sub:
                return {"ok": False, "error": "Подписка не найдена"}
            msg = f"Подписка «{sub['name']}» удалена"
            if body.get("remove_nodes"):
                try:
                    cfg = _cfg_read()
                except (OSError, ValueError) as e:
                    return {"ok": False, "error": f"Конфиг не прочитан: {e}"}
                others = [x["prefix"] for x in st["subs"] if x is not sub]
                bad_before = set(dangling_refs(cfg))
                merge_nodes(cfg, [], [], sub["prefix"], others)         # убирает узлы подписки и ссылки на них из групп
                broken = [x for x in dangling_refs(cfg) if x not in bad_before]
                if broken:
                    return {"ok": False, "error": "Узлы удалить нельзя: на них ведут правила маршрутизации: " + ", ".join(broken)}
                res = apply_config(json.dumps(cfg), "apply" if body.get("restart", True) else "save")
                if not res["ok"]:
                    return res
                msg += ", её узлы убраны из конфига"
            st["subs"] = [x for x in st["subs"] if x is not sub]
            save_state(st)
            return {"ok": True, "message": msg}
    raise HTTPException(400, "Недопустимое действие")


def sub_info_refresh(sid=None):
    """Только срок действия и трафик (заголовок subscription-userinfo): скачиваем подписку, конфиг не меняем."""
    subs = [x for x in load_state()["subs"] if x.get("url") and (not sid or x["id"] == sid)]
    res = []
    for sub in subs:                                # сеть — без LOCK, чтобы не задерживать остальные действия
        try:
            _LAST_HDRS.pop(sub["url"], None)
            fetch(sub["url"], sub.get("ua") or None)
            res.append({"id": sub["id"], "ok": True, "info": parse_userinfo(_LAST_HDRS.get(sub["url"]))})
        except Exception as e:
            res.append({"id": sub["id"], "ok": False, "error": f"{sub['name']}: {e}"})
    with LOCK:
        st = load_state()
        for r in res:
            x = next((q for q in st["subs"] if q["id"] == r["id"]), None)
            if x is not None:
                x["info_try"] = int(time.time())       # и при ошибке: следующая попытка не раньше чем через INFO_EVERY
                if r["ok"]:
                    x["info"] = r["info"] or {"checked": int(time.time())}
        save_state(st)
    return res


INFO_EVERY = 6 * 3600


def auto_loop():
    while True:
        time.sleep(60)
        try:
            st = load_state()
            due = [x["id"] for x in st["subs"] if x.get("interval_h") and x.get("url")
                   and time.time() - x.get("last_attempt", 0) >= x["interval_h"] * 3600]
            if due:
                update_subscriptions(due, restart=True, auto=True)
            for x in load_state()["subs"]:          # срок и трафик подписки — раз в 6 часов
                last = max((x.get("info") or {}).get("checked") or 0, x.get("info_try") or 0, x.get("last_update") or 0)
                if x.get("url") and time.time() - last >= INFO_EVERY:
                    sub_info_refresh(x["id"])
        except Exception:
            pass


def detect_service():
    """Имя установленной службы sing-box (sing-box, sing-box-client…); '' если ничего не нашли."""
    rc, out = run(["systemctl", "list-unit-files", "--no-legend", "--type=service", "sing-box*.service"])
    names = []
    for line in out.splitlines() if rc == 0 else []:
        parts = line.split()
        if parts and parts[0].endswith(".service") and "@" not in parts[0]:
            names.append(parts[0][:-len(".service")])
    if not names or "sing-box" in names:
        return "sing-box" if names else ""
    return names[0]


@app.on_event("startup")
def _startup():
    global BINARY, SERVICE
    os.makedirs(DATA, exist_ok=True)
    if "SBP_SERVICE" not in os.environ:       # имя службы не задано: берём установленную sing-box*.service
        found = detect_service()
        if found:
            SERVICE = found
    if "SBP_BINARY" not in os.environ:        # версию и проверки берём у того бинарника, что реально запускает служба
        b = service_binary()
        if b:
            BINARY = b
    presets_load_cache()                       # списки наборов, скачанные с GitHub раньше
    threading.Thread(target=auto_loop, daemon=True).start()
    threading.Thread(target=watch_code, daemon=True).start()
    threading.Thread(target=pu_loop, daemon=True).start()
    threading.Thread(target=fo_loop, daemon=True).start()
    threading.Thread(target=fb_loop, daemon=True).start()
    threading.Thread(target=traffic_loop, daemon=True).start()
    threading.Thread(target=presets_loop, daemon=True).start()
    threading.Thread(target=badge_loop, daemon=True).start()
    threading.Thread(target=mw_loop, daemon=True).start()
    threading.Thread(target=lambda: (time.sleep(5), migrate_presets(auto=True)), daemon=True).start()


# ------------------------------------------------- готовые наборы маршрутизации
PRESET_REV = 8           # увеличивайте при изменении списков; прежние списки добавляйте в PRESET_HISTORY
PRESETS = {
    "lan": {"t": "Локальные адреса (192.168.x.x, 10.x.x.x…)", "d": "direct",
            "r": [{"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]}]},
    "ru": {"t": "Российские домены (.ru, .su, .рф)", "d": "direct", "r": [{"domain_suffix": ["ru", "su", "xn--p1ai"]}]},
    "avito": {"t": "Авито (картинки и сайт напрямую)", "d": "direct", "r": [{"domain_suffix": ["avito.ru", "avito.st", "avito.com", "avito.tech"]}]},
    "youtube": {"t": "YouTube", "d": "proxy", "r": [{"domain_suffix": [
        "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com"]}]},
    "telegram": {"t": "Telegram", "d": "proxy", "r": [
        {"domain_suffix": ["telegram.org", "t.me", "telegram.me", "telegra.ph", "tdesktop.com", "telesco.pe", "cdn-telegram.org"]},
        {"ip_cidr": ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20", "185.76.151.0/24"]}]},
    "ai": {"t": "ChatGPT / OpenAI / Claude", "d": "proxy", "r": [{"domain_suffix": ["openai.com", "chatgpt.com", "chat.com", "chatgpt.site", "oaistatic.com", "oaistatsig.com", "oaiusercontent.com", "openai.org", "sora.com", "crixet.com", "openai.com.cdn.cloudflare.net", "openaiapi-site.azureedge.net", "openaiassets.blob.core.windows.net", "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net", "openaicom.imgix.net", "openaicomproductionae4b.blob.core.windows.net", "production-openaicom-storage.azureedge.net", "chatgpt.livekit.cloud", "host.livekit.cloud", "turn.livekit.cloud", "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de", "claude.app", "claude.dev", "claude.site", "ant.dev", "anthropic.team", "servd-anthropic-website.b-cdn.net", "intercomcdn.com", "intercom.io"]}]},
    "gemini": {"t": "Gemini / AI Studio / NotebookLM", "d": "proxy", "r": [{"domain_suffix": ["gemini.google.com", "gemini.google", "gemini.gstatic.com", "geminiweb-pa.clients.google.com", "geminiweb-pa.clients6.google.com", "bard.google.com", "generativelanguage.googleapis.com", "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "aistudio.google.com", "ai.studio", "ai.google.dev", "makersuite.google.com", "generativeai.google", "alkalicore-pa.clients6.google.com", "alkalimakersuite-pa.clients6.google.com", "webchannel-alkalimakersuite-pa.clients6.google.com", "appsgenaiserver-pa.clients.google.com", "appsgenaiserver-pa.clients6.google.com", "appsgenaiserver-pa.googleapis.com", "cloudaicompanion.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "aida.googleapis.com", "notebooklm.google.com", "notebooklm.google", "notebook.google.com", "notebook.google", "notebooklm-pa.googleapis.com", "notebooklm.googleapis.com", "labstailwind.pa.googleapis.com", "jules.google.com", "jules.google", "labs.google", "labs.google.com", "flow.google", "flow.google.com", "aisandbox-pa.googleapis.com", "opal.google", "opal.google.com", "antigravity.google", "antigravity-pa.googleapis.com", "antigravity.googleapis.com", "antigravity-unleash.goog", "stitch.withgoogle.com", "deepmind.google", "deepmind.com", "www.gstatic.com", "fonts.gstatic.com", "googleusercontent.com", "fonts.googleapis.com", "recaptcha.net", "analytics.google.com", "google.ru", "clients6.google.com", "speechs3proto2-pa.googleapis.com", "accounts.google.com", "ogs.google.com", "play.google.com", "www.google.com", "apis.google.com", "ssl.gstatic.com", "csp.withgoogle.com", "ogads-pa.googleapis.com", "content-push.googleapis.com", "oauth2.googleapis.com", "oauthaccountmanager.googleapis.com", "accountcapabilities-pa.googleapis.com", "growth-pa.googleapis.com", "notifications-pa.googleapis.com", "signaler-pa.googleapis.com"]}]},
    "google": {"t": "Весь Google (вход, поиск, сервисы) — необязательный", "d": "proxy", "r": [{"domain_suffix": ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "withgoogle.com", "google-analytics.com", "googletagmanager.com", "googlesyndication.com", "gvt1.com", "gvt2.com", "google.ru"]}]},
    "kimi": {"t": "Kimi (Moonshot AI)", "d": "proxy", "r": [{"domain_suffix": ["kimi.ai", "kimi.com", "moonshot.ai", "moonshot.cn"]}]},
    "google_ip": {"t": "Google по IP-адресам (push-сервисы, приложения) — необязательный", "d": "proxy", "r": [{"ip_cidr": ["74.125.0.0/16", "64.233.160.0/19", "108.177.0.0/17", "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19"]}]},
    "discord": {"t": "Discord", "d": "proxy", "r": [{"domain_suffix": [
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]}]},
    "meta": {"t": "Instagram / Facebook / WhatsApp / Threads", "d": "proxy", "r": [{"domain_suffix": [
        "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "whatsapp.com", "whatsapp.net", "threads.net"]}]},
    "twitter": {"t": "X (Twitter)", "d": "proxy", "r": [{"domain_suffix": ["twitter.com", "x.com", "twimg.com", "t.co"]}]},
    "netflix": {"t": "Netflix", "d": "proxy", "r": [{"domain_suffix": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]}]},
    "spotify": {"t": "Spotify", "d": "proxy", "r": [{"domain_suffix": ["spotify.com", "scdn.co", "spotifycdn.com"]}]},
    "reddit": {"t": "Reddit", "d": "proxy", "r": [{"domain_suffix": [
        "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "reddituploads.com", "redditinc.com"]}]},
}
# прежние версии списков: {id набора: {поле: [[старый список], …]}}. Правило с таким списком при обновлении получит новый.
PRESET_HISTORY = {"ai": {"domain_suffix": [["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai"], ["openai.com", "chatgpt.com", "chat.com", "chatgpt.site", "oaistatic.com", "oaistatsig.com", "oaiusercontent.com", "openai.org", "sora.com", "crixet.com", "openai.com.cdn.cloudflare.net", "openaiapi-site.azureedge.net", "openaiassets.blob.core.windows.net", "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net", "openaicom.imgix.net", "openaicomproductionae4b.blob.core.windows.net", "production-openaicom-storage.azureedge.net", "chatgpt.livekit.cloud", "host.livekit.cloud", "turn.livekit.cloud", "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de", "claude.app", "claude.dev", "claude.site", "ant.dev", "anthropic.team", "servd-anthropic-website.b-cdn.net"]]}, "gemini": {"domain_suffix": [["gemini.google.com", "gemini.google", "gemini.gstatic.com", "geminiweb-pa.clients.google.com", "geminiweb-pa.clients6.google.com", "bard.google.com", "generativelanguage.googleapis.com", "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "aistudio.google.com", "ai.studio", "ai.google.dev", "makersuite.google.com", "generativeai.google", "alkalicore-pa.clients6.google.com", "alkalimakersuite-pa.clients6.google.com", "webchannel-alkalimakersuite-pa.clients6.google.com", "appsgenaiserver-pa.clients.google.com", "appsgenaiserver-pa.clients6.google.com", "appsgenaiserver-pa.googleapis.com", "cloudaicompanion.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "aida.googleapis.com", "notebooklm.google.com", "notebooklm.google", "notebook.google.com", "notebook.google", "notebooklm-pa.googleapis.com", "notebooklm.googleapis.com", "labstailwind.pa.googleapis.com", "jules.google.com", "jules.google", "labs.google", "labs.google.com", "flow.google", "flow.google.com", "aisandbox-pa.googleapis.com", "opal.google", "opal.google.com", "antigravity.google", "antigravity-pa.googleapis.com", "antigravity.googleapis.com", "antigravity-unleash.goog", "stitch.withgoogle.com", "deepmind.google", "deepmind.com"], ["gemini.google.com", "gemini.google", "gemini.gstatic.com", "geminiweb-pa.clients.google.com", "geminiweb-pa.clients6.google.com", "bard.google.com", "generativelanguage.googleapis.com", "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "aistudio.google.com", "ai.studio", "ai.google.dev", "makersuite.google.com", "generativeai.google", "alkalicore-pa.clients6.google.com", "alkalimakersuite-pa.clients6.google.com", "webchannel-alkalimakersuite-pa.clients6.google.com", "appsgenaiserver-pa.clients.google.com", "appsgenaiserver-pa.clients6.google.com", "appsgenaiserver-pa.googleapis.com", "cloudaicompanion.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "aida.googleapis.com", "notebooklm.google.com", "notebooklm.google", "notebook.google.com", "notebook.google", "notebooklm-pa.googleapis.com", "notebooklm.googleapis.com", "labstailwind.pa.googleapis.com", "jules.google.com", "jules.google", "labs.google", "labs.google.com", "flow.google", "flow.google.com", "aisandbox-pa.googleapis.com", "opal.google", "opal.google.com", "antigravity.google", "antigravity-pa.googleapis.com", "antigravity.googleapis.com", "antigravity-unleash.goog", "stitch.withgoogle.com", "deepmind.google", "deepmind.com", "www.gstatic.com", "fonts.gstatic.com", "googleusercontent.com", "fonts.googleapis.com", "recaptcha.net", "analytics.google.com", "google.ru", "clients6.google.com", "speechs3proto2-pa.googleapis.com"]]}}
PRESET_BUILTIN_REV = PRESET_REV          # наборы, вшитые в эту версию панели

# Свежие списки наборов лежат в репозитории (presets.json) и скачиваются отдельно от панели — раз в 2 часа и по кнопке.
# Скачивание только обновляет списки в панели; в конфиг они попадают по кнопке «Обновить списки наборов».
PRESETS_URL = "https://raw.githubusercontent.com/maxhoney920/singbox-panel/main/presets.json"
PRESETS_FILE = os.path.join(DATA, "presets.json")
PRESETS_EVERY = 2 * 3600
PRESET_FIELDS = ("domain_suffix", "domain", "domain_keyword", "ip_cidr")
_presets = {"source": "встроенные", "checked": 0, "error": ""}


def presets_validate(d):
    """Проверяет присланные наборы: только простые правила по доменам/подсетям, разумные размеры."""
    if not isinstance(d, dict) or not isinstance(d.get("rev"), int) or not isinstance(d.get("presets"), dict):
        raise ValueError("нет полей rev/presets")
    out, hist = {}, {}
    for pid, P in d["presets"].items():
        if not re.fullmatch(r"[a-z0-9_-]{1,32}", str(pid)) or not isinstance(P, dict):
            raise ValueError(f"неверный id набора {pid!r}")
        t, d_ = str(P.get("t", ""))[:100], P.get("d")
        if not t or d_ not in ("direct", "proxy") or not isinstance(P.get("r"), list) or not 0 < len(P["r"]) <= 10:
            raise ValueError(f"набор {pid}: нужны t, d (direct/proxy) и r")
        rules = []
        for r in P["r"]:
            if not isinstance(r, dict) or len(r) != 1 or next(iter(r)) not in PRESET_FIELDS:
                raise ValueError(f"набор {pid}: правило должно содержать одно поле из {', '.join(PRESET_FIELDS)}")
            f, vals = next(iter(r.items()))
            if not isinstance(vals, list) or not 0 < len(vals) <= 2000 or not all(isinstance(v, str) and 0 < len(v) <= 253 for v in vals):
                raise ValueError(f"набор {pid}: неверный список {f}")
            rules.append({f: list(vals)})
        out[pid] = {"t": t, "d": d_, "r": rules}
        if P.get("t_en"):
            out[pid]["t_en"] = str(P["t_en"])[:100]
    for pid, H in (d.get("history") or {}).items():
        if pid in out and isinstance(H, dict):
            hist[pid] = {f: [list(map(str, l)) for l in ls if isinstance(l, list)] for f, ls in H.items()
                         if f in PRESET_FIELDS and isinstance(ls, list)}
    return d["rev"], out, hist


def presets_apply(rev, presets, hist, source):
    """Заменяет списки наборов в памяти. Прежние списки попадают в историю, чтобы правила из них узнавались."""
    global PRESETS, PRESET_HISTORY, PRESET_REV
    merged = {pid: {f: [list(l) for l in ls] for f, ls in H.items()} for pid, H in PRESET_HISTORY.items()}
    for pid, H in hist.items():
        for f, ls in H.items():
            dst = merged.setdefault(pid, {}).setdefault(f, [])
            dst += [l for l in ls if sorted(l) not in [sorted(x) for x in dst]]
    for pid, P in PRESETS.items():                 # старые списки этой панели → в историю
        for pr in P["r"]:
            f = next(iter(pr))
            new = next((q[f] for q in (presets.get(pid) or {}).get("r", []) if f in q), None)
            if new is not None and sorted(new) != sorted(pr[f]):
                dst = merged.setdefault(pid, {}).setdefault(f, [])
                if sorted(pr[f]) not in [sorted(x) for x in dst]:
                    dst.append(list(pr[f]))
    PRESETS, PRESET_HISTORY, PRESET_REV = presets, merged, rev
    _presets["source"] = source


def presets_load_cache():
    try:
        with open(PRESETS_FILE) as f:
            rev, p, h = presets_validate(json.load(f))
    except (OSError, ValueError, TypeError):
        return
    if rev > PRESET_REV:
        presets_apply(rev, p, h, "GitHub (сохранённые)")


def presets_fetch():
    """Скачивает presets.json с GitHub; если там версия новее — обновляет списки в панели (конфиг не трогает)."""
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    op.addheaders = [("User-Agent", "singbox-panel/" + APP_VERSION)]
    _presets["checked"] = int(time.time())
    try:
        with op.open(PRESETS_URL, timeout=30) as r:
            raw = r.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("файл больше 2 МБ")
        rev, p, h = presets_validate(json.loads(raw.decode("utf-8")))
    except (OSError, ValueError, TypeError) as e:
        _presets["error"] = f"Не удалось получить наборы с GitHub: {e}"
        return {"ok": False, "error": _presets["error"]}
    _presets["error"] = ""
    if rev <= PRESET_REV:
        return {"ok": True, "updated": False, "message": f"Списки наборов актуальны (версия {PRESET_REV})"}
    with LOCK:
        presets_apply(rev, p, h, "GitHub")
        try:
            os.makedirs(DATA, exist_ok=True)
            _write_bytes(PRESETS_FILE, raw)
        except OSError:
            pass
    return {"ok": True, "updated": True, "message": f"Загружены списки наборов версии {rev}. "
            "Если в конфиге есть правила из прежних списков, нажмите «Обновить списки наборов»"}


def presets_loop():
    time.sleep(random.randint(60, 600))
    while True:
        if time.time() - _presets["checked"] >= PRESETS_EVERY:
            try:
                presets_fetch()
            except Exception:
                traceback.print_exc()
        time.sleep(600)


def _preset_rule_field(rule):
    keys = set(rule) - {"action", "outbound"}
    return next(iter(keys)) if len(keys) == 1 and isinstance(rule.get(next(iter(keys))), list) else None


def preset_label(rule):
    """Название набора, если правило в точности совпадает с текущим или прежним списком набора."""
    f = _preset_rule_field(rule) if isinstance(rule, dict) else None
    if not f:
        return None
    cur = set(map(str, rule[f]))
    for pid, P in PRESETS.items():
        for pr in P["r"]:
            if f in pr and (cur == set(pr[f]) or any(cur == set(o) for o in PRESET_HISTORY.get(pid, {}).get(f, []))):
                return pid, P["t"], cur == set(pr[f])
    return None


def migrate_presets(auto=False):
    """Обновляет в конфиге правила, созданные из готовых наборов прежних версий панели (направление сохраняется)."""
    with LOCK:
        st = load_state()
        if auto and st.get("preset_rev", 0) >= PRESET_BUILTIN_REV:     # сами — только после обновления панели
            return {"ok": True, "message": "Наборы уже актуальны", "changed": 0}
        try:
            cfg = _cfg_read()
        except (OSError, ValueError):
            return {"ok": False, "error": "Конфиг не прочитан", "changed": 0}
        n = 0
        for r in (cfg.get("route") or {}).get("rules", []) or []:
            lab = preset_label(r)
            if lab and not lab[2]:
                f = _preset_rule_field(r)
                new = next(pr[f] for pr in PRESETS[lab[0]]["r"] if f in pr)
                r[f] = list(new)
                n += 1
        res = {"ok": True, "message": "Наборы уже актуальны", "changed": 0}
        if n:
            _lan_first((cfg.get("route") or {}).get("rules", []) or [])
            res = apply_config(json.dumps(cfg), "apply" if not (auto and not _active()) else "save")
            res["changed"] = n if res.get("ok") else 0
            if res.get("ok"):
                res["message"] = f"Обновлено правил из наборов: {n}. " + res.get("message", "")
        if res.get("ok"):
            st["preset_rev"] = PRESET_BUILTIN_REV
            save_state(st)
        return res


def _is_p2p(r):
    return isinstance(r, dict) and r.get("protocol") in (["bittorrent"], "bittorrent") and not (set(r) - {"protocol", "action", "outbound"})


@app.post("/api/p2p")
def p2p_toggle(body: dict, user: str = Depends(auth)):
    """Постоянное правило: BitTorrent → direct. Сразу записывается в конфиг и применяется."""
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        route = cfg.setdefault("route", {})
        rules = route["rules"] = [r for r in route.get("rules", []) or [] if not _is_p2p(r)]
        if body.get("enable"):
            direct = next((o["tag"] for o in cfg.get("outbounds", []) if o.get("type") == "direct" and o.get("tag")), None)
            if not direct:
                direct = "direct"
                cfg.setdefault("outbounds", []).append({"type": "direct", "tag": direct})
            new = (parse_ver(sb_version()) or (1, 12, 0)) >= (1, 11, 0)
            if new:
                if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
                    rules.insert(0, {"action": "sniff"})
            else:
                for ib in cfg.get("inbounds", []) or []:
                    if ib.get("type") in ("tun", "mixed"):
                        ib["sniff"] = True
            idx = _lead_idx(rules)
            rules.insert(idx, {"protocol": ["bittorrent"], **({"action": "route"} if new else {}), "outbound": direct})
        return apply_config(json.dumps(cfg), "apply")


SELF_TAG = "direct-local"


def _is_self_rule(r):
    """Правило «к собственным адресам устройства — через loopback» (см. localself_*)."""
    return isinstance(r, dict) and r.get("outbound") == SELF_TAG and "ip_cidr" in r


def _lead_idx(rules):
    """Индекс, с которого идут обычные правила: перед ним служебные sniff / hijack-dns / resolve и правило «Xray напрямую»."""
    i = 0
    while i < len(rules) and isinstance(rules[i], dict) and (rules[i].get("action") in ("sniff", "hijack-dns", "resolve") or _is_xray_rule(rules[i]) or _is_self_rule(rules[i]) or _is_block_rule(rules[i])):
        i += 1
    return i


def _is_lan_rule(r):
    """Правило «локальная сеть напрямую»: ip_cidr с частными подсетями (из кнопки TUN или набора «Локальные адреса»)."""
    if not isinstance(r, dict) or set(r) - {"ip_cidr", "action", "outbound"} or not isinstance(r.get("ip_cidr"), list):
        return False
    return set(r["ip_cidr"]) in (set(PRIVATE_NETS), set(PRESETS["lan"]["r"][0]["ip_cidr"]))


def _lan_first(rules):
    """Правила локальной сети идут первыми (после sniff/hijack-dns/resolve): доменные наборы не должны их перехватывать."""
    lan = [r for r in rules if _is_lan_rule(r)]
    if not lan:
        return
    rest = [r for r in rules if not _is_lan_rule(r)]
    i = _lead_idx(rest)
    rules[:] = rest[:i] + lan + rest[i:]


# ------------------------------------------------- службы этого же устройства через прокси-порты (Docker, Lampa и т.п.)
# direct-выход sing-box привязан к сетевой карте (auto_detect_interface), а опубликованные порты Docker
# через такую привязку не отвечают (даже по 127.0.0.1) — клиент прокси получает 502. Запросы к собственным
# адресам устройства уходят на 127.0.0.1 отдельным direct-выходом, привязанным к lo.
_lsc = {"t": 0.0, "v": None}


def localself_cidrs(nets=None):
    nets = local_v4_nets() if nets is None else nets
    ips = sorted({str(x.ip) + "/32" for n, x in nets if not n.startswith(("tun", "sing")) and n != "lo" and not str(x.ip).startswith("127.")})
    return ips + ["127.0.0.0/8"]


def localself_view(cfg, nets=None):
    ver = parse_ver(sb_version()) or (1, 12, 0)
    rule = next((r for r in (cfg.get("route") or {}).get("rules", []) if _is_self_rule(r)), None)
    v = {"supported": ver >= (1, 11, 0), "enabled": bool(rule), "stale": False}
    if rule:
        v["stale"] = set(rule.get("ip_cidr") or []) != set(localself_cidrs(nets))
    return v


def localself_cached():
    if time.time() - _lsc["t"] > 30:
        try:
            _lsc["v"] = localself_view(_cfg_read())
        except (OSError, ValueError, AttributeError):
            _lsc["v"] = None
        _lsc["t"] = time.time()
    return _lsc["v"]


@app.get("/api/localself")
def localself_get(user: str = Depends(auth)):
    try:
        v = localself_view(_cfg_read())
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
    return {"ok": True, **v, "cidrs": localself_cidrs()}


@app.post("/api/localself")
def localself_set(body: dict, user: str = Depends(auth)):
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        if (parse_ver(sb_version()) or (1, 12, 0)) < (1, 11, 0):
            return {"ok": False, "error": "Нужен sing-box 1.11 или новее"}
        route = cfg.setdefault("route", {})
        rules = route.setdefault("rules", [])
        rules[:] = [r for r in rules if not _is_self_rule(r)]
        outs = cfg.setdefault("outbounds", [])
        if body.get("enable"):
            if not any(o.get("tag") == SELF_TAG for o in outs):
                outs.append({"type": "direct", "tag": SELF_TAG, "bind_interface": "lo"})
            rules.insert(_lead_idx(rules), {"ip_cidr": localself_cidrs(), "action": "route", "outbound": SELF_TAG, "override_address": "127.0.0.1"})
            msg = "Запросы к службам этого устройства пойдут через loopback"
        else:
            if not any(r.get("outbound") == SELF_TAG for r in rules if isinstance(r, dict)):
                outs[:] = [o for o in outs if o.get("tag") != SELF_TAG]
            msg = "Правило для служб этого устройства убрано"
        _lsc["t"] = 0.0
        res = apply_config(json.dumps(cfg), "apply")
    if isinstance(res, dict) and res.get("ok") and not res.get("message"):
        res["message"] = msg
    return res


# ------------------------------------------------- списки «Россия напрямую» (rule_set geosite-ru / geoip-ru)
# Без cache_file sing-box НЕ ЗАПУСКАЕТСЯ, если удалённые списки не скачались (при каждом перезапуске),
# поэтому кнопка всегда включает кэш, а запуск после применения проверяется отдельно, с откатом.
RU_RS_BASE = "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/"
RU_RS = {"geosite-ru": RU_RS_BASE + "geosite-category-ru.srs", "geoip-ru": RU_RS_BASE + "geoip-ru.srs"}


def _is_rs_rule(r):
    return (isinstance(r, dict) and set(r) - {"action"} == {"rule_set", "outbound"}
            and isinstance(r["rule_set"], list) and set(r["rule_set"]) == set(RU_RS))


def rs_detour(cfg):
    """Через какой выход скачивать списки: «proxy» или итоговый выход маршрута; нет прокси — напрямую."""
    tags = {o.get("tag"): o for o in cfg.get("outbounds") or [] if isinstance(o, dict)}
    for t in ("proxy", (cfg.get("route") or {}).get("final")):
        if t in tags and tags[t].get("type") not in ("direct", "block", "dns"):
            return t
    return None


def rs_entry(tag, cfg, ver, url=None):
    e = {"tag": tag, "type": "remote", "format": "binary", "url": url or RU_RS[tag], "update_interval": "1d"}
    d = rs_detour(cfg)
    if d:
        if ver >= (1, 14, 0):
            e["http_client"] = {"detour": d}          # download_detour в 1.14 устарел
        else:
            e["download_detour"] = d
    return e


def _ru_direct_tags(cfg):
    return {o["tag"] for o in cfg.get("outbounds") or [] if isinstance(o, dict) and o.get("type") == "direct" and o.get("tag") and o["tag"] != SELF_TAG}


def _ru_pure(r, direct):
    """Правило целиком «российское» и ведёт напрямую: его перекрывают списки Chocolate4U ru-direct.
    Узко и по-честному: набор «Российские домены (.ru, .su, .рф)», старые geoip/geosite ru и отдельные правила только по тегам geosite-ru/geoip-ru."""
    if not isinstance(r, dict) or _is_rs_rule(r) or r.get("outbound") not in direct or r.get("action", "route") != "route":
        return False
    keys = set(r) - {"action", "outbound"}
    if not keys:
        return False
    sfx = set(PRESETS["ru"]["r"][0]["domain_suffix"])
    for k in keys:
        v = r[k] if isinstance(r[k], list) else [r[k]]
        ok = bool(v) and ((k == "domain_suffix" and set(v) == sfx) or (k == "geoip" and set(v) <= {"ru"}) or
                          (k == "geosite" and set(v) <= {"ru", "category-ru"}) or (k == "rule_set" and set(v) <= set(RU_RS)))
        if not ok:
            return False
    return True


def rs_other_ru(cfg):
    """[(индекс, правило)] остальных российских правил (DNS-правила не трогаем — у них другая задача)."""
    direct = _ru_direct_tags(cfg)
    return [(i, r) for i, r in enumerate((cfg.get("route") or {}).get("rules") or []) if _ru_pure(r, direct)]


def _rs_used(cfg):
    """Какие из наших тегов используют другие правила (маршруты и DNS), кроме самого правила ru-direct."""
    others = [r for r in (cfg.get("route") or {}).get("rules") or [] if not _is_rs_rule(r)] + list((cfg.get("dns") or {}).get("rules") or [])
    return {t for t in RU_RS if any(f'"{t}"' in json.dumps(r, ensure_ascii=False) for r in others)}


def rs_view(cfg):
    ver = parse_ver(sb_version()) or (1, 12, 0)
    route = cfg.get("route") or {}
    have = {r.get("tag") for r in route.get("rule_set") or [] if isinstance(r, dict)} & set(RU_RS)
    rule = any(_is_rs_rule(r) for r in route.get("rules") or [])
    on = rule and have == set(RU_RS)
    orphan = have - _rs_used(cfg)                 # объявлены, но ни одно правило не использует — остатки
    cf = (cfg.get("experimental") or {}).get("cache_file")
    return {"supported": ver >= (1, 8, 0), "enabled": on, "partial": (rule and not on) or (not rule and bool(orphan)),
            "orphans": sorted(orphan) if not rule else [], "cache": bool(isinstance(cf, dict) and cf.get("enabled")), "detour": rs_detour(cfg),
            "remove": [{"i": i, "rule": json.dumps(r, ensure_ascii=False)} for i, r in rs_other_ru(cfg)],
            "saved": sum(len(b) for b in load_state().get("rs_removed") or [])}


def rs_enable(cfg, ver):
    route = cfg.setdefault("route", {})
    sets = route.setdefault("rule_set", [])
    have = {r.get("tag") for r in sets if isinstance(r, dict)}
    for tag in RU_RS:
        if tag not in have:
            sets.append(rs_entry(tag, cfg, ver))
    outs = cfg.setdefault("outbounds", [])
    direct = next((o["tag"] for o in outs if isinstance(o, dict) and o.get("type") == "direct" and o.get("tag") and o["tag"] != SELF_TAG), None)
    if not direct:
        direct = "direct"
        outs.append({"type": "direct", "tag": direct})
    rules = route.setdefault("rules", [])
    drop = rs_other_ru(cfg)
    gone = {i for i, _ in drop}
    rules[:] = [r for i, r in enumerate(rules) if i not in gone]
    if not any(_is_rs_rule(r) for r in rules):               # в конец: наборы и ваши правила выше имеют приоритет
        rules.append({"rule_set": ["geoip-ru", "geosite-ru"], **({"action": "route"} if ver >= (1, 11, 0) else {}), "outbound": direct})
    exp = cfg.setdefault("experimental", {})
    if not isinstance(exp.get("cache_file"), dict):
        exp["cache_file"] = {}
    exp["cache_file"]["enabled"] = True
    return [{"i": i, "rule": r} for i, r in drop]


def rs_restore(cfg, batches):
    """Возвращает убранные при включении правила на прежние места (последняя партия — первой)."""
    rules = cfg.setdefault("route", {}).setdefault("rules", [])
    for batch in reversed(batches or []):
        for item in sorted(batch, key=lambda x: x["i"]):
            if item["rule"] not in rules:                 # правило могли вернуть вручную — не дублируем
                rules.insert(min(item["i"], len(rules)), item["rule"])


def rs_disable(cfg, batches=None):
    """Убирает правило ru-direct, возвращает убранные при включении правила и снимает каждый список, который больше никому не нужен.
    Возвращает True, если какой-то список оставлен (его используют другие правила — свои, DNS или возвращённые)."""
    route = cfg.setdefault("route", {})
    rules = route.setdefault("rules", [])
    rules[:] = [r for r in rules if not _is_rs_rule(r)]
    rs_restore(cfg, batches)
    used = _rs_used(cfg)
    if "rule_set" in route:
        route["rule_set"] = [x for x in route["rule_set"] if not (isinstance(x, dict) and x.get("tag") in RU_RS and x["tag"] not in used and x.get("url") == RU_RS[x["tag"]])]
        if not route["rule_set"]:
            del route["rule_set"]
    return bool(used)


def sb_wait_started(since, timeout=45):
    """Ждёт, пока sing-box после перезапуска пройдёт загрузку списков: 'ok' (запущен) или 'fail' (упал)."""
    t0, st = time.time(), ""
    while time.time() - t0 < timeout:
        time.sleep(1)
        st = run(["systemctl", "show", SERVICE, "-p", "ActiveState"], timeout=10)[1].split("=", 1)[-1].strip()
        if st not in ("active", "activating"):
            return "fail"
        log = run(["journalctl", "-u", SERVICE, "--since", f"@{int(since)}", "--no-pager", "-o", "cat"], timeout=15)[1]
        if "FATAL" in log:
            return "fail"
        if "sing-box started" in log:
            return "ok"
    return "ok" if st == "active" else "fail"


@app.get("/api/ruleset")
def ruleset_get(user: str = Depends(auth)):
    try:
        return {"ok": True, **rs_view(_cfg_read())}
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}


@app.post("/api/ruleset")
def ruleset_set(body: dict, user: str = Depends(auth)):
    enable = bool(body.get("enable"))
    with LOCK:
        try:
            cfg = _cfg_read()
            old_text = open(CONFIG, encoding="utf-8").read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        ver = parse_ver(sb_version()) or (1, 12, 0)
        if ver < (1, 8, 0):
            return {"ok": False, "error": "Нужен sing-box 1.8 или новее"}
        removed, kept, batches = [], False, load_state().get("rs_removed") or []
        if enable:
            removed = rs_enable(cfg, ver)
        else:
            kept = rs_disable(cfg, batches)
        t0 = time.time()
        res = apply_config(json.dumps(cfg), "apply")
    if not isinstance(res, dict) or not res.get("ok"):
        return res
    if enable and sb_wait_started(t0) != "ok":
        tail = run(["journalctl", "-u", SERVICE, "-n", "12", "--no-pager", "-o", "cat"])[1]
        with LOCK:
            apply_config(old_text, "apply")
        return {"ok": False, "error": "sing-box не запустился: не скачались списки (проверьте, что сервер «proxy» работает и GitHub доступен через него). Прежний конфиг восстановлен.\n\n" + tail}
    with LOCK:
        st = load_state()
        if enable and removed:
            st["rs_removed"] = (st.get("rs_removed") or []) + [removed]
            save_state(st)
        elif not enable and st.get("rs_removed"):
            st.pop("rs_removed", None)
            save_state(st)
    if enable:
        msg = "Chocolate4U ru-direct включён: российские домены и адреса идут напрямую" + (f". Убрано других российских правил: {len(removed)}" if removed else "")
    else:
        msg = "Chocolate4U ru-direct убран" + (f". Возвращено правил: {sum(len(b) for b in batches)}" if batches else "") + (". Списки оставлены: их используют другие правила" if kept else "")
    return {"ok": True, "message": msg}


# ------------------------------------------- блокировка рекламы и выбранных сайтов (только по кнопкам)
BLK_ADS_TAG = "ads-block"
BLK_ADS_URL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"
BLK_MAX = 1000
_BLK_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def _is_block_rule(r):
    """Правило блокировки (reject) по набору или по доменам: стоит в начале списка, выше выбора маршрута."""
    return (isinstance(r, dict) and r.get("action") == "reject" and ("rule_set" in r or "domain_suffix" in r)
            and set(r) <= {"action", "rule_set", "domain_suffix"})


def _is_ads_rule(r):
    return _is_block_rule(r) and r.get("rule_set") == [BLK_ADS_TAG] and "domain_suffix" not in r


def blk_norm(text):
    """Список сайтов из текста или списка: домен, адрес страницы или «*.домен» → домен. Возвращает (список, ошибки)."""
    if isinstance(text, str):
        items = [w for ln in text.splitlines() for w in ln.split("#")[0].replace(",", " ").replace(";", " ").split()]
    else:
        items = [str(x) for x in text or []]
    out, bad = [], []
    for raw in items:
        h = raw.strip().lower()
        if not h or h.startswith("#"):
            continue
        if "://" in h:
            h = urllib.parse.urlsplit(h).hostname or ""
        h = h.split("/")[0].split("?")[0].split(":")[0].lstrip("*.").strip(".")
        try:
            h = h.encode("idna").decode("ascii") if h else h
        except UnicodeError:
            bad.append(raw)
            continue
        if not _BLK_HOST.match(h):
            bad.append(raw)
        elif h not in out:
            out.append(h)
    return out, bad


def blk_protected(st, hosts):
    """Домены, которые нельзя блокировать: подписки и источники обновлений (иначе панель потеряет серверы и обновления)."""
    prot = {"github.com", "githubusercontent.com"}
    for sub in st.get("subs") or []:
        h = urllib.parse.urlsplit(str(sub.get("url") or "")).hostname
        if h:
            prot.add(h.lower())
    return [d for d in hosts if any(p == d or p.endswith("." + d) for p in prot)]


def blk_view(cfg):
    ver = parse_ver(sb_version()) or (1, 12, 0)
    route = cfg.get("route") or {}
    have = any(isinstance(x, dict) and x.get("tag") == BLK_ADS_TAG for x in route.get("rule_set") or [])
    rule = any(_is_ads_rule(r) for r in route.get("rules") or [])
    st = load_state().get("block") or {}
    applied = st.get("applied") or []
    sites_on = bool(applied) and any(_is_block_rule(r) and "domain_suffix" in r and set(r["domain_suffix"]) == set(applied) for r in route.get("rules") or [])
    cf = (cfg.get("experimental") or {}).get("cache_file")
    return {"supported": ver >= (1, 11, 0), "ads": rule and have, "ads_partial": rule != have,
            "sites": st.get("sites") or [], "sites_enabled": sites_on, "cache": bool(isinstance(cf, dict) and cf.get("enabled")),
            "detour": rs_detour(cfg), "max": BLK_MAX}


def blk_ads_off(cfg):
    route = cfg.setdefault("route", {})
    rules = route.setdefault("rules", [])
    rules[:] = [r for r in rules if not _is_ads_rule(r)]
    used = any(f'"{BLK_ADS_TAG}"' in json.dumps(r, ensure_ascii=False) for r in list(rules) + list((cfg.get("dns") or {}).get("rules") or []))
    if "rule_set" in route and not used:
        route["rule_set"] = [x for x in route["rule_set"] if not (isinstance(x, dict) and x.get("tag") == BLK_ADS_TAG and x.get("url") == BLK_ADS_URL)]
        if not route["rule_set"]:
            del route["rule_set"]


def blk_ads_on(cfg, ver):
    route = cfg.setdefault("route", {})
    sets = route.setdefault("rule_set", [])
    if not any(isinstance(x, dict) and x.get("tag") == BLK_ADS_TAG for x in sets):
        sets.append(rs_entry(BLK_ADS_TAG, cfg, ver, BLK_ADS_URL))
    rules = route.setdefault("rules", [])
    if not any(_is_ads_rule(r) for r in rules):
        rules.insert(_lead_idx(rules), {"rule_set": [BLK_ADS_TAG], "action": "reject"})
    exp = cfg.setdefault("experimental", {})
    if not isinstance(exp.get("cache_file"), dict):
        exp["cache_file"] = {}
    exp["cache_file"]["enabled"] = True


def blk_sites_off(cfg, applied):
    rules = cfg.setdefault("route", {}).setdefault("rules", [])
    rules[:] = [r for r in rules if not (_is_block_rule(r) and "domain_suffix" in r and "rule_set" not in r and set(r["domain_suffix"]) == set(applied or []))]


@app.get("/api/block")
def block_get(user: str = Depends(auth)):
    try:
        return {"ok": True, **blk_view(_cfg_read())}
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}


@app.post("/api/block")
def block_set(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act not in ("ads", "sites"):
        raise HTTPException(400, "Неизвестное действие")
    enable = bool(body.get("enable"))
    with LOCK:
        try:
            cfg = _cfg_read()
            old_text = open(CONFIG, encoding="utf-8").read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        ver = parse_ver(sb_version()) or (1, 12, 0)
        if enable and ver < (1, 11, 0):
            return {"ok": False, "error": "Для блокировки нужен sing-box 1.11 или новее (действие reject)"}
        st = load_state()
        blk = dict(st.get("block") or {})
        applied = blk.get("applied") or []
        sites = None
        if act == "sites":
            sites, bad = blk_norm(body["sites"]) if "sites" in body else (blk.get("sites") or [], [])
            if bad:
                return {"ok": False, "error": "Не похоже на домен: " + ", ".join(bad[:5]) + (" …" if len(bad) > 5 else "")}
            if len(sites) > BLK_MAX:
                return {"ok": False, "error": f"Слишком много сайтов (максимум {BLK_MAX})"}
            if enable:
                if not sites:
                    return {"ok": False, "error": "Список пуст: добавьте хотя бы один домен"}
                hit = blk_protected(st, sites)
                if hit:
                    return {"ok": False, "error": "Нельзя блокировать " + ", ".join(hit) + ": через него панель получает подписки и обновления"}
            blk_sites_off(cfg, applied)
            if enable:
                rules = cfg["route"]["rules"]
                rules.insert(_lead_idx(rules), {"domain_suffix": sites, "action": "reject"})
        elif enable:
            blk_ads_on(cfg, ver)
        else:
            blk_ads_off(cfg)
        t0 = time.time()
        res = apply_config(json.dumps(cfg), "apply")
        if not isinstance(res, dict) or not res.get("ok"):
            return res
    if act == "ads" and enable and sb_wait_started(t0) != "ok":
        with LOCK:
            apply_config(old_text, "apply")
        return {"ok": False, "error": "sing-box не запустился: не скачался список рекламных доменов (проверьте, что сервер «proxy» работает и GitHub доступен через него). Прежний конфиг возвращён."}
    with LOCK:
        st = load_state()
        blk = dict(st.get("block") or {})
        if act == "sites":
            blk["sites"] = sites
            blk["applied"] = sites if enable else []
        st["block"] = blk
        save_state(st)
    if act == "ads":
        msg = "Блокировка рекламы включена" if enable else "Блокировка рекламы выключена"
    else:
        msg = f"Блокировка сайтов включена: {len(sites)}" if enable else f"Блокировка сайтов выключена, список сохранён ({len(sites)})"
    return {"ok": True, "message": msg}


@app.get("/api/presets")
def presets_list(user: str = Depends(auth)):
    return {"ok": True, "presets": PRESETS, "history": PRESET_HISTORY, "rev": PRESET_REV, **_presets}


@app.post("/api/presets/fetch")
def presets_fetch_api(body: dict, user: str = Depends(auth)):
    return {**presets_fetch(), "rev": PRESET_REV, **{k: v for k, v in _presets.items() if k != "error"}}


@app.post("/api/presets/add")
def presets_add(body: dict, user: str = Depends(auth)):
    """Добавляет правила готовых наборов с направлением target ('direct' или тег outbound). Повтор меняет направление."""
    ids = [i for i in (body.get("ids") or []) if i in PRESETS]
    if not ids:
        return {"ok": False, "error": "Набор не выбран"}
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        outs = cfg.get("outbounds", []) or []
        target = str(body.get("target") or "direct")
        if target == "direct":
            target = next((o["tag"] for o in outs if o.get("type") == "direct" and o.get("tag")), "")
            if not target:
                target = "direct"
                cfg.setdefault("outbounds", []).append({"type": "direct", "tag": "direct"})
        elif not any(o.get("tag") == target for o in outs):
            return {"ok": False, "error": "Такого outbound в конфиге нет"}
        new = (parse_ver(sb_version()) or (1, 12, 0)) >= (1, 11, 0)
        rules = cfg.setdefault("route", {}).setdefault("rules", [])
        fresh = []
        for pid in ids:
            for pr in PRESETS[pid]["r"]:
                f = next(iter(pr))
                ex = next((r for r in rules if isinstance(r, dict) and ((pid == "lan" and _is_lan_rule(r)) or
                          (_preset_rule_field(r) == f and set(r[f]) == set(pr[f])))), None)
                for k in ("action", "outbound"):
                    (ex or {}).pop(k, None)
                tgt = {**({"action": "route"} if new else {}), "outbound": target}
                if ex is not None:
                    ex.update(tgt)
                else:
                    fresh.append({f: list(pr[f]), **tgt})
        idx = _lead_idx(rules)
        rules[idx:idx] = fresh
        _lan_first(rules)
        return apply_config(json.dumps(cfg), "apply")


@app.get("/api/wizard")
def wizard_get(user: str = Depends(auth)):
    """Мастер быстрого старта: один раз и только если sing-box в системе нет."""
    return {"ok": True, "show": (not load_state().get("wizard_done")) and not service_binary()}


@app.post("/api/wizard")
def wizard_set(body: dict, user: str = Depends(auth)):
    with LOCK:
        st = load_state()
        st["wizard_done"] = True
        save_state(st)
    return {"ok": True}


@app.post("/api/presets/update")
def presets_update(body: dict, user: str = Depends(auth)):
    return migrate_presets()


# ------------------------------------------------------------------- страница
def code_changed():
    """Файл app.py на диске новее запущенного кода (пакет обновили, а служба не перезапустилась)."""
    try:
        return os.path.getmtime(APP_FILE) != APP_MTIME
    except OSError:
        return False


_restart_flag = {"done": False}


def restart_if_stale():
    if code_changed() and not _restart_flag["done"] and schedule_self_restart():
        _restart_flag["done"] = True
        return True
    return False


def watch_code():
    while True:
        time.sleep(15)
        restart_if_stale()


@app.get("/", response_class=HTMLResponse)
def index():
    if restart_if_stale():
        return HTMLResponse('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="4">'
                            '<body style="background:#0f1218;color:#e6e9ef;font:16px system-ui;padding:40px">'
                            'Панель обновилась и перезапускается… страница обновится сама.')
    with open(os.path.join(BASE_DIR, "index.html"), encoding="utf-8") as f:
        return HTMLResponse(f.read())


# ------------------------------------------------- серверы (через Clash API)
GROUP_TYPES = {"selector", "urltest", "fallback", "loadbalance"}
CLASH_DEFAULT = "127.0.0.1:9095"
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # без системных прокси


def _cfg_read():
    with open(CONFIG) as f:
        return json.load(f)


def _q(s):
    return urllib.parse.quote(str(s), safe="")


def clash_conf():
    """(base_url, secret) из конфига sing-box или None, если Clash API не включён."""
    try:
        ca = (_cfg_read().get("experimental") or {}).get("clash_api") or {}
    except (OSError, ValueError):
        return None
    addr = ca.get("external_controller")
    if not addr or ":" not in addr:
        return None
    host, _, port = addr.rpartition(":")
    if host in ("", "0.0.0.0", "::", "[::]"):
        host = "127.0.0.1"
    return f"http://{host}:{port}", ca.get("secret", "")


def clash_call(method, path, body=None, timeout=10):
    conf = clash_conf()
    if not conf:
        raise RuntimeError("Clash API не включён в конфиге")
    base, secret = conf
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if secret:
        req.add_header("Authorization", "Bearer " + secret)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with _direct.open(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        msg = e.read().decode("utf-8", "replace")
        try:
            msg = json.loads(msg).get("message", msg)
        except ValueError:
            pass
        raise RuntimeError(msg or f"HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f"Clash API недоступен: {e}. Служба запущена?")
    return json.loads(raw) if raw.strip() else {}


@app.get("/api/proxies")
def proxies(user: str = Depends(auth)):
    try:
        cfg = _cfg_read()
    except (OSError, ValueError):
        cfg = {}
    exp = cfg.get("experimental") or {}
    final = (cfg.get("route") or {}).get("final", "")
    persist = bool((exp.get("cache_file") or {}).get("enabled") or (exp.get("clash_api") or {}).get("store_selected"))
    if not clash_conf():
        return {"ok": True, "enabled": False, "groups": [], "final": final, "persist": persist}
    try:
        data = clash_call("GET", "/proxies").get("proxies", {})
    except RuntimeError as e:
        return {"ok": False, "enabled": True, "error": str(e), "final": final, "persist": persist}
    groups = []
    for name, p in data.items():
        if name == "GLOBAL" or str(p.get("type", "")).lower() not in GROUP_TYPES:
            continue
        nodes = []
        for n in p.get("all", []):
            q = data.get(n, {})
            hist = q.get("history") or []
            nodes.append({"name": n, "type": q.get("type", ""), "now": q.get("now", ""),
                          "delay": hist[-1].get("delay") if hist else None})
        groups.append({"name": name, "type": p.get("type", ""), "now": p.get("now", ""), "nodes": nodes})

    def chain(start):
        """start -> выбранный узел -> … до конечного outbound (так видно реальный выход трафика)."""
        res, seen, cur = [], set(), start
        while cur and cur not in seen:
            seen.add(cur)
            q = data.get(cur)
            res.append({"name": cur, "type": (q or {}).get("type", "")})
            if not q or str(q.get("type", "")).lower() not in GROUP_TYPES:
                break
            cur = q.get("now", "")
        return res

    targets = []                                   # куда ведут правила маршрутизации (кроме final)
    for r in (cfg.get("route") or {}).get("rules", []) or []:
        t = r.get("outbound") if isinstance(r, dict) else None
        if t and t != final and t not in targets:
            targets.append(t)
    flows = []
    if final:
        flows.append({"label": "Весь остальной трафик (route.final)", "chain": chain(final)})
    flows += [{"label": f"По правилам маршрутизации → {t}", "chain": chain(t)} for t in targets]
    used = {c["name"] for f in flows for c in f["chain"]}
    for f in flows:                                # все группы, в которые можно попасть выбором узла, тоже участвуют
        for c in f["chain"]:
            for n in (data.get(c["name"]) or {}).get("all", []):
                used.add(n)
    for g in groups:
        g["used"] = g["name"] in used
    groups.sort(key=lambda g: g["name"] != final)  # группа из route.final — первой
    return {"ok": True, "enabled": True, "groups": groups, "final": final, "persist": persist, "flows": flows}


@app.post("/api/proxies/select")
def proxy_select(body: dict, user: str = Depends(auth)):
    group, name = str(body.get("group", "")), str(body.get("name", ""))
    if not group or not name:
        raise HTTPException(400, "group и name обязательны")
    try:
        clash_call("PUT", f"/proxies/{_q(group)}", {"name": name})
        if body.get("drop"):
            clash_call("DELETE", "/connections")
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "message": f"{group} → {name}" + (" (соединения сброшены)" if body.get("drop") else "")}


@app.post("/api/proxies/delay")
def proxy_delay(body: dict, user: str = Depends(auth)):
    group, name = str(body.get("group", "")), str(body.get("name", ""))
    qs = urllib.parse.urlencode({"url": "https://www.gstatic.com/generate_204", "timeout": 5000})
    try:
        if name:
            r = clash_call("GET", f"/proxies/{_q(name)}/delay?{qs}", timeout=20)
            return {"ok": True, "delays": {name: r.get("delay", 0)}}
        if not group:
            raise HTTPException(400, "group или name обязательны")
        try:
            r = clash_call("GET", f"/group/{_q(group)}/delay?{qs}", timeout=30)
            return {"ok": True, "delays": r}
        except RuntimeError as e:
            if "недоступен" in str(e):
                raise
            # старый sing-box без /group/.../delay: меряем узлы по одному
            return {"ok": True, "delays": _delays_each(group, qs), "note": "по одному (fallback)"}
    except RuntimeError as e:
        # одиночный узел при таймауте/ошибке сети sing-box отдаёт ошибку: считаем «недоступен»
        if name:
            return {"ok": True, "delays": {name: 0}, "note": str(e)}
        return {"ok": False, "error": str(e)}


# ------------------------------------------------- резервный сервер (failover через панель)
FO_URL = "https://www.gstatic.com/generate_204"
_fo = {"fails": 0, "oks": 0, "last": 0.0, "primary_ok": None, "now": "", "error": "", "events": [], "warned": False}


def fo_event(msg):
    _fo["events"] = ([{"t": int(time.time()), "msg": msg}] + _fo["events"])[:15]
    print("failover: " + msg, file=sys.stderr, flush=True)


def fo_probe(name):
    qs = urllib.parse.urlencode({"url": FO_URL, "timeout": 5000})
    try:
        return int(clash_call("GET", f"/proxies/{_q(name)}/delay?{qs}", timeout=12).get("delay", 0)) > 0
    except (RuntimeError, ValueError, TypeError):
        return False


def fo_tick():
    c = load_state().get("failover") or {}
    if not c.get("enabled"):
        return
    group, pri, bak = c["group"], c["primary"], c["backup"]
    try:
        now = clash_call("GET", f"/proxies/{_q(group)}").get("now", "")
    except RuntimeError as e:
        _fo["error"] = str(e)
        return
    _fo["error"] = ""
    ok = fo_probe(pri)
    _fo["primary_ok"], _fo["now"], _fo["last"] = ok, now, time.time()
    if ok:
        _fo["fails"], _fo["oks"], _fo["warned"] = 0, _fo["oks"] + 1, False
    else:
        _fo["fails"], _fo["oks"] = _fo["fails"] + 1, 0
    try:
        if now == pri and not ok and _fo["fails"] >= int(c.get("fails", 3)):
            if fo_probe(bak):
                clash_call("PUT", f"/proxies/{_q(group)}", {"name": bak})
                clash_call("DELETE", "/connections")
                _fo["now"], _fo["warned"] = bak, False
                fo_event(f"основной «{pri}» не отвечает {_fo['fails']} проверок подряд — переключено на резерв «{bak}»")
            elif not _fo["warned"]:
                _fo["warned"] = True
                fo_event(f"основной «{pri}» не отвечает, но и резерв «{bak}» недоступен — остаюсь на основном")
        elif now == bak and ok and _fo["oks"] >= 2:
            clash_call("PUT", f"/proxies/{_q(group)}", {"name": pri})
            _fo["now"] = pri
            fo_event(f"основной «{pri}» снова работает — возврат с резерва")
    except RuntimeError as e:
        _fo["error"] = str(e)


def fo_loop():
    while True:
        try:
            iv = int((load_state().get("failover") or {}).get("interval", 30))
        except (TypeError, ValueError):
            iv = 30
        time.sleep(max(10, min(iv, 300)))
        try:
            fo_tick()
        except Exception:
            traceback.print_exc()


def _fo_view():
    c = load_state().get("failover") or {}
    mode = ""
    if c.get("enabled") and _fo["now"]:
        mode = "primary" if _fo["now"] == c.get("primary") else "backup" if _fo["now"] == c.get("backup") else "other"
    return {"ok": True, "cfg": c, "status": {**{k: _fo[k] for k in ("fails", "primary_ok", "now", "error", "last", "events")}, "mode": mode}}


@app.get("/api/failover")
def failover_get(user: str = Depends(auth)):
    return _fo_view()


@app.post("/api/failover")
def failover_set(body: dict, user: str = Depends(auth)):
    if body.get("action") == "disable":
        with LOCK:
            st = load_state()
            st["failover"] = {**(st.get("failover") or {}), "enabled": False}
            save_state(st)
        fo_event("резервирование выключено")
        return {"ok": True, "message": "Резервирование выключено", **_fo_view()}
    if body.get("action") != "enable":
        raise HTTPException(400, "Недопустимое действие")
    group, pri, bak = (str(body.get(k, "")) for k in ("group", "primary", "backup"))
    if not group or not pri or not bak or pri == bak:
        return {"ok": False, "error": "Выберите группу, основной и резервный серверы (разные)"}
    try:
        info = clash_call("GET", f"/proxies/{_q(group)}")
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    if str(info.get("type", "")).lower() != "selector":
        return {"ok": False, "error": "Группа должна быть типа selector"}
    if pri not in info.get("all", []) or bak not in info.get("all", []):
        return {"ok": False, "error": "Оба сервера должны входить в выбранную группу"}
    try:
        n = max(2, min(int(body.get("fails", 3)), 10))
        iv = max(10, min(int(body.get("interval", 30)), 300))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Неверные числа"}
    try:
        clash_call("PUT", f"/proxies/{_q(group)}", {"name": pri})
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    with LOCK:
        st = load_state()
        st["failover"] = {"enabled": True, "group": group, "primary": pri, "backup": bak, "fails": n, "interval": iv}
        save_state(st)
    _fo.update(fails=0, oks=0, warned=False, primary_ok=None, now=pri)
    fo_event(f"резервирование включено: «{pri}» → резерв «{bak}» (проверка раз в {iv} с, переключение после {n} неудач)")
    return {"ok": True, "message": f"Резервирование включено: основной «{pri}», резерв «{bak}»", **_fo_view()}


@app.post("/api/clash/enable")
def clash_enable(user: str = Depends(auth)):
    """Включает Clash API (только 127.0.0.1) и cache_file, чтобы выбор узла переживал перезапуск."""
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        exp = cfg.setdefault("experimental", {})
        ca = exp.setdefault("clash_api", {})
        changed = []
        if not ca.get("external_controller"):
            ca["external_controller"] = CLASH_DEFAULT
            changed.append("clash_api")
        if "secret" not in ca:
            ca["secret"] = secrets.token_hex(16)
        ver = parse_ver(sb_version())
        if ver and ver < (1, 8, 0):          # старый формат: сохранение выбора внутри clash_api
            if not ca.get("store_selected"):
                ca["store_selected"] = True
                ca.setdefault("cache_file", "cache.db")
                changed.append("cache_file")
        else:
            cf = exp.setdefault("cache_file", {})
            if not cf.get("enabled"):
                cf["enabled"] = True
                changed.append("cache_file")
        if not changed:
            return {"ok": True, "message": "Уже включено"}
        return apply_config(json.dumps(cfg), "apply")


@app.post("/api/proxies/convert")
def proxy_convert(body: dict, user: str = Depends(auth)):
    """urltest/fallback → selector, чтобы можно было выбирать узел вручную."""
    group = str(body.get("group", ""))
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        o = next((x for x in cfg.get("outbounds", []) if x.get("tag") == group), None)
        if not o or o.get("type") not in ("urltest", "fallback"):
            return {"ok": False, "error": "Группа не найдена или уже selector"}
        o["type"] = "selector"
        for k in ("url", "interval", "tolerance", "idle_timeout"):
            o.pop(k, None)
        return apply_config(json.dumps(cfg), "apply")


@app.post("/api/proxies/final")
def proxy_final(body: dict, user: str = Depends(auth)):
    """Направляет весь остальной трафик (route.final) в выбранный outbound/группу."""
    tag = str(body.get("tag", ""))
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        if not any(o.get("tag") == tag for o in cfg.get("outbounds", [])):
            return {"ok": False, "error": "Такого outbound в конфиге нет"}
        cfg.setdefault("route", {})["final"] = tag
        return apply_config(json.dumps(cfg), "apply")


def _delays_each(group, qs):
    members = clash_call("GET", f"/proxies/{_q(group)}").get("all", [])

    def one(n):
        try:
            return n, clash_call("GET", f"/proxies/{_q(n)}/delay?{qs}", timeout=20).get("delay", 0)
        except RuntimeError:
            return n, 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        return dict(ex.map(one, members))


# ------------------------------------------------ проверка узлов подписки версией sing-box
def validate_nodes(nodes):
    """Каждый узел проверяется отдельно командой `sing-box check`.
    Возвращает (подходящие, [{tag, reason}], проверка_выполнена)."""
    tmp = tempfile.mkdtemp(prefix="sbp-")

    def check(obj, name):
        p = os.path.join(tmp, name)
        with open(p, "w") as f:
            json.dump({"outbounds": [obj]}, f)
        return run([BINARY, "check", "-c", p], timeout=20)

    try:
        # пробный прогон: если даже пустой direct не проходит, проверять нечем (нет бинарника и т.п.)
        if check({"type": "direct", "tag": "probe"}, "probe.json")[0] != 0:
            return nodes, [], False

        def one(item):
            i, n = item
            if n.get("detour"):               # зависит от другого outbound, изолированно не проверить
                return n, None
            rc, out = check(n, f"n{i}.json")
            if rc == 0:
                return n, None
            line = next((l.strip() for l in out.splitlines() if l.strip()), "ошибка проверки")
            return n, re.sub(r"^(FATAL|ERROR|WARN)\S*\s*", "", line)[:200]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            res = list(ex.map(one, enumerate(nodes)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = [n for n, e in res if e is None]
    bad = [{"tag": n["tag"], "reason": e} for n, e in res if e is not None]
    return ok, bad, True


# ------------------------------------------------------------ Xray для узлов XHTTP (необязательно, по кнопке)
# sing-box не умеет транспорт XHTTP. Если включить Xray, каждый такой узел становится в sing-box обычным socks-узлом
# 127.0.0.1:порт, а Xray (отдельная служба) принимает его трафик и отправляет на сервер по vless+xhttp.
# Выбор сервера, резервный сервер, маршруты, TUN и шлюз работают как обычно.
XRAY_BIN = os.environ.get("SBP_XRAY_BIN", "/usr/local/bin/xray")
XRAY_UNIT = "singbox-panel-xray"
XRAY_DIR = os.path.join(DATA, "xray")
XRAY_CFG = os.path.join(XRAY_DIR, "config.json")
XRAY_REL_URL = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
XRAY_DL_PREFIX = "https://github.com/XTLS/Xray-core/releases/download/"
XRAY_ARCHES = {"x86_64": "64", "amd64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a", "armv7l": "arm32-v7a",
               "armv6l": "arm32-v6", "i686": "32", "i386": "32", "riscv64": "riscv64", "s390x": "s390x", "loongarch64": "loong64"}
XRAY_PORT0 = 20800
XRAY_MARK = "installed by singbox-panel"
XHTTP_NEED = ("Узел использует транспорт XHTTP, который sing-box не поддерживает. "
              "Включите Xray: Настройки → Сеть → «Xray для XHTTP»")
_xr = {"latest": None, "t": 0.0, "error": ""}
XRAY_LOCK = threading.Lock()


def xray_find():
    if os.path.isfile(XRAY_BIN) and os.access(XRAY_BIN, os.X_OK):
        return XRAY_BIN
    return shutil.which("xray") or ""


def xray_version(path=None):
    path = path or xray_find()
    if not path:
        return ""
    m = re.search(r"Xray\s+(\d+(?:\.\d+)+)", (run([path, "version"], timeout=10)[1] or ""))
    return m.group(1) if m else ""


def _xray_unit_path():
    return os.path.join(SYSTEMD_DIR, XRAY_UNIT + ".service")


def xray_active():
    return run(["systemctl", "is-active", XRAY_UNIT])[1].strip() == "active"


def xray_outbound(n, tag):
    x = n["_xhttp"] if "_xhttp" in n else n["x"]
    user = {"id": n["uuid"], "encryption": x.get("encryption") or "none"}
    if x.get("flow"):
        user["flow"] = x["flow"]
    xs = {"path": x.get("path") or "/", "host": x.get("host") or "", "mode": x.get("mode") or "auto"}
    if x.get("extra"):
        xs["extra"] = x["extra"]
    ss = {"network": "xhttp", "security": x.get("security") or "none", "xhttpSettings": xs}
    if ss["security"] == "tls":
        t = {"serverName": x.get("sni") or x.get("host") or n["server"], "fingerprint": x.get("fp") or "chrome"}
        if x.get("alpn"):
            t["alpn"] = x["alpn"].split(",")
        if x.get("insecure"):
            t["allowInsecure"] = True
        ss["tlsSettings"] = t
    elif ss["security"] == "reality":
        ss["realitySettings"] = {"serverName": x.get("sni", ""), "fingerprint": x.get("fp") or "chrome", "publicKey": x.get("pbk", ""),
                                 "shortId": x.get("sid", ""), "spiderX": x.get("spx", "")}
    return {"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": n["server"], "port": int(n["server_port"]), "users": [user]}]},
            "streamSettings": ss}


def xray_config(entries):
    """entries: {тег узла: {port, server, server_port, uuid, x}} → конфиг Xray: по одному socks-входу на узел."""
    ins, outs, rules = [], [], []
    for tag, e in sorted(entries.items(), key=lambda kv: kv[1]["port"]):
        k = e["port"]
        ins.append({"tag": f"in-{k}", "listen": "127.0.0.1", "port": k, "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}})
        outs.append(xray_outbound(e, f"out-{k}"))
        rules.append({"type": "field", "inboundTag": [f"in-{k}"], "outboundTag": f"out-{k}"})
    return {"log": {"loglevel": "warning"}, "inbounds": ins, "outbounds": outs, "routing": {"domainStrategy": "AsIs", "rules": rules}}


def xray_test(cfg):
    """Проверка конфига самим Xray. Возвращает текст ошибки или ''."""
    path = xray_find()
    if not path:
        return "Xray не установлен"
    tmp = tempfile.mkdtemp(prefix="sbx-")
    try:
        f = os.path.join(tmp, "c.json")
        with open(f, "w") as fh:
            json.dump(cfg, fh)
        rc, out = run([path, "run", "-test", "-c", f], timeout=20)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if rc == 0:
        return ""
    line = next((l.strip() for l in reversed(out.splitlines()) if l.strip()), "ошибка проверки")
    return re.sub(r"^Xray \S+ started\s*", "", line)[:200]


def xray_split(nodes, sid, st, alloc):
    """Узлы XHTTP → socks-узлы sing-box (127.0.0.1:порт). Без включённого Xray такие узлы отклоняются с причиной.
    Возвращает (узлы для sing-box, [(тег, описание для Xray)], отклонённые)."""
    xs = st.get("xray") or {}
    enabled = bool(xs.get("enabled")) and bool(xray_find())
    others = {e["port"] for t, e in (xs.get("nodes") or {}).items() if e.get("sub") != sid}
    out, defs, rej = [], [], []
    for n in nodes:
        if "_xhttp" not in n:
            out.append(n)
            continue
        if not enabled:
            rej.append({"tag": n["tag"], "reason": XHTTP_NEED})
            continue
        err = xray_test(xray_config({"t": {"port": XRAY_PORT0, "server": n["server"], "server_port": n["server_port"],
                                            "uuid": n["uuid"], "x": n["_xhttp"]}}))
        if err:
            rej.append({"tag": n["tag"], "reason": "Xray: " + err})
            continue
        old = (xs.get("nodes") or {}).get(n["tag"])
        port = old["port"] if old and old.get("sub") == sid and old["port"] not in alloc else 0
        if not port:
            port = XRAY_PORT0
            while port in alloc or port in others:
                port += 1
        alloc.add(port)
        out.append({"type": "socks", "tag": n["tag"], "server": "127.0.0.1", "server_port": port, "version": "5"})
        defs.append((n["tag"], {"sub": sid, "port": port, "server": n["server"], "server_port": n["server_port"],
                                "uuid": n["uuid"], "x": n["_xhttp"]}))
    return out, defs, rej


def _is_xray_rule(r):
    return isinstance(r, dict) and r.get("process_name") == ["xray"] and not (set(r) - {"process_name", "action", "outbound"})


def xray_rule(cfg, want):
    """Трафик самого Xray идёт мимо sing-box (direct): иначе TUN завернул бы его обратно, получилась бы петля."""
    route = cfg.get("route")
    if not want and not (isinstance(route, dict) and any(_is_xray_rule(r) for r in route.get("rules") or [])):
        return
    route = cfg.setdefault("route", {})
    rules = route.setdefault("rules", [])
    rules[:] = [r for r in rules if not _is_xray_rule(r)]
    if not want:
        return
    direct = next((o["tag"] for o in cfg.get("outbounds", []) if o.get("type") == "direct" and o.get("tag")), "")
    if not direct:
        direct = "direct"
        cfg.setdefault("outbounds", []).append({"type": "direct", "tag": direct})
    new = (parse_ver(sb_version()) or (1, 12, 0)) >= (1, 11, 0)
    i = 0
    while i < len(rules) and isinstance(rules[i], dict) and rules[i].get("action") == "sniff":
        i += 1
    rules.insert(i, {"process_name": ["xray"], **({"action": "route"} if new else {}), "outbound": direct})


def xray_unit_write():
    path = xray_find() or XRAY_BIN
    os.makedirs(SYSTEMD_DIR, exist_ok=True)
    with open(_xray_unit_path(), "w") as f:
        f.write(f"# {XRAY_MARK}\n[Unit]\nDescription=Xray: XHTTP nodes for sing-box (singbox-panel)\nAfter=network-online.target\n"
                f"Wants=network-online.target\n\n[Service]\nExecStart={path} run -c {XRAY_CFG}\nRestart=on-failure\nRestartSec=3\n"
                f"LimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n")
    run(["systemctl", "daemon-reload"])


def xray_apply(st):
    """Записывает конфиг Xray из состояния панели и запускает/останавливает службу. Возвращает текст ошибки или ''."""
    nodes = (st.get("xray") or {}).get("nodes") or {}
    if not nodes:
        if os.path.isfile(_xray_unit_path()):
            run(["systemctl", "disable", "--now", XRAY_UNIT], timeout=60)
        return ""
    if not xray_find():
        return "Xray не установлен"
    text = json.dumps(xray_config(nodes), ensure_ascii=False, indent=2)
    try:
        old = open(XRAY_CFG).read()
    except OSError:
        old = None
    os.makedirs(XRAY_DIR, exist_ok=True)
    tmp = XRAY_CFG + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, XRAY_CFG)
    if not os.path.isfile(_xray_unit_path()):
        xray_unit_write()
    run(["systemctl", "enable", XRAY_UNIT], timeout=30)
    rc, out = run(["systemctl", "restart" if (old != text or not xray_active()) else "start", XRAY_UNIT], timeout=60)
    time.sleep(SETTLE[0])
    if not xray_active():
        tail = run(["journalctl", "-u", XRAY_UNIT, "-n", "5", "--no-pager", "-o", "cat"])[1].strip().splitlines()
        return "служба не запустилась" + (": " + tail[-1][:200] if tail else (": " + out.strip()[:200] if out.strip() else ""))
    return ""


def xray_commit(st, cfg, loaded):
    """После успешного разбора подписок: запоминает узлы XHTTP, обновляет Xray и правило в конфиге sing-box."""
    xs = st.setdefault("xray", {})
    cur = xs.setdefault("nodes", {})
    for L in loaded:
        for t in [t for t, e in cur.items() if e.get("sub") == L["sub"]["id"]]:
            del cur[t]
        cur.update(dict(L.get("xdefs") or []))
    xray_rule(cfg, bool(cur))
    return xray_apply(st)


def _xray_asset(rel, arch):
    name = f"Xray-linux-{arch}.zip"
    a = next((x for x in rel.get("assets", []) if x.get("name") == name), None)
    if not a:
        raise ValueError(f"для архитектуры {platform.machine()} нет сборки Xray")
    url = a.get("browser_download_url", "")
    if not url.startswith(XRAY_DL_PREFIX):
        raise ValueError("недопустимый адрес загрузки")
    dig = a.get("digest") or ""
    sha = dig.split(":", 1)[1].lower() if dig.startswith("sha256:") else ""
    if not sha:                                                  # у релиза нет digest: берём файл .dgst рядом
        try:
            with urllib.request.urlopen(urllib.request.Request(url + ".dgst", headers={"User-Agent": "singbox-panel"}), timeout=20) as r:
                m = re.search(r"SHA2-256=\s*([0-9a-fA-F]{64})", r.read(20000).decode("utf-8", "replace"))
            sha = m.group(1).lower() if m else ""
        except OSError:
            sha = ""
    return {"url": url, "sha": sha, "size": a.get("size")}


def xray_latest(refresh=False):
    if not refresh and _xr["latest"] and time.time() - _xr["t"] < 600:
        return _xr["latest"]
    arch = XRAY_ARCHES.get(platform.machine().lower())
    if not arch:
        raise ValueError(f"архитектура {platform.machine()} не поддерживается")
    req = urllib.request.Request(XRAY_REL_URL, headers={"User-Agent": "singbox-panel", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        rel = json.load(r)
    d = {"tag": rel.get("tag_name", ""), "version": rel.get("tag_name", "").lstrip("v"), **_xray_asset(rel, arch)}
    _xr["latest"], _xr["t"] = d, time.time()
    return d


def xray_install(upgrade=False):
    """Скачивает Xray с GitHub (XTLS/Xray-core), проверяет sha256, ставит в /usr/local/bin/xray. Прежний бинарник сохраняется для отката."""
    rel = xray_latest(refresh=True)
    wd = os.path.join(UPD_DIR, "xray")
    shutil.rmtree(wd, ignore_errors=True)
    os.makedirs(wd)
    prog("xray", "Скачивание Xray " + rel["tag"], 0)
    pkg = os.path.join(wd, "xray.zip")
    sha, size = _download(rel["url"], pkg, limit=120 * 1024 * 1024)
    prog(stage="Проверка контрольной суммы и распаковка", pct=82)
    if rel["sha"] and rel["sha"] != sha:
        shutil.rmtree(wd, ignore_errors=True)
        raise ValueError("контрольная сумма архива не совпала с указанной GitHub — файл повреждён или подменён")
    import zipfile
    staged = os.path.join(wd, "xray")
    with zipfile.ZipFile(pkg) as z:
        with z.open("xray") as src, open(staged, "wb") as dst:
            shutil.copyfileobj(src, dst)
    os.chmod(staged, 0o755)
    if not xray_version(staged):
        raise ValueError("скачанный файл не запускается на этом устройстве")
    target = xray_find() or XRAY_BIN
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.isfile(target):
        shutil.copy2(target, target + ".old")
    shutil.copy2(staged, target + ".new")
    os.replace(target + ".new", target)
    shutil.rmtree(wd, ignore_errors=True)
    prog(stage="Готово", pct=100, active=False)
    return rel["version"]


def _ram_brief():
    try:
        m = read_meminfo()
        return {"total": m["MemTotal"], "avail": m.get("MemAvailable", m.get("MemFree", 0))}
    except (OSError, KeyError, ValueError):
        return None


def xray_view():
    st = load_state()
    xs = st.get("xray") or {}
    path = xray_find()
    ver = xray_version(path) if path else ""
    lat = _xr["latest"]
    return {"ok": True, "installed": bool(path), "path": path, "version": ver, "enabled": bool(xs.get("enabled")),
            "active": xray_active() if path else False, "nodes": len(xs.get("nodes") or {}),
            "arch_ok": platform.machine().lower() in XRAY_ARCHES, "arch": platform.machine(),
            "latest": (lat or {}).get("version", ""), "newer": bool(lat and ver and _verkey(lat["version"]) > _verkey(ver)),
            "unit": os.path.isfile(_xray_unit_path()), "error": _xr["error"], "ram": _ram_brief()}


def _xray_refresh_subs():
    st = load_state()
    if not any(x.get("url") or x.get("links") for x in st["subs"]):
        return {"ok": True, "message": "подписок нет: узлы XHTTP появятся при добавлении подписки"}
    return update_subscriptions(None, restart=True)


def xray_remove_files(log=None):
    log = log if log is not None else []
    run(["systemctl", "disable", "--now", XRAY_UNIT], timeout=60)
    ours = False
    try:
        ours = XRAY_MARK in open(_xray_unit_path()).read()
    except OSError:
        pass
    if ours:
        _rm(_xray_unit_path(), log)
        for f in (XRAY_BIN, XRAY_BIN + ".old", XRAY_BIN + ".new"):
            _rm(f, log)
    _rm(XRAY_DIR, log)
    run(["systemctl", "daemon-reload"])
    return log


@app.get("/api/xray")
def xray_get(user: str = Depends(auth)):
    return xray_view()


@app.post("/api/xray")
def xray_post(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act == "check":
        try:
            _xr["error"] = ""
            xray_latest(refresh=True)
        except (OSError, ValueError) as e:
            _xr["error"] = str(getattr(e, "reason", e))
            return {**xray_view(), "ok": False, "error": "Не удалось получить список версий Xray: " + _xr["error"]}
        return {**xray_view(), "message": "Версии Xray проверены"}
    if act not in ("enable", "disable", "update", "remove"):
        return {"ok": False, "error": "Неизвестное действие"}
    if not XRAY_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "Операция с Xray уже выполняется"}
    try:
        if act == "enable":
            if not xray_find():
                try:
                    v = xray_install()
                except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
                    prog(active=False)
                    return {"ok": False, "error": "Не удалось установить Xray: " + str(getattr(e, "reason", e))}
                xray_unit_write()
            with LOCK:
                st = load_state()
                st.setdefault("xray", {})["enabled"] = True
                save_state(st)
            prog("xray", "Загрузка узлов XHTTP из подписок", 90)
            res = _xray_refresh_subs()
            prog(active=False)
            n = len((load_state().get("xray") or {}).get("nodes") or {})
            if not res.get("ok"):
                return {"ok": False, "error": "Xray установлен и включён, но подписки не обновились: " + str(res.get("error")),
                        **{k: v for k, v in xray_view().items() if k not in ("ok", "error")}}
            return {**xray_view(), "ok": True, "message": f"Xray включён, узлов XHTTP: {n}. " + str(res.get("message", ""))}
        if act == "disable":
            with LOCK:
                st = load_state()
                st.setdefault("xray", {})["enabled"] = False
                save_state(st)
            res = _xray_refresh_subs()
            if not res.get("ok"):
                with LOCK:
                    st = load_state()
                    st.setdefault("xray", {})["enabled"] = True
                    save_state(st)
                return {"ok": False, "error": "Не удалось обновить подписки без узлов XHTTP: " + str(res.get("error"))}
            with LOCK:
                st = load_state()
                st["xray"]["nodes"] = {}
                save_state(st)
                xray_apply(st)
            return {**xray_view(), "ok": True, "message": "Xray выключен, узлы XHTTP убраны из sing-box. " + str(res.get("message", ""))}
        if act == "update":
            old = xray_version()
            try:
                xray_latest(refresh=True)
                if old and _verkey(_xr["latest"]["version"]) <= _verkey(old):
                    return {**xray_view(), "ok": True, "message": f"Установлена последняя версия Xray ({old})"}
                v = xray_install(upgrade=True)
            except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
                prog(active=False)
                return {"ok": False, "error": "Не удалось обновить Xray: " + str(getattr(e, "reason", e))}
            if xray_active() or load_state().get("xray", {}).get("nodes"):
                run(["systemctl", "restart", XRAY_UNIT], timeout=60)
                time.sleep(SETTLE[0])
                if not xray_active():
                    t = xray_find()
                    if os.path.isfile(t + ".old"):
                        shutil.copy2(t + ".old", t)
                        run(["systemctl", "restart", XRAY_UNIT], timeout=60)
                    return {**xray_view(), "ok": False, "error": f"Xray {v} не запустился — возвращена прежняя версия {old or ''}"}
            return {**xray_view(), "ok": True, "message": f"Xray обновлён: {old or '?'} → {v}"}
        # remove
        with LOCK:
            st = load_state()
            st.setdefault("xray", {})["enabled"] = False
            save_state(st)
        res = _xray_refresh_subs()
        if not res.get("ok"):
            return {"ok": False, "error": "Не удалось обновить подписки без узлов XHTTP: " + str(res.get("error")) + ". Xray не удалён"}
        with LOCK:
            st = load_state()
            st["xray"] = {"enabled": False, "nodes": {}}
            save_state(st)
        xray_remove_files()
        return {**xray_view(), "ok": True, "message": "Xray удалён, узлы XHTTP убраны из sing-box"}
    finally:
        XRAY_LOCK.release()


# ------------------------------------------------ устройство: CPU / память / температура
def read_cpu():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:9]]
    return sum(v), v[3] + v[4]               # всего, простой (idle + iowait)


def read_meminfo():
    d = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            parts = rest.split()
            if parts:
                d[k] = int(parts[0]) * 1024
    return d


def read_temp():
    best = None
    try:
        for z in os.listdir("/sys/class/thermal"):
            if z.startswith("thermal_zone"):
                with open(f"/sys/class/thermal/{z}/temp") as f:
                    t = int(f.read().strip()) / 1000
                best = t if best is None else max(best, t)
    except (OSError, ValueError):
        pass
    return best


def device_stats(show):
    out = {"cores": os.cpu_count() or 1, "load": None, "cpu_total": None, "cpu_idle": None,
           "svc_cpu_ns": None, "mem": None, "temp": read_temp()}
    try:
        out["load"] = list(os.getloadavg())
        out["cpu_total"], out["cpu_idle"] = read_cpu()
        m = read_meminfo()
        out["mem"] = {"total": m["MemTotal"], "avail": m.get("MemAvailable", m["MemFree"]),
                      "swap_total": m.get("SwapTotal", 0), "swap_free": m.get("SwapFree", 0)}
    except (OSError, ValueError, KeyError, IndexError):
        pass
    ns = show.get("CPUUsageNSec", "")
    if ns.isdigit() and int(ns) < 2 ** 63:
        out["svc_cpu_ns"] = int(ns)
    return out


# ------------------------------------------------ лимиты ресурсов (systemd drop-in)
LIMITS_NAME = "90-singbox-panel-limits.conf"
_SIZE = re.compile(r"^(\d+(?:\.\d+)?)([KMGT]?)$")
_UNITS = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}


def limits_path():
    return os.path.join(SYSTEMD_DIR, f"{SERVICE}.service.d", LIMITS_NAME)


def size_bytes(s):
    m = _SIZE.match(s or "")
    return int(float(m.group(1)) * _UNITS[m.group(2)]) if m else None


def _norm_size(v, name):
    v = str(v or "").strip().upper().replace(" ", "")
    if not v:
        return ""
    if v == "INFINITY":
        return "infinity"
    if re.fullmatch(r"\d{1,3}%", v) or _SIZE.match(v):
        return v
    raise ValueError(f"{name}: неверный формат «{v}» (примеры: 300M, 1G, 30%, infinity)")


def _span_pct(s):
    """'1.5s' -> 150 (процентов одного ядра)."""
    if not s or s == "infinity":
        return None
    mult = {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600}
    tot = sum(float(n) * mult[u] for n, u in re.findall(r"(\d+(?:\.\d+)?)(us|ms|s|min|h)", s))
    return round(tot * 100) if tot else None


def read_limits_form():
    try:
        with open(limits_path()) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    form = {"memory_high": "", "memory_max": "", "gomemlimit_mib": None,
            "cpu_quota": "", "no_swap": False, "oom_score": None}
    for ln in lines:
        k, _, v = ln.strip().partition("=")
        if k == "MemoryHigh":
            form["memory_high"] = v
        elif k == "MemoryMax":
            form["memory_max"] = v
        elif k == "MemorySwapMax":
            form["no_swap"] = v == "0"
        elif k == "CPUQuota":
            form["cpu_quota"] = v
        elif k == "OOMScoreAdjust":
            try:
                form["oom_score"] = int(v)
            except ValueError:
                pass
        elif k == "Environment" and v.startswith("GOMEMLIMIT="):
            m = re.match(r"(\d+)MiB$", v.split("=", 1)[1])
            if m:
                form["gomemlimit_mib"] = int(m.group(1))
    return form


def show_limits():
    rc, out = run(["systemctl", "show", SERVICE, "-p",
                   "MemoryHigh,MemoryMax,MemorySwapMax,MemoryCurrent,CPUQuotaPerSecUSec,OOMScoreAdjust"])
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)

    def num(k):
        v = d.get(k, "")
        return int(v) if v.isdigit() and int(v) < 2 ** 62 else None

    return {"memory_high": num("MemoryHigh"), "memory_max": num("MemoryMax"), "swap_max": num("MemorySwapMax"),
            "memory_current": num("MemoryCurrent"), "cpu_quota": _span_pct(d.get("CPUQuotaPerSecUSec")),
            "oom": d.get("OOMScoreAdjust")}


@app.get("/api/limits")
def get_limits(user: str = Depends(auth)):
    try:
        mem_total = read_meminfo()["MemTotal"]
    except (OSError, KeyError, ValueError):
        mem_total = None
    return {"ok": True, "form": read_limits_form(), "exists": os.path.exists(limits_path()),
            "live": show_limits(), "mem_total": mem_total, "service": SERVICE, "file": limits_path()}


@app.post("/api/limits")
def set_limits(body: dict, user: str = Depends(auth)):
    path, lines = limits_path(), None
    try:
        if not body.get("reset"):
            high = _norm_size(body.get("memory_high"), "MemoryHigh")
            mx = _norm_size(body.get("memory_max"), "MemoryMax")
            cpu = str(body.get("cpu_quota") or "").strip()
            if cpu and not re.fullmatch(r"\d{1,5}%", cpu):
                raise ValueError("CPUQuota: формат «150%» (100% = одно ядро)")
            go = body.get("gomemlimit_mib")
            go = int(go) if go not in (None, "", 0) else None
            if go is not None and go < 16:
                raise ValueError("GOMEMLIMIT: минимум 16 МиБ")
            oom = body.get("oom_score")
            oom = int(oom) if oom not in (None, "") else None
            if oom is not None and not -1000 <= oom <= 1000:
                raise ValueError("OOMScoreAdjust: от -1000 до 1000")
            hb, mb = size_bytes(high), size_bytes(mx)
            if hb and mb and hb > mb:
                raise ValueError("MemoryHigh не может быть больше MemoryMax")
            if go and mb and go * 1024 ** 2 > mb:
                raise ValueError("GOMEMLIMIT больше MemoryMax: сборщик мусора не успеет сработать до убийства")
            lines = []
            if high:
                lines.append(f"MemoryHigh={high}")
            if mx:
                lines.append(f"MemoryMax={mx}")
            if body.get("no_swap"):
                lines.append("MemorySwapMax=0")
            if cpu:
                lines.append(f"CPUQuota={cpu}")
            if oom is not None:
                lines.append(f"OOMScoreAdjust={oom}")
            if go:
                lines.append(f"Environment=GOMEMLIMIT={go}MiB")
            lines = lines or None
    except (ValueError, TypeError) as e:
        return {"ok": False, "error": str(e)}

    with LOCK:
        try:
            if lines is None:
                try:
                    os.remove(path)
                    os.rmdir(os.path.dirname(path))   # уберётся, только если каталог пуст
                except (FileNotFoundError, OSError):
                    pass
                msg = "Лимиты сброшены"
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                tmp = path + ".tmp"
                with open(tmp, "w") as f:
                    f.write("# Управляется singbox-panel, ручные правки будут перезаписаны\n[Service]\n"
                            + "\n".join(lines) + "\n")
                os.chmod(tmp, 0o644)
                os.replace(tmp, path)
                msg = "Лимиты записаны"
        except OSError as e:
            return {"ok": False, "error": f"Не удалось записать {path}: {e}"}
        rc, out = run(["systemctl", "daemon-reload"])
        if rc != 0:
            return {"ok": False, "error": "systemctl daemon-reload: " + out}
        if body.get("restart"):
            rc, out = run(["systemctl", "restart", SERVICE], timeout=60)
            if rc != 0:
                return {"ok": False, "error": "Не удалось перезапустить службу:\n" + out}
            return {"ok": True, "message": msg + ", служба перезапущена"}
        # проверяем, подхватилось ли на лету
        live, stale = show_limits(), False
        for key, val in (("memory_high", lines and next((l for l in lines if l.startswith("MemoryHigh=")), None)),
                         ("memory_max", lines and next((l for l in lines if l.startswith("MemoryMax=")), None))):
            want = size_bytes(val.split("=", 1)[1]) if val else None
            if val and want and live[key] != want:
                stale = True
        tail = " (память/CPU применились на лету; GOMEMLIMIT и OOMScoreAdjust вступят после перезапуска)"
        if stale:
            tail = " — но systemd пока не применил значения на лету: перезапустите службу"
        return {"ok": True, "message": msg + tail}


# ------------------------------------------------ совместимость конфига с версией sing-box
def _ge(v, t):
    return v is not None and v >= t


def _fv(t):
    return ".".join(map(str, t))


def _rules(cfg):
    out = []

    def walk(rules, where):
        for r in rules or []:
            if isinstance(r, dict):
                out.append((where, r))
                if r.get("type") == "logical":
                    walk(r.get("rules"), where)

    walk((cfg.get("route") or {}).get("rules"), "route")
    walk((cfg.get("dns") or {}).get("rules"), "dns")
    return out


TUN_OLD = ("inet4_address", "inet6_address", "inet4_route_address", "inet6_route_address",
           "inet4_route_exclude_address", "inet6_route_exclude_address")
INBOUND_OLD = ("sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy",
               "udp_disable_domain_unmapping")


# ------------------------------------------------- преобразование устаревших полей конфига под новую версию sing-box
RCODES = {"success": "NOERROR", "format_error": "FORMERR", "server_failure": "SERVFAIL", "name_error": "NXDOMAIN",
          "not_implemented": "NOTIMP", "refused": "REFUSED"}
DNS_PORTS = {"udp": 53, "tcp": 53, "tls": 853, "quic": 853, "https": 443, "h3": 443}


def _is_ip(h):
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _split_hostport(rest):
    """host[:port] с поддержкой [IPv6]:port и голого IPv6."""
    if rest.startswith("["):
        host, _, tail = rest[1:].partition("]")
        port = tail[1:] if tail.startswith(":") else ""
    elif rest.count(":") == 1:
        host, port = rest.split(":")
    else:
        host, port = rest, ""
    return host, (int(port) if port.isdigit() else None)


def _conv_dns_server(s, dns, empty_direct, notes, ver=(1, 12, 0)):
    """Сервер DNS старого формата (address) → новый (type). None — сервер убирается (rcode://)."""
    addr = str(s.get("address", "")).strip()
    tag = s.get("tag")
    new = {"tag": tag} if tag else {}
    low = addr.lower()
    if low == "local":
        new["type"] = "local"
    elif low == "fakeip":
        new["type"] = "fakeip"
        fk = dns.get("fakeip") or {}
        for k in ("inet4_range", "inet6_range"):
            if fk.get(k):
                new[k] = fk[k]
    elif low.startswith("rcode://"):
        return None
    elif low.startswith("dhcp://"):
        new["type"] = "dhcp"
        iface = addr[7:].strip("/")
        if iface and iface != "auto":
            new["interface"] = iface
    else:
        m = re.match(r"^(udp|tcp|tls|quic|https|h3)://(.+)$", addr, re.I)
        typ, rest = (m.group(1).lower(), m.group(2)) if m else ("udp", addr)
        path = ""
        if typ in ("https", "h3") and "/" in rest:
            rest, path = rest.split("/", 1)
            path = "/" + path
        host, port = _split_hostport(rest)
        new.update(type=typ, server=host)
        if port and port != DNS_PORTS[typ]:
            new["server_port"] = port
        if path and path != "/dns-query":
            new["path"] = path
    if s.get("address_resolver"):
        new["domain_resolver"] = ({"server": s["address_resolver"], "strategy": s["address_strategy"]}
                                  if s.get("address_strategy") else s["address_resolver"])
    det = s.get("detour")
    if det and det not in empty_direct:
        new["detour"] = det
    elif det:
        notes.append(f"DNS-сервер «{tag}»: убран detour «{det}» — пустой direct в новых версиях запрещён, напрямую идёт и так")
    if s.get("strategy") and ver >= (1, 14, 0):
        # в 1.14 и strategy в DNS-правилах устарела (и останавливает запуск) — просто убираем
        notes.append(f"DNS-сервер «{tag}»: strategy {s['strategy']} убрана — в новом формате её нет (общая настройка — dns.strategy)")
    elif s.get("strategy"):                   # у сервера стратегии больше нет — переносим в правила, ведущие на него
        n = 0
        for r in dns.get("rules") or []:
            if isinstance(r, dict) and r.get("server") == tag and r.get("action", "route") == "route" and "strategy" not in r:
                r["strategy"] = s["strategy"]
                n += 1
        notes.append(f"DNS-сервер «{tag}»: strategy {s['strategy']} перенесена в правила, ведущие на него ({n})"
                     + (" — для dns.final задайте при необходимости dns.strategy" if dns.get("final") == tag else ""))
    for k, v in s.items():                          # прочие поля (client_subnet и т. п.) — как были
        if k not in ("address", "address_resolver", "address_strategy", "strategy", "detour", "tag") and k not in new:
            new[k] = v
    return new


def migrate_config(cfg, ver):
    """Переводит устаревшие поля конфига в формат, который понимает sing-box версии ver (кортеж).
    Возвращает (новый конфиг, список изменений). Исходный cfg не меняется."""
    cfg = json.loads(json.dumps(cfg))
    notes = []
    if not ver:
        return cfg, notes
    outs = [o for o in cfg.get("outbounds") or [] if isinstance(o, dict)]
    empty_direct = {o.get("tag") for o in outs if o.get("type") == "direct" and not (set(o) - {"type", "tag"})}
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else None

    # 1) DNS-серверы старого формата → новый (с 1.12; старый удалён в 1.14)
    if dns and ver >= (1, 12, 0):
        servers = [x for x in dns.get("servers") or [] if isinstance(x, dict)]
        if any("address" in x and "type" not in x for x in servers):
            rcode_tags, new_servers = {}, []
            for x in servers:
                if "address" in x and "type" not in x:
                    c = _conv_dns_server(x, dns, empty_direct, notes, ver)
                    if c is None:
                        rcode_tags[x.get("tag")] = RCODES.get(str(x["address"])[8:].lower(), "REFUSED")
                    else:
                        new_servers.append(c)
                else:
                    new_servers.append(x)
            dns["servers"] = new_servers
            if any(x.get("type") == "fakeip" for x in new_servers) and "fakeip" in dns:
                dns.pop("fakeip")
            # правила, ведущие на rcode://-серверы → action predefined
            for r in dns.get("rules") or []:
                if isinstance(r, dict) and r.get("server") in rcode_tags:
                    rc = rcode_tags[r.pop("server")]
                    r.pop("action", None)
                    r.update(action="predefined", rcode=rc)
            if rcode_tags:
                notes.append("DNS-серверы rcode:// убраны: правила на них заменены действием predefined ("
                             + ", ".join(f"{t} → {c}" for t, c in rcode_tags.items()) + ")")
                if dns.get("final") in rcode_tags:
                    dns.pop("final")
                    notes.append("dns.final указывал на rcode-сервер — убран (по умолчанию используется первый сервер)")
            # серверы с именем хоста без domain_resolver — через local-сервер, если он есть
            local = next((x.get("tag") for x in new_servers if x.get("type") == "local" and x.get("tag")), None)
            for x in new_servers:
                if x.get("server") and not _is_ip(x["server"]) and "domain_resolver" not in x and local and x.get("tag") != local:
                    x["domain_resolver"] = local
            notes.append(f"dns.servers: {len(servers)} сервер(ов) переведены в новый формат (type/server)")

    # 2) dns-правила с outbound → domain_resolver (с 1.12)
    if dns and ver >= (1, 12, 0):
        keep = []
        for r in dns.get("rules") or []:
            if isinstance(r, dict) and "outbound" in r and r.get("server") and not (set(r) - {"outbound", "server", "action"}):
                ob = r["outbound"] if isinstance(r["outbound"], list) else [r["outbound"]]
                if "any" in ob:
                    if not route.get("default_domain_resolver"):
                        cfg.setdefault("route", route)["default_domain_resolver"] = r["server"]
                        notes.append(f"dns-правило «outbound: any → {r['server']}» заменено на route.default_domain_resolver")
                else:
                    for o in outs:
                        if o.get("tag") in ob and "domain_resolver" not in o:
                            o["domain_resolver"] = r["server"]
                    notes.append(f"dns-правило «outbound: {', '.join(ob)} → {r['server']}» заменено на domain_resolver у этих outbound")
                continue
            keep.append(r)
        if dns.get("rules") is not None:
            dns["rules"] = keep

    # 3) outbound с адресом-доменом без резолвера: с 1.14 нужен domain_resolver или route.default_domain_resolver
    if dns and ver >= (1, 12, 0) and not route.get("default_domain_resolver"):
        need = any(o.get("server") and not _is_ip(str(o["server"])) and "domain_resolver" not in o for o in outs)
        servers = [x for x in dns.get("servers") or [] if isinstance(x, dict) and x.get("tag")]
        pick = (next((x["tag"] for x in servers if x.get("type") == "local"), None)
                or next((x["tag"] for x in servers if _is_ip(str(x.get("server", ""))) and not x.get("detour")), None))
        if need and pick:
            cfg.setdefault("route", route)["default_domain_resolver"] = pick
            notes.append(f"route.default_domain_resolver = «{pick}»: через него резолвятся адреса серверов")

    # 4) tun: inet4_address/… → address/route_address/route_exclude_address (с 1.10), gso убран (1.13)
    for ib in cfg.get("inbounds") or []:
        if not isinstance(ib, dict) or ib.get("type") != "tun":
            continue
        moved = False
        for old, new in (("inet4_address", "address"), ("inet6_address", "address"),
                         ("inet4_route_address", "route_address"), ("inet6_route_address", "route_address"),
                         ("inet4_route_exclude_address", "route_exclude_address"),
                         ("inet6_route_exclude_address", "route_exclude_address")):
            if old in ib and ver >= (1, 10, 0):
                v = ib.pop(old)
                ib.setdefault(new, [])
                ib[new] += v if isinstance(v, list) else [v]
                moved = True
        if moved:
            notes.append(f"tun «{ib.get('tag', 'tun')}»: inet4_/inet6_-поля перенесены в address / route_address")
        if "gso" in ib and ver >= (1, 11, 0):
            ib.pop("gso")
            notes.append("tun: убрано поле gso (больше не работает)")

    # 5) sniff/domain_strategy во входах → действия маршрутизации (с 1.11; удалены в 1.13)
    if ver >= (1, 11, 0):
        add_rules = []
        for ib in cfg.get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            old = {k: ib.pop(k) for k in INBOUND_OLD if k in ib}
            if not old:
                continue
            sel = {"inbound": [ib["tag"]]} if ib.get("tag") else {}
            if old.get("sniff"):
                add_rules.append({**sel, "action": "sniff", **({"timeout": old["sniff_timeout"]} if old.get("sniff_timeout") else {})})
            if old.get("domain_strategy"):
                add_rules.append({**sel, "action": "resolve", "strategy": old["domain_strategy"]})
            notes.append(f"вход «{ib.get('tag', ib.get('type'))}»: {', '.join(old)} → правила маршрутизации (action sniff/resolve)")
        if add_rules:
            rules = cfg.setdefault("route", route).setdefault("rules", [])
            have = {json.dumps(r, sort_keys=True) for r in rules if isinstance(r, dict)}
            rules[0:0] = [r for r in add_rules if json.dumps(r, sort_keys=True) not in have]

    # 6) outbound block/dns → действия reject / hijack-dns (с 1.11; удалены в 1.13)
    if ver >= (1, 11, 0):
        special = {o["tag"]: o["type"] for o in outs if o.get("type") in ("block", "dns") and o.get("tag")}
        if special:
            for _, r in _rules(cfg):
                if r.get("outbound") in special and "action" not in r:
                    t = special[r.pop("outbound")]
                    r["action"] = "reject" if t == "block" else "hijack-dns"
            for o in outs:
                if isinstance(o.get("outbounds"), list):
                    o["outbounds"] = [x for x in o["outbounds"] if x not in special]
            cfg["outbounds"] = [o for o in cfg.get("outbounds") or [] if not (isinstance(o, dict) and o.get("tag") in special)]
            if route.get("final") in special:
                route.pop("final")
            notes.append("outbound " + ", ".join(f"{t} ({v})" for t, v in special.items()) + " → действия reject / hijack-dns в правилах")

    # 7) переименование rule_set_ipcidr_match_source (1.10)
    if ver >= (1, 10, 0):
        n = 0
        for _, r in _rules(cfg):
            if "rule_set_ipcidr_match_source" in r:
                r["rule_set_ip_cidr_match_source"] = r.pop("rule_set_ipcidr_match_source")
                n += 1
        if n:
            notes.append(f"rule_set_ipcidr_match_source → rule_set_ip_cidr_match_source ({n})")
    return cfg, notes


def migrate_check(cfg, ver, binary):
    """Преобразует конфиг и проверяет его бинарником. → (ok, текст, notes, вывод check)."""
    new, notes = migrate_config(cfg, ver)
    if not notes:
        return False, "", notes, "нечего преобразовывать автоматически"
    text = json.dumps(new, indent=2, ensure_ascii=False) + "\n"
    cdir = os.path.dirname(os.path.abspath(CONFIG))
    tmp = os.path.join(cdir, ".panel-migrate.json")
    with open(tmp, "w") as f:
        f.write(text)
    try:
        rc, out = run([binary, "check", "-c", tmp], cwd=cdir)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    return rc == 0, text, notes, out[-1500:]


def compat_report(cfg, ver):
    """Сверяет используемые поля с версией sing-box (по списку устаревших возможностей из документации).
    Возвращает findings и диапазон версий, на котором конфиг рабочий."""
    findings, state = [], {"lo": (0, 0, 0), "hi": None}
    vs = _fv(ver) if ver else "?"

    def add(level, msg):
        if ver:
            findings.append({"level": level, "msg": msg})

    def legacy(used, what, repl, repl_since, removed):
        if not used:
            return
        if removed:
            state["hi"] = removed if state["hi"] is None else min(state["hi"], removed)
        if removed and _ge(ver, removed):
            add("error", f"{what} — удалено в sing-box {_fv(removed)} (у вас {vs}). Замена: {repl}.")
        elif _ge(ver, repl_since):
            add("warn", f"{what} — устарело, замена: {repl}" +
                (f". Старое удалят в {_fv(removed)}." if removed else "."))
        else:
            add("info", f"{what} — старый формат, для вашей версии {vs} он правильный "
                        f"(замена «{repl}» появилась в {_fv(repl_since)}).")

    def modern(used, what, since):
        if not used:
            return
        state["lo"] = max(state["lo"], since)
        if ver and not _ge(ver, since):
            add("error", f"{what} — нужен sing-box ≥ {_fv(since)}, у вас {vs}.")

    inbounds = [i for i in cfg.get("inbounds") or [] if isinstance(i, dict)]
    outbounds = [o for o in cfg.get("outbounds") or [] if isinstance(o, dict)]
    route, dns, exp = cfg.get("route") or {}, cfg.get("dns") or {}, cfg.get("experimental") or {}
    rules = _rules(cfg)
    tun = [i for i in inbounds if i.get("type") == "tun"]
    srv = [s for s in dns.get("servers") or [] if isinstance(s, dict)]
    ca = exp.get("clash_api") or {}
    cache = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}
    rsets = [r for r in route.get("rule_set") or [] if isinstance(r, dict)]

    legacy(any(k in t for t in tun for k in TUN_OLD), "tun: inet4_address / inet6_address / inet*_route_address",
           "address / route_address / route_exclude_address", (1, 10, 0), (1, 12, 0))
    modern(any("address" in t for t in tun), "tun: поле address", (1, 10, 0))
    legacy(any("gso" in t for t in tun), "tun: gso", "удалите поле, оно больше не работает", (1, 11, 0), (1, 13, 0))
    legacy(any(k in i for i in inbounds for k in INBOUND_OLD), "inbound: sniff / domain_strategy",
           "rule actions (sniff, resolve)", (1, 11, 0), (1, 13, 0))
    legacy(any(o.get("type") in ("block", "dns") for o in outbounds), "outbound типа block/dns",
           "rule actions (reject, hijack-dns)", (1, 11, 0), (1, 13, 0))
    legacy(any(o.get("type") == "wireguard" for o in outbounds), "outbound wireguard", "endpoints",
           (1, 11, 0), (1, 13, 0))
    modern(bool(cfg.get("endpoints")), "endpoints", (1, 11, 0))
    legacy(any(o.get("type") == "direct" and ("override_address" in o or "override_port" in o) for o in outbounds),
           "direct: override_address / override_port", "rule action route-options", (1, 11, 0), (1, 13, 0))
    modern(any("action" in r for _, r in rules), "правила с action", (1, 11, 0))
    legacy(any(k in r for _, r in rules for k in ("geoip", "geosite")) or "geoip" in route or "geosite" in route,
           "geoip / geosite", "rule_set", (1, 8, 0), (1, 12, 0))
    modern(bool(rsets) or any("rule_set" in r for _, r in rules), "rule_set", (1, 8, 0))
    legacy(any("rule_set_ipcidr_match_source" in r for _, r in rules), "rule_set_ipcidr_match_source",
           "rule_set_ip_cidr_match_source", (1, 10, 0), (1, 11, 0))
    legacy(any("address" in s and "type" not in s for s in srv), "dns.servers в старом формате (address)",
           "серверы нового формата (type)", (1, 12, 0), (1, 14, 0))
    modern(any("type" in s for s in srv), "dns.servers нового формата (type)", (1, 12, 0))
    legacy(any("outbound" in r for w, r in rules if w == "dns"), "dns-правило с outbound", "domain_resolver",
           (1, 12, 0), None)
    modern(bool(route.get("default_domain_resolver")) or any("domain_resolver" in o for o in outbounds),
           "domain_resolver", (1, 12, 0))
    legacy(any(k in ca for k in ("cache_file", "cache_id", "store_mode", "store_selected", "store_fakeip")),
           "clash_api: cache_file / store_selected", "experimental.cache_file", (1, 8, 0), None)
    modern(bool(cache), "experimental.cache_file", (1, 8, 0))
    legacy(any("download_detour" in r for r in rsets), "rule_set: download_detour", "http_client",
           (1, 14, 0), (1, 16, 0))
    legacy(bool(dns.get("independent_cache")), "dns.independent_cache", "см. migration guide sing-box",
           (1, 14, 0), (1, 16, 0))
    legacy(bool(cache.get("store_rdrc")), "cache_file.store_rdrc", "см. migration guide sing-box",
           (1, 14, 0), (1, 16, 0))

    lo, hi = state["lo"], state["hi"]
    conflict = bool(hi and lo >= hi)
    if conflict:
        findings.append({"level": "error", "msg": f"Конфиг смешивает форматы: новые поля требуют ≥ {_fv(lo)}, "
                         f"а старые удалены с {_fv(hi)}. Версии sing-box, на которой он целиком рабочий, нет."})
    order = {"error": 0, "warn": 1, "info": 2}
    findings.sort(key=lambda f: order[f["level"]])
    return {"findings": findings, "conflict": conflict,
            "range": {"min": _fv(lo) if lo > (0, 0, 0) else None, "max_excl": _fv(hi) if hi else None}}


@app.get("/api/compat")
def compat(user: str = Depends(auth)):
    try:
        cfg = _cfg_read()
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Конфиг не прочитан: {e}"}
    raw = sb_version()
    r = compat_report(cfg, parse_ver(raw))
    r.update(ok=True, version=raw, migratable=migrate_config(cfg, parse_ver(raw))[1])
    return r


@app.post("/api/compat/migrate")
def compat_migrate(body: dict, user: str = Depends(auth)):
    """Перевести устаревшие поля конфига в формат установленной версии: preview — показать и проверить, apply — применить."""
    raw = sb_version()
    ver = parse_ver(raw)
    if not ver:
        return {"ok": False, "error": "Версия sing-box не определена"}
    try:
        cfg = _cfg_read()
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Конфиг не прочитан: {e}"}
    ok, text, notes, out = migrate_check(cfg, ver, BINARY)
    if not notes:
        return {"ok": False, "error": "Преобразовывать нечего: устаревших полей, которые панель умеет переводить, нет"}
    if not ok:
        return {"ok": False, "notes": notes, "error": "Преобразованный конфиг не прошёл проверку sing-box:\n" + out}
    if body.get("action") != "apply":
        return {"ok": True, "notes": notes, "text": text}
    res = apply_config(text, "apply")
    if res.get("ok"):
        res["message"] = "Конфиг переведён в новый формат (" + str(len(notes)) + " изм.), служба перезапущена. Прежний — в «Бэкапах»"
    res["notes"] = notes
    return res


# ------------------------------------------------ обновление sing-box
BIN_BACKUPS = os.path.join(DATA, "bin-backups")
UPD_DIR = os.path.join(DATA, "update")
UPDATE_LOCK = threading.Lock()
SETTLE = (2.5, 2.0)                           # паузы перед проверкой, что служба поднялась после замены
BIN_KEEP = 5
REL_URL = "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=20"
DL_PREFIX = "https://github.com/SagerNet/sing-box/releases/download/"
ARCHES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "armv7",
          "i686": "386", "i386": "386", "s390x": "s390x", "riscv64": "riscv64", "loongarch64": "loong64"}
_rel = {"t": 0.0, "data": []}


def service_binary():
    """Путь к бинарнику, который реально запускает служба (из ExecStart), иначе первый sing-box из PATH."""
    rc, out = run(["systemctl", "show", SERVICE, "-p", "ExecStart"])
    m = re.search(r"path=(\S+)", out)
    if m and os.path.isfile(m.group(1)):
        return m.group(1)
    return shutil.which(BINARY)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ход долгих операций (скачивание, установка) для полосы прогресса в интерфейсе
PROG = {"task": "", "stage": "", "pct": 0, "done": 0, "total": 0, "active": False, "t": 0.0}


def prog(task=None, stage=None, pct=None, done=None, total=None, active=True):
    if task is not None:                       # новая операция: прежние счётчики не показываем
        PROG.update(done=0, total=0, pct=0, n=PROG.get("n", 0) + 1)
    for k, v in (("task", task), ("stage", stage), ("pct", pct), ("done", done), ("total", total)):
        if v is not None:
            PROG[k] = v
    PROG["active"], PROG["t"] = active, time.time()


def _copy_progress(r, f, h, limit, span):
    """Читает ответ r в файл f; span=(начало, конец) — какую часть полосы занимает скачивание."""
    try:
        total = int(r.headers.get("Content-Length") or 0)
    except (TypeError, ValueError, AttributeError):
        total = 0
    size = 0
    prog(done=0, total=total)
    while True:
        chunk = r.read(1 << 16)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise ValueError("файл больше допустимого размера")
        h.update(chunk)
        f.write(chunk)
        PROG["done"] = size
        if total:
            PROG["pct"] = int(span[0] + (span[1] - span[0]) * min(size, total) / total)
        PROG["t"] = time.time()
    return size


def _download(url, dest, limit=300 * 1024 * 1024, span=(0, 80)):
    req = urllib.request.Request(url, headers={"User-Agent": "singbox-panel"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=60) as r, open(dest, "wb") as f:
        size = _copy_progress(r, f, h, limit, span)
    return h.hexdigest(), size


def fetch_releases():
    arch = ARCHES.get(platform.machine().lower())
    if not arch:
        raise ValueError(f"архитектура {platform.machine()} не поддерживается обновлением из панели")
    req = urllib.request.Request(REL_URL, headers={"User-Agent": "singbox-panel",
                                                    "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.load(r)
    suffix, out = f"-linux-{arch}.tar.gz", []
    for rel in data:
        if rel.get("draft"):
            continue
        asset = next((a for a in rel.get("assets", [])
                      if a.get("name", "").startswith("sing-box-") and a["name"].endswith(suffix)), None)
        if not asset:
            continue
        tag = rel.get("tag_name", "")
        out.append({"tag": tag, "prerelease": bool(rel.get("prerelease")), "published": (rel.get("published_at") or "")[:10],
                    "url": asset.get("browser_download_url", ""), "size": asset.get("size"),
                    "digest": asset.get("digest") or ""})
    return out


def get_releases(refresh=False):
    if refresh or not _rel["data"] or time.time() - _rel["t"] > 600:
        _rel["data"], _rel["t"] = fetch_releases(), time.time()
    return _rel["data"]


def stage_release(tag):
    """Скачивает релиз из списка GitHub, сверяет sha256 (если GitHub её отдаёт), достаёт бинарник."""
    rel = next((r for r in get_releases() if r["tag"] == tag), None)
    if not rel:
        raise ValueError("релиз не найден в списке — обновите список")
    if not rel["url"].startswith(DL_PREFIX):
        raise ValueError("недопустимый адрес загрузки")
    shutil.rmtree(UPD_DIR, ignore_errors=True)
    wd = os.path.join(UPD_DIR, re.sub(r"[^\w.\-]", "_", tag))
    os.makedirs(wd)
    pkg, staged = os.path.join(wd, "pkg.tar.gz"), os.path.join(wd, "sing-box")
    prog("prepare", "Скачивание " + tag, 0)
    sha, size = _download(rel["url"], pkg)
    prog(stage="Проверка контрольной суммы и распаковка", pct=82)
    want = rel["digest"].split(":", 1)[1].lower() if rel["digest"].startswith("sha256:") else ""
    if want and want != sha:
        shutil.rmtree(UPD_DIR, ignore_errors=True)
        raise ValueError("контрольная сумма архива не совпала с указанной GitHub — файл повреждён или подменён")
    with tarfile.open(pkg, "r:gz") as tf:
        for m in tf:
            if m.isfile() and os.path.basename(m.name) == "sing-box":
                with open(staged, "wb") as f:
                    shutil.copyfileobj(tf.extractfile(m), f)
                break
        else:
            raise ValueError("в архиве нет файла sing-box")
    os.remove(pkg)
    os.chmod(staged, 0o755)
    return wd, staged, {"size": size, "verified": bool(want)}


def _wait_active():
    prog(stage="Ждём, что служба sing-box поднялась", pct=max(PROG["pct"], 75))
    time.sleep(SETTLE[0])
    if not _active():
        return False
    prog(pct=88)
    time.sleep(SETTLE[1])
    return _active()


def install_binary(src, label, new_config=None):
    """Подменяет бинарник службы, перезапускает; если служба не поднялась — возвращает прежний.
    new_config — текст конфига для новой версии (преобразованный); при неудаче возвращается и прежний конфиг."""
    target = service_binary()
    if not target:
        return {"ok": False, "error": "Не удалось определить путь к бинарнику sing-box"}
    target = os.path.realpath(target)
    old_line = (run([target, "version"])[1].splitlines() or ["?"])[0]
    old_v = parse_ver(old_line)
    os.makedirs(BIN_BACKUPS, exist_ok=True)
    bk = os.path.join(BIN_BACKUPS, f"sing-box-{_fv(old_v) if old_v else 'unknown'}-{datetime.now():%Y%m%d-%H%M%S}")
    tmp = target + ".panel-new"

    def put(path):
        shutil.copy2(path, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, target)               # атомарно; запущенный процесс продолжает работать со старым inode

    try:
        shutil.copy2(target, bk)
        os.utime(bk, None)                    # время копии — сейчас (у бинарника из пакета mtime бывает 1970-01-01)
        if os.path.isfile(CONFIG):            # конфиг на момент замены — пара к этой копии бинарника
            shutil.copy2(CONFIG, bk + ".config.json")
        prog(stage="Замена бинарника (прежний сохранён в резервной копии)", pct=40)
        put(src)
        if new_config is not None:
            os.makedirs(BACKUPS, exist_ok=True)
            shutil.copy2(CONFIG, os.path.join(BACKUPS, datetime.now().strftime("config-%Y%m%d-%H%M%S-before-migrate.json")))
            prog(stage="Запись преобразованного конфига", pct=50)
            _write_bytes(CONFIG, new_config.encode())
    except OSError as e:
        return {"ok": False, "error": f"Не удалось заменить {target}: {e}"}
    prog(stage="Перезапуск службы sing-box", pct=60)
    rc, out = run(["systemctl", "restart", SERVICE], timeout=60)
    if rc == 0 and _wait_active():
        keep = sorted((os.path.join(BIN_BACKUPS, n) for n in os.listdir(BIN_BACKUPS)
                       if not n.endswith(".config.json")), key=os.path.getmtime)
        for old in keep[:-BIN_KEEP]:
            for f in (old, old + ".config.json"):
                try:
                    os.remove(f)
                except OSError:
                    pass
        _version["v"] = ""
        new_line = (run([target, "version"])[1].splitlines() or ["?"])[0]
        nv = parse_ver(new_line)
        return {"ok": True, "backup": os.path.basename(bk),
                "message": f"sing-box {_fv(old_v) if old_v else '?'} → {_fv(nv) if nv else new_line}. Резервная копия: {os.path.basename(bk)}"}
    tail = run(["journalctl", "-u", SERVICE, "-n", "15", "--no-pager"])[1]
    put(bk)
    if new_config is not None and os.path.isfile(bk + ".config.json"):
        shutil.copy2(bk + ".config.json", CONFIG)
    run(["systemctl", "restart", SERVICE], timeout=60)
    return {"ok": False, "error": f"Служба не запустилась с версией {label}, возвращён прежний бинарник"
            + (" и прежний конфиг" if new_config is not None else "") + f".\n\n{tail}"}


FRESH_BIN = "/usr/local/bin/sing-box"
MIN_CONFIG = {"log": {"level": "info", "timestamp": True},
              "outbounds": [{"type": "direct", "tag": "direct"}],
              "route": {"final": "direct"}}


def unit_exists():
    return os.path.isfile(os.path.join(SYSTEMD_DIR, SERVICE + ".service")) or \
        run(["systemctl", "cat", SERVICE + ".service"])[0] == 0


def unit_text(binary):
    return f"""[Unit]
Description=sing-box service (installed by singbox-panel)
After=network.target nss-lookup.target network-online.target
Wants=network-online.target

[Service]
User=root
WorkingDirectory=/var/lib/sing-box
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE
ExecStart={binary} -D /var/lib/sing-box -c {CONFIG} run
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
"""


def _own_workdir(path):
    """Служба работает от root с урезанными capabilities (без CAP_DAC_OVERRIDE): каталог и cache.db,
    оставшиеся от прежней установки под другим пользователем (например, sing-box), дали бы «permission denied»."""
    try:
        os.chown(path, 0, 0)
        os.chmod(path, 0o755)
        for n in os.listdir(path):
            p = os.path.join(path, n)
            if not os.path.islink(p):
                os.chown(p, 0, 0)
    except (OSError, AttributeError):
        pass


def _old_name(path):
    return f"{path}.old-{datetime.now().strftime('%Y%m%d-%H%M%S')}"


def _undo_moves(moved):
    for src, dst in reversed(moved):
        try:
            os.replace(dst, src)
        except OSError:
            pass


def install_fresh(staged, label, target, need_unit):
    """Первая установка: бинарник, (при необходимости) systemd-юнит, запуск. При неудаче всё созданное убирается."""
    global BINARY
    target = target or FRESH_BIN
    made = []
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.makedirs("/var/lib/sing-box", exist_ok=True)
        if need_unit:
            _own_workdir("/var/lib/sing-box")
        if not os.path.exists(target):
            made.append(target)
        prog(stage="Копирование бинарника в " + target, pct=40)
        tmp = target + ".panel-new"
        shutil.copy2(staged, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, target)
        if need_unit:
            upath = os.path.join(SYSTEMD_DIR, SERVICE + ".service")
            os.makedirs(SYSTEMD_DIR, exist_ok=True)
            with open(upath, "w") as f:
                f.write(unit_text(target))
            made.append(upath)
            run(["systemctl", "daemon-reload"])
        prog(stage="Создание и запуск службы " + SERVICE, pct=60)
        rc, out = run(["systemctl", "enable", "--now", SERVICE], timeout=60)
    except OSError as e:
        rc, out = 1, str(e)
    if rc == 0 and _wait_active():
        BINARY = target
        _version["v"] = ""
        return {"ok": True, "message": f"{label} установлен ({target}), служба {SERVICE} включена и запущена"}
    tail = run(["journalctl", "-u", SERVICE, "-n", "15", "--no-pager"])[1]
    run(["systemctl", "disable", "--now", SERVICE])
    for f in made:
        try:
            os.remove(f)
        except OSError:
            pass
    if need_unit:
        run(["systemctl", "daemon-reload"])
    return {"ok": False, "error": f"Служба не запустилась, установка отменена (бинарник и юнит убраны).\n\n{out}\n{tail}"}


def ensure_config(staged):
    """Если конфига нет — создаёт минимальный (проверенный устанавливаемой версией). Возвращает True, если создал."""
    if os.path.isfile(CONFIG):
        return False
    cdir = os.path.dirname(os.path.abspath(CONFIG))
    os.makedirs(cdir, exist_ok=True)
    mc = json.loads(json.dumps(MIN_CONFIG))
    mc["experimental"] = {"clash_api": {"external_controller": CLASH_DEFAULT, "secret": secrets.token_hex(16)},
                          "cache_file": {"enabled": True}}      # выбор сервера из панели и его сохранение после перезапуска
    text = json.dumps(mc, indent=2) + "\n"
    tmp = os.path.join(cdir, ".panel-min.json")
    with open(tmp, "w") as f:
        f.write(text)
    try:
        rc, out = run([staged, "check", "-c", tmp], cwd=cdir)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    if rc != 0:
        raise ValueError("Минимальный конфиг не прошёл проверку:\n" + out[-800:])
    _write_bytes(CONFIG, text.encode())
    return True


@app.get("/api/update/info")
def update_info(refresh: int = 0, user: str = Depends(auth)):
    raw = sb_version()
    cur, err, rels = parse_ver(raw), "", []
    try:
        for r in get_releases(bool(refresh)):
            v = parse_ver(r["tag"])
            rels.append({"tag": r["tag"], "prerelease": r["prerelease"], "published": r["published"],
                         "size": r["size"], "verified": r["digest"].startswith("sha256:"),
                         "newer": bool(cur and v and v > cur), "current": bool(cur and v == cur)})
    except (OSError, ValueError) as e:        # URLError — подкласс OSError
        err = f"Список релизов не получен (GitHub недоступен с сервера?): {e}"
    target = service_binary()
    pkg_name = dpkg_owner(target)
    pkg = bool(pkg_name)
    backups = []
    if os.path.isdir(BIN_BACKUPS):
        names = [n for n in os.listdir(BIN_BACKUPS) if not n.endswith(".config.json")]
        for n in sorted(names, key=lambda n: os.path.getmtime(os.path.join(BIN_BACKUPS, n)), reverse=True):
            p = os.path.join(BIN_BACKUPS, n)
            backups.append({"name": n, "size": os.path.getsize(p), "has_config": os.path.isfile(p + ".config.json"),
                            "time": _bk_time(n, p)})
    return {"ok": True, "version": raw, "binary": target, "arch": platform.machine(), "dpkg": pkg, "pkg_name": pkg_name,
            "held": bool(pkg_name) and pkg_name in run(["apt-mark", "showhold"])[1].split(),
            "fresh": not target, "no_config": not os.path.isfile(CONFIG), "no_unit": not unit_exists(),
            "releases": rels, "error": err, "backups": backups}


@app.get("/api/progress")
def progress_get(user: str = Depends(auth)):
    return {"ok": True, **PROG}


@app.post("/api/update/prepare")
def update_prepare(body: dict, user: str = Depends(auth)):
    tag = str(body.get("tag", ""))
    if not UPDATE_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "Другое обновление уже выполняется"}
    try:
        try:
            wd, staged, info = stage_release(tag)
        except (OSError, ValueError, tarfile.TarError) as e:
            return {"ok": False, "error": f"Не удалось подготовить {tag}: {e}"}
        prog(stage="Пробный запуск скачанного бинарника", pct=88)
        rc, out = run([staged, "version"], timeout=20)
        if rc != 0:
            return {"ok": False, "error": "Скачанный бинарник не запускается на этой системе:\n" + out}
        prog(stage="Проверка конфига новой версией", pct=94)
        cdir = os.path.dirname(os.path.abspath(CONFIG))
        no_config = not os.path.isfile(CONFIG)
        fresh = not service_binary()
        replace = fresh and not no_config        # первая установка, а конфиг остался от прежнего sing-box: заменим
        crc, cout = (0, "") if (no_config or replace) else run([staged, "check", "-c", CONFIG], cwd=cdir)
        try:
            comp = [f for f in compat_report(_cfg_read(), parse_ver(tag))["findings"] if f["level"] in ("error", "warn")]
        except (OSError, ValueError):
            comp = []
        meta = {"tag": tag, "sha256": _sha256_file(staged), "version": out.splitlines()[0]}
        mig = None
        if crc != 0:                              # новая версия не принимает конфиг — пробуем перевести устаревшие поля
            prog(stage="Преобразование конфига под новую версию", pct=96)
            try:
                m_ok, m_text, m_notes, m_out = migrate_check(_cfg_read(), parse_ver(meta["version"]) or parse_ver(tag), staged)
            except (OSError, ValueError) as e:
                m_ok, m_text, m_notes, m_out = False, "", [], str(e)
            mig = {"ok": m_ok, "notes": m_notes, "output": "" if m_ok else m_out}
            if m_ok:
                _write_bytes(os.path.join(wd, "config.migrated.json"), m_text.encode())
                meta["migrate_src"] = _sha256_file(CONFIG)
        with open(os.path.join(wd, "meta.json"), "w") as f:
            json.dump(meta, f)
        prog(stage="Готово к установке", pct=100, active=False)
        return {"ok": True, "tag": tag, "version": meta["version"], "size": info["size"], "verified": info["verified"],
                "check_ok": crc == 0 or bool(mig and mig["ok"]), "check_output": cout[-1500:] if crc != 0 else "", "compat": comp,
                "migrate": mig,
                "no_config": no_config, "fresh": fresh, "no_unit": not unit_exists(), "replace_config": replace,
                "old_name": os.path.basename(_old_name(CONFIG)) if replace else ""}
    finally:
        PROG["active"] = False
        UPDATE_LOCK.release()


@app.post("/api/update/install")
def update_install(body: dict, user: str = Depends(auth)):
    tag = str(body.get("tag", ""))
    if not UPDATE_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "Другое обновление уже выполняется"}
    try:
        wd = os.path.join(UPD_DIR, re.sub(r"[^\w.\-]", "_", tag))
        staged = os.path.join(wd, "sing-box")
        try:
            with open(os.path.join(wd, "meta.json")) as f:
                meta = json.load(f)
        except (OSError, ValueError):
            return {"ok": False, "error": "Сначала нажмите «Скачать и проверить» для этой версии"}
        if meta.get("tag") != tag or not os.path.isfile(staged) or _sha256_file(staged) != meta.get("sha256"):
            return {"ok": False, "error": "Подготовленный файл изменился или пропал — подготовьте версию заново"}
        fresh = not service_binary()
        prog("install", "Проверка подготовленного файла и конфига", 10)
        migrated = None
        mpath = os.path.join(wd, "config.migrated.json")
        if os.path.isfile(CONFIG) and not fresh:
            crc, cout = run([staged, "check", "-c", CONFIG], cwd=os.path.dirname(os.path.abspath(CONFIG)))
            if crc != 0:
                if os.path.isfile(mpath) and meta.get("migrate_src") == _sha256_file(CONFIG):
                    with open(mpath) as f:
                        migrated = f.read()          # преобразованный при подготовке и проверенный новой версией
                elif os.path.isfile(mpath):
                    return {"ok": False, "error": "Конфиг изменился после подготовки — нажмите «Скачать и проверить» ещё раз"}
                else:                                 # конфиг мог измениться после подготовки
                    return {"ok": False, "error": "Новая версия не принимает текущий конфиг:\n" + cout[-1500:]}
        with LOCK:
            target, need_unit = service_binary(), not unit_exists()
            moved = []                        # (старое имя, новое имя): вернуть при неудаче
            notes = []
            if fresh:
                # первая установка: остатки прежнего sing-box (конфиг, юнит без бинарника) переименовываем, а не используем
                if os.path.isfile(CONFIG):
                    dst = _old_name(CONFIG)
                    os.replace(CONFIG, dst)
                    moved.append((CONFIG, dst))
                    notes.append(f"Найден конфиг от прежней установки sing-box — переименован в {dst} и создан новый: "
                                 "старые порты, пути и поля могли помешать запуску новой версии. Нужные настройки можно перенести "
                                 "вручную на вкладке «Настройки → Конфиг»")
                upath = os.path.join(SYSTEMD_DIR, SERVICE + ".service")
                if os.path.isfile(upath):
                    try:
                        with open(upath) as f:
                            ours = "installed by singbox-panel" in f.read()
                    except OSError:
                        ours = False
                    if not ours:
                        dst = _old_name(upath)
                        os.replace(upath, dst)
                        moved.append((upath, dst))
                        notes.append(f"Найдена служба {SERVICE}.service от прежней установки (её бинарника нет) — переименована в {dst}, создана новая")
                need_unit = True
            created = False
            prog(stage="Подготовка конфига", pct=25)
            try:
                created = ensure_config(staged)
            except (OSError, ValueError) as e:
                _undo_moves(moved)
                return {"ok": False, "error": f"Не удалось создать конфиг: {e}"}
            if target and not need_unit:
                res = install_binary(staged, meta["version"], migrated)
                if res["ok"] and migrated:
                    res["message"] += ". Конфиг переведён в формат новой версии (прежний — в резервной копии рядом с бинарником и в «Бэкапах»)"
            else:
                res = install_fresh(staged, meta["version"], target, need_unit)
                if not res["ok"] and created:
                    try:
                        os.remove(CONFIG)
                    except OSError:
                        pass
                if not res["ok"]:
                    _undo_moves(moved)
                    run(["systemctl", "daemon-reload"])
            if res["ok"] and created:
                res["message"] += f". Создан минимальный конфиг {CONFIG} (выход direct, Clash API для выбора серверов) — добавьте подписку на вкладке «Подписка»"
            if res["ok"] and notes:
                res["message"] += ".\n\n" + "\n".join("ℹ " + n for n in notes)
        if res["ok"]:
            shutil.rmtree(UPD_DIR, ignore_errors=True)
            pkg_name = dpkg_owner(service_binary())
            if pkg_name and body.get("hold") and shutil.which("apt-mark"):
                rc, out = run(["apt-mark", "hold", pkg_name])
                res["message"] += (f". Пакет {pkg_name} закреплён (apt-mark hold): apt upgrade не вернёт старую версию" if rc == 0
                                   else f". Не удалось закрепить пакет {pkg_name}: {out.strip()[-200:]}")
        return res
    finally:
        PROG["active"] = False
        UPDATE_LOCK.release()


def _bk_time(name, path):
    """Время резервной копии: из имени (…-20261027-235838), иначе по mtime файла."""
    m = re.search(r"-(\d{8})-(\d{6})$", name)
    if m:
        try:
            return datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S").strftime("%Y-%m-%d %H:%M")
        except ValueError:
            pass
    return datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M")


def dpkg_owner(path):
    """Имя deb-пакета, которому принадлежит файл (или '')."""
    if not path or not shutil.which("dpkg"):
        return ""
    rc, out = run(["dpkg", "-S", os.path.realpath(path)])
    if rc != 0:
        return ""
    name = out.strip().splitlines()[0].split(":")[0].strip() if out.strip() else ""
    return name if re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", name) else ""


@app.post("/api/update/hold")
def update_hold(body: dict, user: str = Depends(auth)):
    """Закрепить/открепить пакет sing-box в apt, чтобы apt upgrade не заменял версию, поставленную из панели."""
    name = dpkg_owner(service_binary())
    if not name:
        return {"ok": False, "error": "sing-box установлен не из deb-пакета — закреплять нечего"}
    if not shutil.which("apt-mark"):
        return {"ok": False, "error": "apt-mark не найден"}
    hold = bool(body.get("hold"))
    rc, out = run(["apt-mark", "hold" if hold else "unhold", name])
    if rc != 0:
        return {"ok": False, "error": out.strip()[-300:] or f"apt-mark: код {rc}"}
    return {"ok": True, "message": (f"Пакет {name} закреплён: apt upgrade не будет его обновлять" if hold
                                    else f"Закрепление пакета {name} снято: apt снова будет его обновлять")}


@app.post("/api/update/rollback")
def update_rollback(body: dict, user: str = Depends(auth)):
    name = os.path.basename(str(body.get("name", "")))
    path = os.path.join(BIN_BACKUPS, name)
    snap = path + ".config.json"
    if not name or name.endswith(".config.json") or not os.path.isfile(path):
        return {"ok": False, "error": "Резервная копия не найдена"}
    with_cfg = bool(body.get("restore_config")) and os.path.isfile(snap)
    # старая версия должна принять тот конфиг, с которым ей предстоит работать
    rc, out = run([path, "check", "-c", snap if with_cfg else CONFIG], cwd=os.path.dirname(os.path.abspath(CONFIG)))
    if rc != 0:
        hint = "" if with_cfg or not os.path.isfile(snap) else \
            "\n\nМожно откатиться вместе с конфигом, который был при установке (кнопка «с конфигом»)."
        return {"ok": False, "error": f"Эта версия не принимает {'сохранённый' if with_cfg else 'текущий'} конфиг:\n"
                                      f"{out[-1200:]}{hint}"}
    if not UPDATE_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "Другое обновление уже выполняется"}
    try:
        with LOCK:
            old_cfg = None
            if with_cfg:
                with open(CONFIG, "rb") as f:
                    old_cfg = f.read()
                os.makedirs(BACKUPS, exist_ok=True)       # текущий конфиг сохраняется, откат отката возможен
                shutil.copy2(CONFIG, os.path.join(BACKUPS, datetime.now().strftime("config-%Y%m%d-%H%M%S-before-rollback.json")))
                _write_bytes(CONFIG, open(snap, "rb").read())
            res = install_binary(path, name)
            if with_cfg and res["ok"]:
                res["message"] += ". Конфиг возвращён к состоянию на момент установки."
            elif with_cfg:
                _write_bytes(CONFIG, old_cfg)
                run(["systemctl", "restart", SERVICE], timeout=60)
                res["error"] += "\n\nКонфиг возвращён к состоянию до отката."
            return res
    finally:
        PROG["active"] = False
        UPDATE_LOCK.release()


def _write_bytes(path, data):
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o600
    tmp = path + ".panel-new"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ------------------------------------------------ проверка окружения: бинарник / служба / конфиг
CONFIG_CANDIDATES = ["/etc/sing-box/config.json", "/etc/singbox/config.json",
                     "/usr/local/etc/sing-box/config.json", "/opt/sing-box/config.json"]


def _exec_argv():
    """Аргументы запуска из ExecStart юнита: ['/usr/bin/sing-box', '-D', '/var/lib/sing-box', '-C', '/etc/sing-box', 'run']."""
    out = run(["systemctl", "show", SERVICE, "-p", "ExecStart"])[1]
    m = re.search(r"argv\[\]=(.*?)\s;\s", out)
    try:
        return shlex.split(m.group(1)) if m else []
    except ValueError:
        return []


def _argv_config(argv):
    """(файлы -c, каталоги -C) из аргументов службы; относительные пути считаются от -D."""
    files, dirs, workdir = [], [], ""
    for i, a_ in enumerate(argv):
        nxt = argv[i + 1] if i + 1 < len(argv) else ""
        if a_ in ("-D", "--directory"):
            workdir = nxt
        elif a_ in ("-c", "--config") and nxt:
            files.append(nxt)
        elif a_ in ("-C", "--config-directory") and nxt:
            dirs.append(nxt)
        elif a_.startswith("--config="):
            files.append(a_.split("=", 1)[1])
        elif a_.startswith("--config-directory="):
            dirs.append(a_.split("=", 1)[1])
    fix = lambda p: p if os.path.isabs(p) or not workdir else os.path.join(workdir, p)
    return [fix(p) for p in files], [fix(p) for p in dirs]


def health_report():
    checks = []

    def add(id_, level, title, detail="", fix=""):
        checks.append({"id": id_, "level": level, "title": title, "detail": detail, "fix": fix})

    # --- systemd и служба
    rc, out = run(["systemctl", "show", SERVICE, "-p", "LoadState,UnitFileState,FragmentPath,ActiveState"])
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    loaded = False
    if rc != 0 or "LoadState" not in d:
        add("systemd", "error", "systemd недоступен", out[:300], "Панель управляет службой через systemctl")
    elif d["LoadState"] == "not-found":
        lst = run(["systemctl", "list-unit-files", "--no-legend", "sing*box*.service"])[1]
        names = [l.split()[0] for l in lst.splitlines() if l.split() and l.split()[0].endswith(".service")]
        add("unit", "error", f"Служба {SERVICE}.service не найдена в systemd",
            ("Найдены похожие юниты: " + ", ".join(names)) if names else "Юнит sing-box в системе не установлен.",
            "Если служба называется иначе, задайте SBP_SERVICE в /etc/default/singbox-panel и перезапустите панель"
            if names else "Установите sing-box (в пакете есть юнит) или создайте свой юнит")
    elif d["LoadState"] == "masked":
        add("unit", "error", f"Служба {SERVICE}.service замаскирована (masked)", d.get("FragmentPath", ""),
            f"systemctl unmask {SERVICE}")
    else:
        loaded = True
        ufs = d.get("UnitFileState", "")
        if ufs == "disabled":
            add("unit", "warn", f"Служба {SERVICE}.service найдена, но не включена в автозапуск",
                d.get("FragmentPath", ""), f"systemctl enable {SERVICE}")
        else:
            add("unit", "ok", f"Служба {SERVICE}.service найдена в systemd",
                f"{d.get('FragmentPath', '')} · автозапуск: {ufs or '—'}")

    # --- бинарник
    path = service_binary()
    if not path:
        add("binary", "error", "Бинарник sing-box не найден",
            "Нет ни в ExecStart службы, ни в PATH", "Установите sing-box или задайте SBP_BINARY в /etc/default/singbox-panel")
    else:
        rc, out = run([path, "version"], timeout=10)
        if rc != 0:
            add("binary", "error", "Бинарник найден, но не запускается", f"{path}: {out[:200]}")
        else:
            add("binary", "ok", f"Бинарник: {path}", out.splitlines()[0] if out else "")
        mine = shutil.which(BINARY)
        if mine and os.path.realpath(mine) != os.path.realpath(path):
            add("binary-mismatch", "warn", "Панель и служба используют разные бинарники",
                f"панель: {mine}; служба: {path}", "Уберите SBP_BINARY из /etc/default/singbox-panel")

    # --- конфиг
    argv = _exec_argv() if loaded else []
    files, dirs = _argv_config(argv)
    if not os.path.exists(CONFIG):
        others = [p for p in dict.fromkeys(CONFIG_CANDIDATES + files) if os.path.isfile(p) and p != CONFIG]
        add("config", "error", f"Конфиг {CONFIG} не найден",
            ("Найдены другие файлы: " + ", ".join(others)) if others else "Файла нет, в типичных местах /etc/… тоже.",
            "Укажите верный путь в SBP_CONFIG (/etc/default/singbox-panel) и перезапустите панель" if others
            else "Создайте конфиг sing-box или укажите путь в SBP_CONFIG")
    elif os.path.isdir(CONFIG):
        add("config", "error", f"{CONFIG} — каталог, а не файл", "", "Укажите в SBP_CONFIG путь к JSON-файлу")
    elif not os.access(CONFIG, os.R_OK):
        add("config", "error", f"Конфиг {CONFIG} нельзя прочитать", "Недостаточно прав", "Панель должна работать от root")
    else:
        try:
            cfg = _cfg_read()
            if not isinstance(cfg, dict):
                raise ValueError("корень должен быть объектом {…}")
        except ValueError as e:
            add("config", "error", f"Конфиг {CONFIG} не разобран как JSON", str(e)[:200],
                "Панель не поддерживает комментарии в JSON. Исправьте файл вручную или восстановите бэкап")
        else:
            ni, no = len(cfg.get("inbounds") or []), len(cfg.get("outbounds") or [])
            add("config", "warn" if not (ni or no) else "ok", f"Конфиг: {CONFIG}",
                f"inbounds: {ni}, outbounds: {no}" + ("; конфиг пустой" if not (ni or no) else ""))

    # --- тот ли файл читает служба
    if argv:
        if files:
            if os.path.realpath(files[0]) != os.path.realpath(CONFIG):
                add("config-match", "warn", "Служба читает не тот файл, что правит панель",
                    f"служба: -c {files[0]}; панель: {CONFIG}", "Задайте SBP_CONFIG=" + files[0])
            else:
                add("config-match", "ok", "Служба читает тот же файл, что и панель")
        elif dirs:
            inside = os.path.realpath(os.path.dirname(os.path.abspath(CONFIG))) == os.path.realpath(dirs[0])
            add("config-match", "warn" if not inside else "info",
                f"Служба запускается с каталогом конфигов (-C {dirs[0]})",
                "Панель редактирует один файл и не видит остальные файлы каталога" +
                ("" if inside else f"; ваш {CONFIG} вообще не в этом каталоге"),
                "" if inside else f"Задайте SBP_CONFIG на файл внутри {dirs[0]}")
    order = {"error": 0, "warn": 1, "info": 2, "ok": 3}
    checks.sort(key=lambda c: order[c["level"]])
    return checks


@app.get("/api/health")
def health(user: str = Depends(auth)):
    checks = health_report()
    return {"ok": True, "checks": checks, "errors": sum(c["level"] == "error" for c in checks),
            "warns": sum(c["level"] == "warn" for c in checks)}


# ================================================ шлюз / прокси-сервер / доступ
# Всё здесь выполняется только по кнопке и полностью обратимо.
PROC_SYS = os.environ.get("SBP_PROC_SYS", "/proc/sys")
GW_DIR = os.path.join(DATA, "gateway")
GW_UNIT = "singbox-panel-gateway"
PANEL_UNIT = os.environ.get("SBP_PANEL_UNIT", "singbox-panel")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")


def _read_sys(rel):
    try:
        with open(os.path.join(PROC_SYS, rel)) as f:
            return f.read().strip()
    except OSError:
        return None


def _write_sys(rel, val):
    try:
        with open(os.path.join(PROC_SYS, rel), "w") as f:
            f.write(str(val))
        return True
    except OSError:
        return False


def net_ifaces():
    rc, out = run(["ip", "-j", "-4", "addr", "show"])
    try:
        data = json.loads(out) if rc == 0 else []
    except ValueError:
        data = []
    res = []
    for d in data:
        name = d.get("ifname", "")
        if not name or name == "lo":
            continue
        addrs = [f"{a['local']}/{a['prefixlen']}" for a in d.get("addr_info", [])
                 if a.get("family") == "inet" and "local" in a]
        res.append({"name": name, "addrs": addrs, "state": d.get("operstate", "")})
    return res


def _is_tunlike(name, tun):
    return name == tun or name.startswith(("tun", "sing", "utun", "docker", "br-", "veth", "wg"))


def default_route_if(tun):
    rc, out = run(["ip", "-j", "-4", "route", "show", "default"])
    try:
        routes = json.loads(out) if rc == 0 else []
    except ValueError:
        routes = []
    routes = [r for r in routes if r.get("dev") and not _is_tunlike(r["dev"], tun)]
    routes.sort(key=lambda r: r.get("metric", 0))
    return routes[0]["dev"] if routes else ""


def iface_network(ifaces, name):
    import ipaddress
    for i in ifaces:
        if i["name"] == name and i["addrs"]:
            return str(ipaddress.ip_interface(i["addrs"][0]).network)
    return ""


def gateway_status():
    st = load_state().get("gateway") or {}
    ifaces = net_ifaces()
    tun = tun_name([i["name"] for i in ifaces])
    wan = default_route_if(tun)
    ipt = shutil.which("iptables")
    rc, out = run(["systemctl", "is-active", GW_UNIT])
    rules = bool(ipt) and run([ipt, "-w", "-t", "nat", "-S", "SBP-GW"])[0] == 0
    return {"ok": True, "enabled": bool(st.get("enabled")), "params": st.get("params") or {},
            "unit_active": out.strip() == "active", "rules_present": rules,
            "ip_forward": _read_sys("net/ipv4/ip_forward") == "1",
            "iptables": bool(ipt), "tun": tun,
            "ifaces": [i for i in ifaces if not _is_tunlike(i["name"], tun)],
            "detected": {"wan": wan, "lan": wan,
                         "subnet": iface_network(ifaces, wan)}}


def _gw_sysctl_paths(lan):
    paths = ["net/ipv4/ip_forward"]
    for k in ("all", "default", lan):
        paths += [f"net/ipv4/conf/{k}/send_redirects", f"net/ipv4/conf/{k}/rp_filter"]
    return paths


def gw_scripts(p, prev):
    ipt = shutil.which("iptables") or "iptables"
    hdr = f'#!/bin/sh\n# Создано singbox-panel (режим шлюза). Не редактируйте вручную.\nIPT="{ipt} -w"\n'
    clean = """\
for spec in "nat POSTROUTING SBP-GW" "filter FORWARD SBP-GW-FWD" "mangle FORWARD SBP-GW-MSS"; do
  set -- $spec
  while $IPT -t $1 -D $2 -j $3 2>/dev/null; do :; done
  $IPT -t $1 -F $3 2>/dev/null
  $IPT -t $1 -X $3 2>/dev/null
done
"""
    restore = "".join(f"echo {shlex.quote(str(v))} > /proc/sys/{k} 2>/dev/null\n" for k, v in prev.items()
                      if v is not None).replace("/proc/sys", PROC_SYS)
    setv = f"echo 1 > {PROC_SYS}/net/ipv4/ip_forward || true\n"
    for k in ("all", "default", p["lan_if"]):
        setv += (f"echo 0 > {PROC_SYS}/net/ipv4/conf/{k}/send_redirects 2>/dev/null || true\n"
                 f"echo 2 > {PROC_SYS}/net/ipv4/conf/{k}/rp_filter 2>/dev/null || true\n")
    sub, wan = shlex.quote(p["subnet"]), shlex.quote(p["wan_if"])
    rules = f"""\
$IPT -t nat -N SBP-GW
$IPT -t nat -A SBP-GW -s {sub} -o {wan} -j MASQUERADE
$IPT -t nat -I POSTROUTING 1 -j SBP-GW
$IPT -N SBP-GW-FWD
$IPT -A SBP-GW-FWD -s {sub} -j ACCEPT
$IPT -A SBP-GW-FWD -d {sub} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
if $IPT -C FORWARD -j SBP-KS-F-A 2>/dev/null || $IPT -C FORWARD -j SBP-KS-F-B 2>/dev/null; then
  $IPT -A FORWARD -j SBP-GW-FWD
else
  $IPT -I FORWARD 1 -j SBP-GW-FWD
fi
$IPT -t mangle -N SBP-GW-MSS
$IPT -t mangle -A SBP-GW-MSS -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
$IPT -t mangle -I FORWARD 1 -j SBP-GW-MSS
"""
    up = hdr + clean + "set -e\n" + setv + rules
    down = hdr + clean + restore + "exit 0\n"
    return up, down


def gw_unit_text():
    return f"""[Unit]
Description=singbox-panel: правила шлюза (NAT/forward)
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh {GW_DIR}/up.sh
ExecStartPost=-/bin/sh -c 'test -f {KS_DIR}/up.sh && /bin/sh {KS_DIR}/up.sh'
ExecStop=/bin/sh {GW_DIR}/down.sh

[Install]
WantedBy=multi-user.target
"""


def gateway_enable(body):
    with LOCK:
        if not shutil.which("iptables"):
            rc, out = run(["apt-get", "install", "-y", "-qq", "iptables"], timeout=300)
            if rc != 0 or not shutil.which("iptables"):
                return {"ok": False, "error": "Не удалось установить iptables:\n" + out[-400:]}
        info = gateway_status()
        names = {i["name"] for i in info["ifaces"]}
        lan = str(body.get("lan_if") or info["detected"]["lan"]).strip()
        wan = str(body.get("wan_if") or info["detected"]["wan"] or lan).strip()
        if not IFACE_RE.match(lan) or lan not in names:
            return {"ok": False, "error": f"Интерфейс локальной сети «{lan}» не найден"}
        if not IFACE_RE.match(wan) or wan not in names:
            return {"ok": False, "error": f"Выходной интерфейс «{wan}» не найден"}
        import ipaddress
        sub = str(body.get("subnet") or iface_network(net_ifaces(), lan)).strip()
        try:
            sub = str(ipaddress.ip_network(sub, strict=False))
        except ValueError:
            return {"ok": False, "error": f"Неверная подсеть «{sub}»"}
        p = {"lan_if": lan, "wan_if": wan, "subnet": sub}
        st = load_state()
        gw = st.get("gateway") or {}
        prev = gw.get("prev")
        if not gw.get("enabled") or not prev:       # исходные значения запоминаем один раз
            prev = {k: _read_sys(k) for k in _gw_sysctl_paths(lan)}
        up, down = gw_scripts(p, prev)
        os.makedirs(GW_DIR, exist_ok=True)
        for name, text in (("up.sh", up), ("down.sh", down)):
            with open(os.path.join(GW_DIR, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(GW_DIR, name), 0o755)
        with open(os.path.join(SYSTEMD_DIR, GW_UNIT + ".service"), "w") as f:
            f.write(gw_unit_text())
        run(["systemctl", "daemon-reload"])
        rc, out = run(["systemctl", "enable", GW_UNIT])
        rc2, out2 = run(["systemctl", "restart", GW_UNIT], timeout=60)
        if rc2 != 0:
            run(["sh", os.path.join(GW_DIR, "down.sh")])
            return {"ok": False, "error": "Не удалось применить правила:\n" + (out2 or out)[-500:]}
        st["gateway"] = {"enabled": True, "params": p, "prev": prev, "since": int(time.time())}
        save_state(st)
        return {"ok": True, "message": f"Режим шлюза включён: {sub} → NAT через {wan}", **gateway_status()}


def gateway_disable():
    with LOCK:
        run(["systemctl", "disable", "--now", GW_UNIT], timeout=60)
        down = os.path.join(GW_DIR, "down.sh")
        if os.path.exists(down):
            run(["sh", down])                       # на случай, если ExecStop не отработал
        for f in (os.path.join(SYSTEMD_DIR, GW_UNIT + ".service"), os.path.join(GW_DIR, "up.sh"), down):
            try:
                os.remove(f)
            except OSError:
                pass
        run(["systemctl", "daemon-reload"])
        st = load_state()
        st.pop("gateway", None)
        save_state(st)
        return {"ok": True, "message": "Режим шлюза выключен, настройки ядра возвращены как были", **gateway_status()}


@app.get("/api/gateway")
def get_gateway(user: str = Depends(auth)):
    return gateway_status()


@app.post("/api/gateway")
def set_gateway(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act == "enable":
        return gateway_enable(body)
    if act == "disable":
        return gateway_disable()
    raise HTTPException(400, "Недопустимое действие")


RESET_WORD = "УДАЛИТЬ"


def _rm(path, log):
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
        log.append("удалено: " + path)
    except FileNotFoundError:
        pass
    except OSError as e:
        log.append(f"не удалось удалить {path}: {e}")


@app.post("/api/reset")
def reset_all(body: dict, user: str = Depends(auth)):
    """Возврат к состоянию «до панели»: шлюз, служба и конфиг sing-box, подписки, бэкапы, настройки панели.
    Бинарник и юнит удаляются, только если их поставила панель. Сама панель остаётся работать."""
    if str(body.get("confirm", "")).strip().upper() not in (RESET_WORD, "DELETE"):     # DELETE — в английском интерфейсе
        return {"ok": False, "error": f"Для подтверждения введите слово {RESET_WORD}"}
    log = []
    with LOCK:
        gateway_disable()
        log.append("режим шлюза выключен")
        ks_disable()
        log.append("kill switch выключен")
        run(["systemctl", "disable", "--now", SERVICE + ".service"], timeout=60)
        log.append("служба sing-box остановлена и отключена")
        upath = os.path.join(SYSTEMD_DIR, SERVICE + ".service")
        ours = False
        try:
            with open(upath) as f:
                ours = "installed by singbox-panel" in f.read()
        except OSError:
            pass
        _rm(limits_path(), log)
        try:
            os.rmdir(os.path.dirname(limits_path()))
        except OSError:
            pass
        if ours:
            binary = service_binary()
            _rm(upath, log)
            if binary and os.path.abspath(binary) == os.path.abspath(FRESH_BIN):
                _rm(binary, log)
            _rm("/var/lib/sing-box", log)
        else:
            log.append("бинарник и служба sing-box остались: их поставили не через панель (удалите пакетом: apt remove sing-box)")
        run(["systemctl", "daemon-reload"])
        xray_remove_files(log)
        _rm(CONFIG, log)
        for d in (BACKUPS, BIN_BACKUPS, UPD_DIR, GW_DIR, KS_DIR, STATE_FILE, TRAFFIC_FILE, PRESETS_FILE, OS_LOG):
            _rm(d, log)
        _traffic.update(loaded=False, since=0, rx=0, tx=0, last=None)
        _version["v"] = ""
    return {"ok": True, "message": "Всё удалено, панель вернулась к первоначальному состоянию", "log": log}


def busy_ports():
    rc, out = run(["ss", "-H", "-ltn"])
    ports = set()
    for line in out.splitlines() if rc == 0 else []:
        cols = line.split()
        if len(cols) >= 4 and cols[3].rsplit(":", 1)[-1].isdigit():
            ports.add(int(cols[3].rsplit(":", 1)[-1]))
    return ports


# ------------------------------------- обновление самой панели со своего файлового сервера
# Источники обновлений панели (зашиты в пакет, из интерфейса не меняются), по порядку: основной — релизы GitHub,
# резервный — общая папка Google Drive. latest.json и пакет берутся из одного и того же источника.
PANEL_UPDATE_SOURCES = [
    ("GitHub", "https://github.com/maxhoney920/singbox-panel/releases/latest/download"),
    ("Google Drive", "https://drive.google.com/drive/folders/1nJ-5Imc3A7f5x_yVYk_vYEMUxWz4J4vU"),
]
PANEL_UPDATE_URL = ""          # для тестов/отладки: если задан, используется вместо списка выше
PU_INTERVAL = 2 * 3600                                               # проверка новых версий раз в 2 часа; ставится только по кнопке
PANEL_DEBS = os.path.join(DATA, "panel-debs")
PKG_NAME = "singbox-panel"
FILE_RE = re.compile(r"^singbox-panel_[0-9][0-9A-Za-z.+~-]*_all\.deb$")
_pu = {"latest": None, "checked": 0, "error": ""}


def _verkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


GD_RE = re.compile(r"^https://drive\.google\.com/drive/(?:u/\d+/)?folders/([A-Za-z0-9_-]+)")
_gd = {"t": 0.0, "id": "", "files": {}}


def gd_parse(html):
    """Имена и id файлов из страницы embeddedfolderview общей папки Google Drive."""
    import html as _h
    out = {}
    for fid, name in re.findall(r'id="entry-([A-Za-z0-9_-]+)".*?class="flip-entry-title">([^<]+)<', html, re.S):
        out.setdefault(_h.unescape(name).strip(), fid)
    return out


def _pu_sources():
    return [("", PANEL_UPDATE_URL)] if PANEL_UPDATE_URL else list(PANEL_UPDATE_SOURCES)


def _pu_urls(name, opener=None, base=None):
    """Адреса, по которым можно скачать файл из источника обновлений.
    Обычный каталог (и релизы GitHub): <url>/<имя>. Общая папка Google Drive: находим id файла по списку папки."""
    u = (base or PANEL_UPDATE_URL or PANEL_UPDATE_SOURCES[0][1]).rstrip("/")
    m = GD_RE.match(u)
    if not m:
        return [u + "/" + urllib.parse.quote(name)]
    folder = m.group(1)
    if _gd["id"] != folder or time.time() - _gd["t"] > 600 or name not in _gd["files"]:
        with opener.open(f"https://drive.google.com/embeddedfolderview?id={folder}", timeout=30) as r:
            _gd.update(id=folder, t=time.time(), files=gd_parse(r.read(2_000_000).decode("utf-8", "replace")))
    fid = _gd["files"].get(name)
    if not fid:
        raise OSError(f"файла {name} нет в папке (проверьте, что доступ открыт «всем, у кого есть ссылка», и файл лежит в корне папки)")
    return [f"https://drive.usercontent.google.com/download?id={fid}&export=download&confirm=t",
            f"https://drive.google.com/uc?export=download&id={fid}&confirm=t"]


def pu_open(name, prefer=None):
    """Открывает файл обновления: по очереди из источников (сначала prefer — откуда взят latest.json).
    Возвращает ответ; название источника — в _pu["src"]."""
    srcs = _pu_sources()
    srcs.sort(key=lambda s: s[0] != prefer)
    errs = []
    for label, base in srcs:
        try:
            r = _pu_open_one(name, base)
            _pu["src"] = label
            return r
        except OSError as e:
            errs.append(f"{label}: {e}" if label else str(e))
    raise OSError("; ".join(errs))


def _pu_open_one(name, base):
    import http.cookiejar
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    op.addheaders = [("User-Agent", "Mozilla/5.0 (X11; Linux) singbox-panel/" + APP_VERSION)]
    errs = []
    try:
        urls = _pu_urls(name, op, base)
    except urllib.error.HTTPError as e:
        raise OSError(f"список папки: HTTP {e.code}")
    for url in urls:
        try:
            r = op.open(url, timeout=30)
            if "text/html" in (r.headers.get("Content-Type") or "").lower():
                errs.append("ответ HTML (не файл)")
                r.close()
                continue
            return r
        except urllib.error.HTTPError as e:
            errs.append(f"HTTP {e.code}")
        except OSError as e:
            errs.append(str(getattr(e, "reason", e)))
    raise OSError("; ".join(dict.fromkeys(errs)) or "нет ответа")


def pu_installed_by_dpkg():
    return bool(shutil.which("dpkg")) and run(["dpkg", "-s", PKG_NAME])[0] == 0


def pu_debs():
    out = []
    if os.path.isdir(PANEL_DEBS):
        for n in sorted(os.listdir(PANEL_DEBS), key=lambda n: _verkey(n), reverse=True):
            if FILE_RE.match(n):
                out.append({"name": n, "size": os.path.getsize(os.path.join(PANEL_DEBS, n))})
    return out


def pu_check():
    """Скачивает latest.json и запоминает, есть ли версия новее. Ничего не устанавливает."""
    try:
        with pu_open("latest.json") as r:                  # всегда сначала основной источник (GitHub)
            m = json.loads(r.read(100000).decode("utf-8", "replace"))
        ver, fn, sha = str(m["version"]), str(m["file"]), str(m["sha256"]).lower()
        if not FILE_RE.match(fn) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("в latest.json неверное имя файла или sha256")
        notes = []
        for e in (m.get("changelog") or [])[:20]:
            if isinstance(e, dict) and isinstance(e.get("changes"), list):
                v = str(e.get("version", ""))[:20]
                if APP_VERSION != "dev" and _verkey(v) > _verkey(APP_VERSION):     # только то, чего у вас ещё нет
                    n = {"version": v, "changes": [str(c)[:300] for c in e["changes"][:15]]}
                    if isinstance(e.get("changes_en"), list):
                        n["changes_en"] = [str(c)[:300] for c in e["changes_en"][:15]]
                    notes.append(n)
        _pu["latest"] = {"version": ver, "file": fn, "sha256": sha, "notes": notes, "source": _pu.get("src", ""),
                         "newer": APP_VERSION != "dev" and _verkey(ver) > _verkey(APP_VERSION)}
        _pu["error"] = ""
    except (OSError, ValueError, KeyError, TypeError) as e:
        _pu["error"] = f"Не удалось получить latest.json: {e}"
    _pu["checked"] = time.time()
    with LOCK:
        st = load_state()
        st["pu"] = {"checked": _pu["checked"], "latest": _pu["latest"], "error": _pu["error"]}
        save_state(st)
    return _pu["error"] == ""


def pu_fresh(lt):
    """Сохранённый ответ мог быть получен прежней версией панели: «новее ли» пересчитываем относительно текущей."""
    if not lt:
        return lt
    cur = _verkey(APP_VERSION)
    return {**lt, "newer": APP_VERSION != "dev" and _verkey(lt.get("version", "")) > cur,
            "notes": [n for n in lt.get("notes") or [] if APP_VERSION != "dev" and _verkey(n.get("version", "")) > cur]}


PU_VISIT_MIN = 60                                  # проверка при входе в панель — не чаще раза в минуту (запрос маленький)
_pu_visit_lock = threading.Lock()


def pu_loop():
    saved = load_state().get("pu") or {}
    _pu.update(latest=pu_fresh(saved.get("latest")), checked=saved.get("checked", 0), error=saved.get("error", ""))
    time.sleep(random.randint(30, 300))
    while True:
        if time.time() - _pu["checked"] >= PU_INTERVAL:
            pu_check()
        time.sleep(max(60, PU_INTERVAL - (time.time() - _pu["checked"])))


# ------------------------------------------------- счётчики обновлений на пунктах меню (без отдельных уведомлений)
BADGE_SB_EVERY = 2 * 3600          # новые версии sing-box на GitHub
BADGE_OS_EVERY = 30 * 60           # пакеты ОС — по уже скачанным спискам, без сети
_badge = {"sb_t": 0.0, "sb_latest": "", "os_t": 0.0, "os_n": 0, "os_sec": 0}


def badge_refresh(force_os=False):
    now = time.time()
    if now - _badge["sb_t"] >= BADGE_SB_EVERY:
        _badge["sb_t"] = now
        try:
            stable = [r for r in get_releases(True) if not r["prerelease"]]
            _badge["sb_latest"] = stable[0]["tag"] if stable else ""
        except Exception:
            pass
    if (force_os or now - _badge["os_t"] >= BADGE_OS_EVERY) and shutil.which("apt-get") and not os_running():
        _badge["os_t"] = now
        try:
            pkgs, _ = os_simulate(False)
            _badge["os_n"], _badge["os_sec"] = len(pkgs), sum(p["security"] for p in pkgs)
        except Exception:
            pass


def badge_loop():
    time.sleep(random.randint(20, 120))
    while True:
        try:
            badge_refresh()
        except Exception:
            traceback.print_exc()
        time.sleep(600)


def badges():
    out = {}
    job = os_log_state()
    if job["exit"] is not None and job["started"] > _badge["os_t"]:    # обновление ОС закончилось — пересчитать
        badge_refresh(force_os=True)
    lt = pu_fresh(_pu["latest"])
    if lt and lt.get("newer"):
        out["panel"] = lt["version"]
    cur, new = parse_ver(sb_version()), parse_ver(_badge["sb_latest"])
    if cur and new and new > cur:
        out["singbox"] = _badge["sb_latest"]
    if _badge["os_n"]:
        out["os"] = _badge["os_n"]
        out["os_security"] = _badge["os_sec"]
    try:
        old = [r for r in (_cfg_read().get("route") or {}).get("rules", []) or [] if (preset_label(r) or (0, 0, True))[2] is False]
        if old:
            out["presets"] = len(old)
    except (OSError, ValueError, AttributeError):
        pass
    out["updates"] = int("panel" in out) + int("singbox" in out) + out.get("os", 0)
    return out


@app.get("/api/badges")
def badges_get(user: str = Depends(auth)):
    return {"ok": True, **badges()}


_cl = {"m": None, "data": []}


def _parse_changelog(p):
    out, cur = [], None
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip()
            if line.startswith("## "):
                cur = {"version": line[3:].strip()[:20], "changes": []}
                out.append(cur)
            elif cur is not None and line.startswith("- "):
                cur["changes"].append(line[2:].strip()[:400])
    return out


def local_changelog():
    """Список изменений установленной панели — из CHANGELOG.md (и английского CHANGELOG.en.md) рядом с app.py."""
    p, pe = os.path.join(BASE_DIR, "CHANGELOG.md"), os.path.join(BASE_DIR, "CHANGELOG.en.md")
    try:
        mt = (os.path.getmtime(p), os.path.getmtime(pe) if os.path.isfile(pe) else 0)
    except OSError:
        return []
    if _cl["m"] != mt:
        out = _parse_changelog(p)
        try:
            en = {e["version"]: e["changes"] for e in _parse_changelog(pe)}
        except OSError:
            en = {}
        for e in out:
            if en.get(e["version"]):
                e["changes_en"] = en[e["version"]]
        _cl.update(m=mt, data=out)
    return _cl["data"]


def _pu_view():
    me = _verkey(APP_VERSION)
    hist = [e for e in local_changelog() if e["changes"] and (APP_VERSION == "dev" or _verkey(e["version"]) <= me)][:6]
    return {"ok": True, "version": APP_VERSION, "dpkg": pu_installed_by_dpkg(), "can": bool(shutil.which("dpkg")), "latest": pu_fresh(_pu["latest"]),
            "checked": _pu["checked"], "error": _pu["error"], "debs": pu_debs(), "history": hist}


def pu_start_install(path):
    """dpkg -i в отдельном процессе: перезапуск панели пакетом не должен убить саму установку."""
    cmd = ["dpkg", "-i", path]
    if shutil.which("systemd-run") and "INVOCATION_ID" in os.environ:
        rc, out = run(["systemd-run", "--no-block", "--unit=singbox-panel-upgrade", "--collect",
                       "--setenv=DEBIAN_FRONTEND=noninteractive"] + cmd)
        return (True, "") if rc == 0 else (False, out)
    try:
        subprocess.Popen(cmd, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, ""
    except OSError as e:
        return False, str(e)


@app.get("/api/panelupdate")
def panelupdate_get(user: str = Depends(auth)):
    return _pu_view()


# ------------------------------------------------- обновление операционной системы (apt), только по кнопкам
OS_UNIT = "singbox-panel-os-upgrade"
OS_LOG = os.path.join(DATA, "os-upgrade.log")
OS_REBOOT_FLAG = "/var/run/reboot-required"
_os = {"checked": 0, "pkgs": [], "held": [], "error": "", "full": False}
_OS_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)")


def os_release():
    d = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k:
                    d[k] = v.strip().strip('"')
    except OSError:
        pass
    return d


def os_parse_sim(out):
    """Разбор `apt-get -s upgrade`: строки «Inst пакет [старая] (новая репозиторий [арх])» и «kept back»."""
    pkgs, held, in_held = [], [], False
    for line in out.splitlines():
        m = _OS_INST.match(line)
        if m:
            name, old, new, rest = m.groups()
            pkgs.append({"name": name, "old": old or "", "new": new, "security": "security" in rest.lower(),
                         "repo": rest.split(" [")[0][:80]})
        if line.startswith("The following packages have been kept back"):
            in_held = True
            continue
        if in_held:
            if line.startswith(" "):
                held += line.split()
            else:
                in_held = False
    return pkgs, held


def os_simulate(full=False):
    rc, out = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade" if full else "upgrade"], timeout=180)
    if rc != 0:
        raise ValueError(out.strip()[-600:] or "apt-get -s завершился с ошибкой")
    return os_parse_sim(out)


def os_running():
    if os.path.isfile(OS_LOG):
        try:
            with open(OS_LOG, errors="replace") as f:
                tail = f.read()[-4000:]
        except OSError:
            tail = ""
        if "\nEXIT " in "\n" + tail:
            return False
    p = _os.get("proc")
    if p is not None and p.poll() is None:
        return True
    rc, out = run(["systemctl", "is-active", OS_UNIT])
    return out.strip() in ("active", "activating")


def os_log_state():
    """Хвост журнала обновления, код выхода и прогресс (сколько пакетов уже настроено)."""
    try:
        with open(OS_LOG, errors="replace") as f:
            text = f.read()
    except OSError:
        return {"log": "", "exit": None, "done": 0, "total": 0, "started": 0}
    m = re.findall(r"^EXIT (\d+)$", text, re.M)
    total = re.search(r"^(\d+) upgraded, (\d+) newly installed", text, re.M)
    return {"log": "\n".join(text.splitlines()[-40:]), "exit": int(m[-1]) if m else None,
            "done": len(re.findall(r"^Setting up ", text, re.M)),
            "total": (int(total.group(1)) + int(total.group(2))) if total else 0,
            "started": int(os.path.getmtime(OS_LOG))}


def _os_view():
    rel = os_release()
    info = {"ok": True, "apt": bool(shutil.which("apt-get")), "name": rel.get("PRETTY_NAME") or platform.system(),
            "kernel": platform.release(), "arch": platform.machine(),
            "reboot": os.path.exists(OS_REBOOT_FLAG), "reboot_pkgs": [],
            "checked": _os["checked"], "pkgs": _os["pkgs"], "held": _os["held"], "error": _os["error"], "full": _os["full"],
            "running": os_running(), "job": os_log_state()}
    try:
        with open(OS_REBOOT_FLAG + ".pkgs") as f:
            info["reboot_pkgs"] = sorted(set(f.read().split()))[:50]
    except OSError:
        pass
    return info


@app.get("/api/os")
def os_get(user: str = Depends(auth)):
    v = _os_view()
    if v["apt"] and not _os["checked"] and not v["running"]:
        try:                                    # по уже скачанным спискам пакетов, без сети
            _os["pkgs"], _os["held"] = os_simulate(_os["full"])
            v.update(pkgs=_os["pkgs"], held=_os["held"])
        except ValueError:
            pass
    return v


@app.post("/api/os")
def os_set(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if not shutil.which("apt-get"):
        return {"ok": False, "error": "Обновление системы поддерживается только для Debian/Ubuntu (apt-get не найден)"}
    if act in ("check", "upgrade") and os_running():
        return {"ok": False, "error": "Обновление системы уже выполняется"}
    if act == "check":
        _os["full"] = bool(body.get("full"))
        prog("os", "apt-get update: обновление списков пакетов", 10)
        rc, out = run(["apt-get", "update", "-q"], timeout=600)
        _os["checked"] = int(time.time())
        if rc != 0:
            PROG["active"] = False
            _os["error"] = "apt-get update: " + (out.strip()[-600:] or f"код {rc}")
            return {**_os_view(), "ok": False, "error": _os["error"]}
        prog(stage="Поиск доступных обновлений", pct=80)
        try:
            _os["pkgs"], _os["held"] = os_simulate(_os["full"])
            _os["error"] = ""
        except ValueError as e:
            _os["error"] = str(e)
        PROG["active"] = False
        _badge.update(os_t=time.time(), os_n=len(_os["pkgs"]), os_sec=sum(p["security"] for p in _os["pkgs"]))
        n, sec = len(_os["pkgs"]), sum(p["security"] for p in _os["pkgs"])
        msg = f"Доступно обновлений: {n}" + (f", из них безопасности: {sec}" if sec else "") if n else "Система обновлена, обновлений нет"
        return {**_os_view(), "ok": not _os["error"], "message": msg, "error": _os["error"]}
    if act == "upgrade":
        full = bool(body.get("full"))
        os.makedirs(DATA, exist_ok=True)
        apt = ("apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
               + ("dist-upgrade" if full else "upgrade"))
        script = (f"echo \"== $(date '+%F %T') apt-get update\"; apt-get update -q; "
                  f"echo \"== $(date '+%F %T') {apt}\"; {apt}; rc=$?; echo \"EXIT $rc\"")
        with open(OS_LOG, "w") as f:
            f.write("")
        os.chmod(OS_LOG, 0o600)
        cmd = ["sh", "-c", f"({script}) >> {shlex.quote(OS_LOG)} 2>&1"]
        env = ["DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "APT_LISTCHANGES_FRONTEND=none"]
        if shutil.which("systemd-run") and "INVOCATION_ID" in os.environ:
            run(["systemctl", "reset-failed", OS_UNIT])
            rc, out = run(["systemd-run", "--no-block", f"--unit={OS_UNIT}", "--collect"]
                          + [f"--setenv={e}" for e in env] + cmd)
            if rc != 0:
                return {"ok": False, "error": "Не удалось запустить обновление: " + out[-400:]}
        else:
            try:
                _os["proc"] = subprocess.Popen(cmd, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                               env={**os.environ, **dict(e.split("=", 1) for e in env)})
            except OSError as e:
                return {"ok": False, "error": f"Не удалось запустить обновление: {e}"}
        _os["checked"] = 0
        return {**_os_view(), "ok": True, "message": "Обновление системы запущено. Оно идёт в фоне и не прервётся, даже если панель перезапустится"}
    if act == "reboot":
        if os_running():
            return {"ok": False, "error": "Дождитесь окончания обновления системы"}
        if shutil.which("systemd-run"):
            rc, out = run(["systemd-run", "--on-active=3", "--timer-property=AccuracySec=1s", "systemctl", "reboot"])
        else:
            rc, out = run(["shutdown", "-r", "+0"])
        if rc != 0:
            return {"ok": False, "error": "Не удалось перезагрузить: " + out[-300:]}
        return {"ok": True, "message": "Устройство перезагружается. Панель снова откроется через минуту-две"}
    raise HTTPException(400, "Недопустимое действие")


@app.post("/api/panelupdate")
def panelupdate_set(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act == "check":
        ok = pu_check()
        v = _pu_view()
        if not ok:
            return {**v, "ok": False, "error": _pu["error"]}
        return {**v, "message": ("Доступна версия " + _pu["latest"]["version"]) if _pu["latest"]["newer"] else "Установлена последняя версия"}
    if act == "visit":                       # вход в веб-интерфейс: проверка сразу (не чаще раза в минуту), ничего не устанавливается
        with _pu_visit_lock:
            go = time.time() - _pu["checked"] >= PU_VISIT_MIN or (bool(_pu["error"]) and time.time() - _pu["checked"] >= 15)
            if go:
                pu_check()
        return {"ok": True, "started": go, "checked": _pu["checked"], "error": _pu["error"]}
    if act in ("install", "rollback"):
        if not shutil.which("dpkg"):
            return {"ok": False, "error": "В системе нет dpkg — обновите панель вручную тем же способом, которым ставили"}
        if act == "install":
            lt = _pu["latest"]
            if not lt or not lt.get("newer"):
                return {"ok": False, "error": "Нет новой версии — нажмите «Проверить»"}
            os.makedirs(PANEL_DEBS, exist_ok=True)
            path = os.path.join(PANEL_DEBS, lt["file"])
            tmp = path + ".part"
            try:
                h = hashlib.sha256()
                prog("panel", "Скачивание singbox-panel " + lt["version"], 0)
                with pu_open(lt["file"], prefer=lt.get("source")) as r, open(tmp, "wb") as f:
                    _copy_progress(r, f, h, 50 * 1024 * 1024, (0, 85))
                prog(stage="Проверка контрольной суммы и пакета", pct=90)
                if h.hexdigest() != lt["sha256"]:
                    raise ValueError("контрольная сумма не совпала с latest.json — файл повреждён или подменён")
                rc, info = run(["dpkg-deb", "-f", tmp, "Package", "Version", "Architecture"])
                f_ = dict(l.split(": ", 1) for l in info.splitlines() if ": " in l)
                if rc != 0 or f_.get("Package") != PKG_NAME or f_.get("Version") != lt["version"] or f_.get("Architecture") not in ("all", run(["dpkg", "--print-architecture"])[1]):
                    raise ValueError(f"это не пакет {PKG_NAME} {lt['version']} для этой системы")
                os.replace(tmp, path)
            except (OSError, ValueError) as e:
                PROG["active"] = False
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                return {"ok": False, "error": f"Не удалось подготовить обновление: {e}"}
            ver = lt["version"]
            for old in pu_debs()[3:]:                    # хранятся три последних пакета — для отката
                try:
                    os.remove(os.path.join(PANEL_DEBS, old["name"]))
                except OSError:
                    pass
        else:
            name = os.path.basename(str(body.get("name", "")))
            path = os.path.join(PANEL_DEBS, name)
            if not FILE_RE.match(name) or not os.path.isfile(path):
                return {"ok": False, "error": "Такой копии нет"}
            ver = name.split("_")[1]
        prog("panel", "Установка пакета, затем перезапуск панели", 95, active=False)
        ok, err = pu_start_install(path)
        if not ok:
            return {"ok": False, "error": f"Не удалось запустить установку: {err}"}
        return {"ok": True, "installing": ver, "message": f"Устанавливается версия {ver}, панель перезапустится на несколько секунд"}
    raise HTTPException(400, "Недопустимое действие")


# ------------------------------------- DNS внутри sing-box (для шлюза и TUN)
DNS_TAGS = ("panel-dns-direct", "panel-dns-remote")
DNS_IN = "panel-dns-in"
RU_ZONES = ["ru", "su", "xn--p1ai"]


def dns_port_taken():
    """Порт 53 занят на внешнем адресе (systemd-resolved на 127.0.0.53 не мешает)."""
    rc, out = run(["ss", "-H", "-lnu"])
    rc2, out2 = run(["ss", "-H", "-lnt"])
    for line in (out + "\n" + out2).splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[3].rsplit(":", 1)[-1] == "53" and not cols[3].startswith("127."):
            return True
    return False


def dns_state(cfg):
    ours = [x for x in (cfg.get("dns") or {}).get("servers", []) if x.get("tag") in DNS_TAGS]
    return {"enabled": bool(ours), "listener": any(i.get("tag") == DNS_IN for i in cfg.get("inbounds", []) or [])}


@app.get("/api/dns")
def dns_get(user: str = Depends(auth)):
    try:
        cfg = _cfg_read()
    except (OSError, ValueError):
        cfg = {}
    ifs = net_ifaces()
    tun = tun_name([i["name"] for i in ifs])
    ips = [a.split("/")[0] for i in ifs if not _is_tunlike(i["name"], tun) for a in i["addrs"] if ":" not in a]
    return {"ok": True, **dns_state(cfg), "ips": ips, "port53_busy": dns_port_taken(),
            "foreign": bool([x for x in (cfg.get("dns") or {}).get("servers", []) if x.get("tag") not in DNS_TAGS])}


@app.post("/api/dns")
def dns_set(body: dict, user: str = Depends(auth)):
    """Включает/выключает DNS в sing-box: перехват DNS-запросов (в т. ч. от клиентов шлюза) и приём их на :53."""
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        dns = cfg.setdefault("dns", {})
        route = cfg.setdefault("route", {})
        rules = route.setdefault("rules", [])
        ibs = cfg.setdefault("inbounds", [])
        # сначала всегда убираем своё
        dns["servers"] = [x for x in dns.get("servers", []) if x.get("tag") not in DNS_TAGS]
        dns["rules"] = [r for r in dns.get("rules", []) if r.get("server") not in DNS_TAGS]
        if dns.get("final") in DNS_TAGS:
            dns.pop("final")
        ibs[:] = [i for i in ibs if i.get("tag") != DNS_IN]
        rules[:] = [r for r in rules if not (isinstance(r, dict) and (r.get("inbound") == [DNS_IN] or r.get("_panel_dns")))
                    and not (isinstance(r, dict) and r.get("protocol") == "dns" and r.get("action") == "hijack-dns")]
        if route.get("default_domain_resolver") == DNS_TAGS[0]:
            route.pop("default_domain_resolver")
        if body.get("enable"):
            if dns["servers"]:
                return {"ok": False, "error": "В конфиге уже есть своя секция dns. Панель не меняет чужие настройки DNS — отредактируйте её в редакторе конфига."}
            ver = parse_ver(sb_version()) or (1, 12, 0)
            if ver < (1, 11, 0):
                return {"ok": False, "error": "Для встроенного DNS нужен sing-box 1.11 или новее (обновите на вкладке «Обновление»)."}
            direct = next((o["tag"] for o in cfg.get("outbounds", []) if o.get("type") == "direct" and o.get("tag")), "direct")
            if not any(o.get("tag") == direct for o in cfg.get("outbounds", [])):
                cfg.setdefault("outbounds", []).append({"type": "direct", "tag": direct})
            remote_detour = route.get("final") if route.get("final") and route.get("final") != direct else None
            if ver >= (1, 12, 0):
                srv = [{"type": "udp", "tag": DNS_TAGS[0], "server": body.get("direct_dns") or "77.88.8.8"},
                       {"type": "https", "tag": DNS_TAGS[1], "server": "1.1.1.1", **({"detour": remote_detour} if remote_detour else {})}]
                route.setdefault("default_domain_resolver", DNS_TAGS[0])
            else:
                srv = [{"tag": DNS_TAGS[0], "address": body.get("direct_dns") or "77.88.8.8", "detour": direct},
                       {"tag": DNS_TAGS[1], "address": "https://1.1.1.1/dns-query", **({"detour": remote_detour} if remote_detour else {})}]
            dns["servers"] = srv
            dns["rules"] = [{"domain_suffix": RU_ZONES, "server": DNS_TAGS[0]}] + dns.get("rules", [])
            dns["final"] = DNS_TAGS[1]
            idx = 0
            if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
                rules.insert(0, {"action": "sniff"})
            while idx < len(rules) and isinstance(rules[idx], dict) and rules[idx].get("action") == "sniff":
                idx += 1
            new = [{"protocol": "dns", "action": "hijack-dns"}]
            if body.get("listen", True) and not dns_port_taken():
                ibs.append({"type": "direct", "tag": DNS_IN, "listen": "0.0.0.0", "listen_port": 53})
                new.insert(0, {"inbound": [DNS_IN], "action": "hijack-dns"})
            rules[idx:idx] = new
        if not dns.get("servers"):
            for k in ("servers", "rules", "final"):
                if not dns.get(k):
                    dns.pop(k, None)
            if not dns:
                cfg.pop("dns", None)
        return apply_config(json.dumps(cfg), "apply")


# ------------------------------------- SOCKS5/HTTP-прокси внутри sing-box
SBP_TAGS = ("panel-socks", "panel-http")


def sbproxy_status():
    try:
        ibs = _cfg_read().get("inbounds", []) or []
    except (OSError, ValueError):
        ibs = []
    mine = {i.get("tag"): i for i in ibs if i.get("tag") in SBP_TAGS}
    ifs = net_ifaces()
    tun = tun_name([i["name"] for i in ifs])
    ips = [a.split("/")[0] for i in ifs if not _is_tunlike(i["name"], tun) for a in i["addrs"]]
    return {"ok": True, "enabled": bool(mine), "socks_port": (mine.get("panel-socks") or {}).get("listen_port", 1080),
            "http_port": (mine.get("panel-http") or {}).get("listen_port", 1081),
            "listen": (next(iter(mine.values()), {}) or {}).get("listen", "0.0.0.0"),
            "ips": ips, "busy": sorted(busy_ports() & {1080, 1081})}


@app.get("/api/sbproxy")
def sbproxy_get(user: str = Depends(auth)):
    return sbproxy_status()


@app.post("/api/sbproxy")
def sbproxy_set(body: dict, user: str = Depends(auth)):
    """Включает SOCKS5 и HTTP-прокси внутри sing-box: трафик не делает крюк через TUN."""
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        ibs = cfg.setdefault("inbounds", [])
        own = {i.get("listen_port") for i in ibs if i.get("tag") in SBP_TAGS}      # свои порты не считаются занятыми
        ibs[:] = [i for i in ibs if i.get("tag") not in SBP_TAGS]
        if body.get("enable"):
            try:
                sp, hp = int(body.get("socks_port") or 1080), int(body.get("http_port") or 1081)
            except (TypeError, ValueError):
                return {"ok": False, "error": "Порты — числа"}
            if not (1 <= sp <= 65535 and 1 <= hp <= 65535) or sp == hp:
                return {"ok": False, "error": "Порты должны быть разными, 1–65535"}
            busy = (busy_ports() & {sp, hp}) - own
            if busy:
                return {"ok": False, "error": f"Порт(ы) {', '.join(map(str, sorted(busy)))} уже заняты. "
                                              "Если это старый контейнер 3proxy: docker rm -f singbox-panel-3proxy"}
            listen = "127.0.0.1" if body.get("local_only") else "0.0.0.0"
            ibs += [{"type": "socks", "tag": "panel-socks", "listen": listen, "listen_port": sp},
                    {"type": "http", "tag": "panel-http", "listen": listen, "listen_port": hp}]
        res = apply_config(json.dumps(cfg), "apply")
        return res


# ------------------------------------------------ SSH-туннели (outbound «ssh» в sing-box) и kill switch
# SSH-туннель — это обычный outbound sing-box с type=ssh (только TCP). Kill switch — правила iptables,
# которые не зависят от sing-box: наружу разрешён только трафик в TUN, локальные сети и на IP:порт прокси-серверов.
# Если туннель упал или sing-box остановлен — всё остальное блокируется, интернета нет.
SSH_PREFIX = "ssh-"
SSH_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
SSH_USER_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
SSH_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
KS_DIR = os.path.join(DATA, "killswitch")
KS_UNIT = "singbox-panel-killswitch"
KS_V4_LOCAL = PRIVATE_NETS + ["224.0.0.0/4", "255.255.255.255/32"]
KS_V6_LOCAL = ["::1/128", "fe80::/10", "fc00::/7", "ff00::/8"]


def ssh_resolve(host):
    """(ip, ошибка). IP-адрес возвращается как есть, имя разрешается (IPv4 в приоритете)."""
    try:
        return str(ipaddress.ip_address(host)), None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as e:
        return None, f"Не удалось определить IP для {host}: {e}"
    ips = [i[4][0] for i in infos]
    v4 = [a for a in ips if ":" not in a]
    return ((v4 or ips)[0], None) if ips else (None, f"Нет адресов для {host}")


def ssh_hostkeys(ip, port):
    """Открытые ключи сервера через ssh-keyscan: (['ssh-ed25519 AAAA…', …], ошибка)."""
    if not shutil.which("ssh-keyscan"):
        return None, "Не найден ssh-keyscan (пакет openssh-client). Снимите галочку проверки ключа сервера или установите пакет"
    rc, out = run(["ssh-keyscan", "-T", "8", "-p", str(port), "-t", "ed25519,ecdsa,rsa", ip], timeout=40)
    keys = []
    for line in out.splitlines():
        f = line.split()
        if line.startswith("#") or len(f) < 3:
            continue
        k = f"{f[1]} {f[2]}"
        if k not in keys:
            keys.append(k)
    if not keys:
        return None, f"Не удалось получить ключи сервера {ip}:{port} (недоступен или не SSH): {out[-200:]}"
    return keys, None


def ssh_keygen(name):
    """Новая пара ключей ed25519: (приватный, публичный, ошибка). Файлы на диске не остаются."""
    if not shutil.which("ssh-keygen"):
        return None, None, "Не найден ssh-keygen (пакет openssh-client)"
    tmp = tempfile.mkdtemp(prefix="sbp-key-")
    try:
        path = os.path.join(tmp, "k")
        rc, out = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"singbox-panel-{name}", "-f", path], timeout=30)
        if rc != 0:
            return None, None, "ssh-keygen: " + out[-200:]
        with open(path) as f:
            priv = f.read()
        with open(path + ".pub") as f:
            pub = f.read().strip()
        return priv, pub, None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def ssh_nodes(cfg):
    return [o for o in (cfg.get("outbounds") or []) if isinstance(o, dict) and o.get("type") == "ssh"]


def ssh_view(cfg):
    meta = (load_state().get("ssh") or {}).get("tunnels") or {}
    outs = cfg.get("outbounds") or []
    groups = [o for o in outs if o.get("type") in ("selector", "urltest")]
    final = (cfg.get("route") or {}).get("final")
    res = []
    for o in ssh_nodes(cfg):
        tag, m = o["tag"], meta.get(o["tag"]) or {}
        res.append({"tag": tag, "name": tag[len(SSH_PREFIX):] if tag.startswith(SSH_PREFIX) else tag,
                    "host": m.get("host") or o.get("server"), "ip": o.get("server"), "port": o.get("server_port", 22),
                    "user": o.get("user", ""),
                    "auth": "key" if (o.get("private_key") or o.get("private_key_path")) else "password",
                    "pinned": bool(o.get("host_key")), "pub": m.get("pub", ""), "final": final == tag,
                    "groups": [g["tag"] for g in groups if tag in (g.get("outbounds") or [])]})
    return res


def _ssh_apply(cfg):
    return apply_config(json.dumps(cfg), "apply")


@app.get("/api/ssh")
def ssh_get(user: str = Depends(auth)):
    try:
        cfg = _cfg_read()
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
    outs = cfg.get("outbounds") or []
    return {"ok": True, "tunnels": ssh_view(cfg),
            "groups": [o["tag"] for o in outs if o.get("type") in ("selector", "urltest") and o.get("tag")],
            "keyscan": bool(shutil.which("ssh-keyscan")), "keygen": bool(shutil.which("ssh-keygen")),
            "version_ok": (parse_ver(sb_version()) or (1, 12, 0)) >= (1, 6, 0)}


@app.post("/api/ssh")
def ssh_set(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    with LOCK:
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        outs = cfg.setdefault("outbounds", [])
        route = cfg.setdefault("route", {})
        st = load_state()
        meta = st.setdefault("ssh", {}).setdefault("tunnels", {})
        name = str(body.get("name") or "").strip()
        if name.startswith(SSH_PREFIX):
            name = name[len(SSH_PREFIX):]
        if not SSH_NAME_RE.match(name):
            return {"ok": False, "error": "Имя: латиница, цифры, «_», «-», «.», до 40 символов"}
        tag = SSH_PREFIX + name
        old = next((o for o in outs if o.get("tag") == tag), None)

        if act == "final":
            if old is None:
                return {"ok": False, "error": "Туннель не найден"}
            route["final"] = tag
            return _ssh_apply(cfg)

        if act == "delete":
            if old is None:
                return {"ok": False, "error": "Туннель не найден"}
            if route.get("final") == tag:
                return {"ok": False, "error": "Этот туннель сейчас основной выход (route.final). Сначала выберите другой выход"}
            outs[:] = [o for o in outs if o.get("tag") != tag]
            _replace_refs_remove(cfg, tag)
            bad = dangling_refs(cfg)
            if bad:
                return {"ok": False, "error": "Туннель используется в правилах: " + "; ".join(bad)}
            res = _ssh_apply(cfg)
            if res.get("ok"):
                meta.pop(tag, None)
                save_state(st)
            return res

        if act != "save":
            raise HTTPException(400, "Недопустимое действие")
        if old is not None and old.get("type") != "ssh":
            return {"ok": False, "error": f"Тег уже занят другим узлом: {tag}"}

        host = str(body.get("host") or "").strip().strip("[]")
        if not SSH_HOST_RE.match(host):
            return {"ok": False, "error": "Укажите адрес SSH-сервера (IP или доменное имя)"}
        try:
            port = int(body.get("port") or 22)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            return {"ok": False, "error": "Порт — число от 1 до 65535"}
        usr = str(body.get("user") or "").strip()
        if not SSH_USER_RE.match(usr):
            return {"ok": False, "error": "Укажите имя пользователя SSH"}
        ip, err = ssh_resolve(host)
        if err:
            return {"ok": False, "error": err}

        o = {"type": "ssh", "tag": tag, "server": ip, "server_port": port, "user": usr}
        pub = (meta.get(tag) or {}).get("pub", "")
        auth_kind = body.get("auth") or "password"
        if auth_kind == "password":
            pw = body.get("password")
            if pw:
                o["password"] = str(pw)
            elif old and old.get("password"):
                o["password"] = old["password"]
            else:
                return {"ok": False, "error": "Укажите пароль"}
            pub = ""
        elif auth_kind in ("key", "generate"):
            if auth_kind == "generate":
                priv, pub, err = ssh_keygen(name)
                if err:
                    return {"ok": False, "error": err}
            else:
                text = str(body.get("key_text") or "").strip()
                if text:
                    if "PRIVATE KEY" not in text:
                        return {"ok": False, "error": "Это не похоже на приватный ключ (нужен блок -----BEGIN … PRIVATE KEY-----)"}
                    priv, pub = text.replace("\r\n", "\n") + "\n", ""
                elif old and old.get("private_key"):
                    priv = old["private_key"]
                else:
                    return {"ok": False, "error": "Вставьте приватный ключ или выберите «создать новый ключ»"}
            o["private_key"] = priv
            phrase = body.get("key_pass")
            if phrase:
                o["private_key_passphrase"] = str(phrase)
            elif old and old.get("private_key_passphrase") and auth_kind == "key" and not str(body.get("key_text") or "").strip():
                o["private_key_passphrase"] = old["private_key_passphrase"]
        else:
            return {"ok": False, "error": "Неизвестный способ входа"}

        same = old is not None and old.get("server") == ip and old.get("server_port", 22) == port
        if body.get("pin", True):
            if same and old.get("host_key") and not body.get("repin"):
                o["host_key"] = old["host_key"]
            else:
                keys, err = ssh_hostkeys(ip, port)
                if err:
                    return {"ok": False, "error": err}
                o["host_key"] = keys
        if old is not None:
            outs[outs.index(old)] = o
        else:
            outs.append(o)
        grp = str(body.get("group") or "").strip()
        if grp:
            g = next((x for x in outs if x.get("tag") == grp and x.get("type") in ("selector", "urltest")), None)
            if g is None:
                return {"ok": False, "error": f"Группа не найдена: {grp}"}
            if tag not in (g.get("outbounds") or []):
                g.setdefault("outbounds", []).append(tag)
        if body.get("make_final"):
            route["final"] = tag
        res = _ssh_apply(cfg)
        if res.get("ok"):
            meta[tag] = {"host": host, "pub": pub}
            save_state(st)
            res["pub"] = pub
        return res


def _replace_refs_remove(cfg, tag):
    """Убирает тег из групп (outbounds и default)."""
    for o in cfg.get("outbounds") or []:
        if isinstance(o.get("outbounds"), list):
            o["outbounds"] = [t for t in o["outbounds"] if t != tag]
        if o.get("default") == tag:
            o.pop("default")


# ---- kill switch
def ks_parse_allow(v):
    """Список адресов/подсетей из текста или массива: [(норм. CIDR, None)] или ошибка."""
    items = v if isinstance(v, list) else re.split(r"[\s,;]+", str(v or ""))
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        try:
            if "%" in it:
                raise ValueError("scoped address")
            n = str(ipaddress.ip_network(it, strict=False))
        except ValueError:
            return None, f"Неверный адрес или подсеть: {it}"
        if n not in out:
            out.append(n)
    return out, None


# Only known proxy/tunnel types can create WAN exceptions. Direct, DNS, reject,
# unknown/custom types and unrecognised local relays never open arbitrary destinations.
KS_TCP = {"ssh", "http", "shadowtls", "anytls", "naive"}
KS_UDP = {"hysteria", "hysteria2", "tuic", "wireguard"}
KS_BOTH = {"shadowsocks", "shadowsocksr", "socks"}
KS_STREAM = {"vless", "vmess", "trojan"}
KS_GROUPS = {"selector", "urltest"}


def _ks_port(value):
    """Numeric port or explicitly configured range; never interpolate raw shell text."""
    if isinstance(value, bool):
        return None
    parts = str(value).split(":")
    if len(parts) not in (1, 2) or not all(re.fullmatch(r"[0-9]{1,5}", x) for x in parts):
        return None
    nums = [int(x) for x in parts]
    if not 1 <= nums[0] <= nums[-1] <= 65535:
        return None
    return ":".join(str(x) for x in nums)


def _ks_addr(value):
    try:
        # Scoped IPv6 values are not portable iptables destinations.
        if "%" in value:
            return None
        ip = ipaddress.ip_address(value)
        return None if ip.is_unspecified or ip.is_multicast else str(ip)
    except (ValueError, TypeError):
        return None


def _ks_resolve(host):
    host = str(host).strip().strip("[]")
    ip = _ks_addr(host)
    if ip:
        return [ip]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", host) or host.startswith("-") or re.fullmatch(r"[0-9.]+", host):
        return []
    try:
        return sorted({ip for ip in (_ks_addr(x[4][0]) for x in socket.getaddrinfo(host, None)) if ip})
    except (OSError, ValueError):
        return []


def _ks_xray_servers():
    """Only panel-generated Xray loopback SOCKS mappings, read from the actual config."""
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return {}
    inports = {i.get("port") for i in cfg.get("inbounds", [])
               if i.get("protocol") == "socks" and i.get("listen") == "127.0.0.1"
               and i.get("tag") == "in-" + str(i.get("port"))}
    return {port: [(v.get("address"), v.get("port")) for o in cfg.get("outbounds", [])
                   if o.get("tag") == "out-" + str(port) and o.get("protocol") == "vless"
                   for v in (o.get("settings") or {}).get("vnext", [])]
            for port in inports}


def _ks_specs(cfg):
    """{tag: [(host, port, transport)]}. Transport is the physical connection, not payload UDP."""
    specs, unsupported = {}, []
    xray = _ks_xray_servers()
    for o in (cfg.get("outbounds") or []) + (cfg.get("endpoints") or []):
        if not isinstance(o, dict) or not o.get("tag"):
            continue
        tag, typ = o["tag"], o.get("type")
        if typ in KS_GROUPS or typ in ("direct", "block", "dns", "reject"):
            continue
        if typ in KS_TCP:
            protos = ("tcp",)
        elif typ in KS_UDP:
            protos = ("udp",)
        elif typ in KS_BOTH:
            protos = ("tcp", "udp")
        elif typ in KS_STREAM:
            protos = ("udp",) if (o.get("transport") or {}).get("type") == "quic" else ("tcp",)
        else:
            unsupported.append(tag)
            continue
        peers = (o.get("peers") or []) if typ == "wireguard" else []
        servers = [(o.get("server"), o.get("server_port") or (22 if typ == "ssh" else None))]
        if typ == "wireguard":
            servers += [(v.get("address") or v.get("server"), v.get("port") or v.get("server_port"))
                        for v in peers if isinstance(v, dict)]
        if typ in ("hysteria", "hysteria2"):
            servers += [(o.get("server"), port) for port in o.get("server_ports") or []]
        if typ == "socks" and o.get("server") == "127.0.0.1":
            # A local SOCKS socket is not proof of an upstream tunnel. Only use
            # Xray mappings managed by the panel; arbitrary local relays need manual rules.
            servers = xray.get(o.get("server_port"), [])
            protos = ("tcp", "udp")  # XHTTP can use either TCP or HTTP/3.
        elif str(o.get("server") or "").lower() in ("localhost", "localhost.") or (
                _ks_addr(str(o.get("server") or "")) and ipaddress.ip_address(o["server"]).is_loopback):
            unsupported.append(tag)
            continue
        vals = [(str(host).strip().strip("[]"), _ks_port(port), proto)
                for host, port in servers if host and _ks_port(port) for proto in protos]
        if vals:
            specs[tag] = vals
        else:
            unsupported.append(tag)
    return specs, unsupported


def _ks_reachable(cfg, tag, usable, seen=()):
    if tag in seen:
        return False
    if tag in usable:
        return True
    o = next((o for o in cfg.get("outbounds") or [] if o.get("tag") == tag), {})
    return o.get("type") in KS_GROUPS and any(_ks_reachable(cfg, m, usable, seen + (tag,))
                                             for m in o.get("outbounds") or [])


def _ks_saved():
    try:
        with open(os.path.join(KS_DIR, "plan.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _ks_params(cfg, allow, previous=None, refresh=False):
    """Resolve all unique hosts; keep only the previous IPs of an unchanged host on DNS failure."""
    specs, unsupported = _ks_specs(cfg)
    hosts = sorted({h for vals in specs.values() for h, _, _ in vals})
    cached = (previous or {}).get("hosts", {})
    resolved = {}
    pending = []
    for h in hosts:
        literal = _ks_addr(h)
        if literal:
            resolved[h] = [literal]
        elif not refresh and cached.get(h):
            resolved[h] = cached[h]
        else:
            pending.append(h)
    if pending:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for h, ips in zip(pending, pool.map(_ks_resolve, pending)):
                resolved[h] = ips or cached.get(h, [])
    eps, usable, missing = set(), set(), []
    for tag, vals in specs.items():
        valid = [(ip, port, proto) for h, port, proto in vals for ip in resolved.get(h, []) if _ks_addr(ip)]
        if valid:
            usable.add(tag)
            eps.update(valid)
        else:
            missing.append(tag)
    tuns = [i for i in cfg.get("inbounds") or [] if i.get("type") == "tun"]
    tun = TUN or (tuns[0].get("interface_name") if tuns else None) or tun_name([])
    final = (cfg.get("route") or {}).get("final")
    # An omitted route.final uses the first outbound, as in sing-box.
    if not final and cfg.get("outbounds"):
        final = cfg["outbounds"][0].get("tag")
    return {"tun": tun, "allow": allow, "endpoints": [list(x) for x in sorted(eps)], "hosts": resolved,
            "usable": sorted(usable), "missing": sorted(set(missing + unsupported)), "final": final,
            "valid": bool(tuns) and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", tun))
                     and bool(eps) and _ks_reachable(cfg, final, usable)}


def ks_endpoints(cfg):
    return _ks_params(cfg, [], _ks_saved())["endpoints"]


def ks_warnings(cfg, plan=None):
    w = []
    route = cfg.get("route") or {}
    specs, unsupported = _ks_specs(cfg)
    final = route.get("final") or ((cfg.get("outbounds") or [{}])[0].get("tag"))
    usable = set(plan["usable"]) if plan else set(specs)
    if not specs:
        w.append("В конфиге нет поддерживаемых прокси-выходов")
    if not any(i.get("type") == "tun" for i in cfg.get("inbounds") or []):
        w.append("В sing-box не настроен TUN: без него весь интернет будет заблокирован")
    if not _ks_reachable(cfg, final, usable):
        w.append("Основной выход должен вести к доступному прокси-серверу")
    missing = (plan or {}).get("missing", unsupported)
    if missing:
        w.append("Узлы без определяемого адреса или неподдерживаемые узлы: " + ", ".join(missing))
    g = next((o for o in cfg.get("outbounds") or [] if o.get("tag") == final), {})
    if g.get("type") in KS_GROUPS and any(not _ks_reachable(cfg, tag, usable) for tag in g.get("outbounds") or []):
        w.append("Некоторые узлы группы, включая прямой выход, могут быть заблокированы")
    direct = [r for r in route.get("rules") or [] if isinstance(r, dict) and r.get("outbound") == "direct"
              and r.get("ip_cidr") != PRIVATE_NETS]
    if direct:
        w.append(f"Правил маршрутизации «напрямую»: {len(direct)}. Они не будут работать: вне локальной сети прямой трафик блокируется")
    w.append("Доменные адреса серверов обновляются при повторном применении Kill switch. DNS должен быть доступен через туннель или локальную сеть")
    return w


def _ks_block(binary, fam, p):
    """Фрагмент shell: собирает новые цепочки (A/B по очереди), подключает их первыми и только потом убирает старые."""
    tun = shlex.quote(p["tun"])
    local = KS_V4_LOCAL if fam == 4 else KS_V6_LOCAL
    extra = [n for n in p["allow"] if (ipaddress.ip_network(n).version == fam)]
    eps = [(ip, port, proto) for ip, port, proto in p["endpoints"] if ipaddress.ip_address(ip).version == fam]
    o = "SBP-KS-O-$NEW"
    f = "SBP-KS-F-$NEW"
    L = [f"build{fam}() {{", f'  B="{binary} -w"',
         '  if $B -C OUTPUT -j SBP-KS-O-A 2>/dev/null && $B -C FORWARD -j SBP-KS-F-A 2>/dev/null; then NEW=B; OLD=A',
         '  elif $B -C OUTPUT -j SBP-KS-O-B 2>/dev/null && $B -C FORWARD -j SBP-KS-F-B 2>/dev/null; then NEW=A; OLD=B',
         '  elif $B -C OUTPUT -j SBP-KS-O-A 2>/dev/null || $B -C OUTPUT -j SBP-KS-O-B 2>/dev/null || $B -C FORWARD -j SBP-KS-F-A 2>/dev/null || $B -C FORWARD -j SBP-KS-F-B 2>/dev/null; then return 1',
         '  else NEW=A; OLD=B; fi',
         # If both generations are attached after interruption, the retained old one
         # still protects both chains while cleaning up the other generation.
         f'  while $B -D OUTPUT -j {o} 2>/dev/null; do :; done',
         f'  while $B -D FORWARD -j {f} 2>/dev/null; do :; done',
         f'  $B -F {o} 2>/dev/null || true; $B -X {o} 2>/dev/null || true',
         f'  $B -F {f} 2>/dev/null || true; $B -X {f} 2>/dev/null || true',
         f"  $B -N {o}",
         f"  $B -A {o} -o lo -j ACCEPT",
         f"  $B -A {o} -o {tun} -j ACCEPT"]
    for n in local + extra:
        L.append(f"  $B -A {o} -d {n} -j ACCEPT")
    if fam == 4:
        L.append(f"  $B -A {o} -p udp --sport 68 --dport 67 -j ACCEPT")
    for ip, port, proto in eps:
        L.append(f"  $B -A {o} -d {ip} -p {proto} --dport {port} -j ACCEPT")
    L.append(f"  $B -A {o} -j REJECT")
    L += [f"  $B -N {f}", f"  $B -A {f} -o {tun} -j ACCEPT"]
    for n in local + extra:
        L.append(f"  $B -A {f} -d {n} -j ACCEPT")
    L.append(f"  $B -A {f} -j REJECT")
    L += [f"  $B -I OUTPUT 1 -j {o}", f"  $B -I FORWARD 1 -j {f}",
          '  while $B -D OUTPUT -j SBP-KS-O-$OLD 2>/dev/null; do :; done',
          '  while $B -D FORWARD -j SBP-KS-F-$OLD 2>/dev/null; do :; done',
          '  $B -F SBP-KS-O-$OLD 2>/dev/null || true; $B -X SBP-KS-O-$OLD 2>/dev/null || true',
          '  $B -F SBP-KS-F-$OLD 2>/dev/null || true; $B -X SBP-KS-F-$OLD 2>/dev/null || true', "}"]
    return "\n".join(L) + "\n"


def ks_scripts(p):
    ipt = shutil.which("iptables") or "iptables"
    ip6 = shutil.which("ip6tables") or "ip6tables"
    hdr = "#!/bin/sh\n# Создано singbox-panel (kill switch). Не редактируйте вручную.\n"
    hdr += f"exec 9>{shlex.quote(os.path.join(KS_DIR, 'rules.lock'))}\nflock -x 9 || exit 1\n"
    up = hdr + "set -e\n" + _ks_block(ipt, 4, p) + "build4\n"
    if ip6:
        up += _ks_block(ip6, 6, p) + "build6\n"
    down = hdr
    for b in [ipt] + ([ip6] if ip6 else []):
        down += (f'B="{b} -w"\nfor X in A B; do\n'
                 '  while $B -D OUTPUT -j SBP-KS-O-$X 2>/dev/null; do :; done\n'
                 '  while $B -D FORWARD -j SBP-KS-F-$X 2>/dev/null; do :; done\n'
                 '  $B -F SBP-KS-O-$X 2>/dev/null; $B -X SBP-KS-O-$X 2>/dev/null\n'
                 '  $B -F SBP-KS-F-$X 2>/dev/null; $B -X SBP-KS-F-$X 2>/dev/null\ndone\n')
    return up, down + "exit 0\n"


def ks_unit_text():
    return f"""[Unit]
Description=singbox-panel: kill switch (блокировка прямого доступа в интернет)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
RequiresMountsFor={DATA}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh {KS_DIR}/up.sh
ExecStop=/bin/sh {KS_DIR}/down.sh

[Install]
WantedBy=multi-user.target
"""


def _ks_write(p):
    up, down = ks_scripts(p)
    os.makedirs(KS_DIR, exist_ok=True)
    for name, text in (("up.sh", up), ("down.sh", down)):
        path = os.path.join(KS_DIR, name)
        with open(path + ".tmp", "w") as f:
            f.write(text)
        os.chmod(path + ".tmp", 0o755)
        os.replace(path + ".tmp", path)


def _ks_save_plan(p):
    path = os.path.join(KS_DIR, "plan.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(p, f, ensure_ascii=False)
    os.replace(path + ".tmp", path)


def _ks_install(p):
    """Update an active firewall without systemctl restart/ExecStop; restore old scripts on failure."""
    paths = [os.path.join(KS_DIR, name) for name in ("up.sh", "down.sh")]
    old = {}
    for path in paths:
        try:
            with open(path) as f:
                old[path] = f.read()
        except OSError:
            pass
    _ks_write(p)
    rc, out = run(["sh", paths[0]], timeout=60)
    if rc == 0:
        _ks_save_plan(p)
        return True
    # If IPv4 succeeded before IPv6 failed, return to the last stored policy.
    for path, text in old.items():
        with open(path + ".tmp", "w") as f:
            f.write(text)
        os.chmod(path + ".tmp", 0o755)
        os.replace(path + ".tmp", path)
    if paths[0] in old:
        run(["sh", paths[0]], timeout=60)
    return False


def ks_sync(cfg=None, refresh=False):
    """Refresh active rules for the config read from disk, including all proxy types."""
    ks = load_state().get("killswitch") or {}
    if not ks.get("enabled"):
        return True
    try:
        cfg = cfg if cfg is not None else _cfg_read()
        p = _ks_params(cfg, ks.get("allow") or [], _ks_saved(), refresh)
    except (OSError, ValueError):
        return False
    return p["valid"] and _ks_install(p)


def ks_status():
    ks = load_state().get("killswitch") or {}
    binaries = [shutil.which("iptables"), shutil.which("ip6tables")]
    present = all(b and all(any(run([b, "-w", "-C", chain, "-j", f"SBP-KS-{prefix}-{x}"])[0] == 0
                                for x in "AB") for chain, prefix in (("OUTPUT", "O"), ("FORWARD", "F")))
                  for b in binaries)
    try:
        cfg = _cfg_read()
    except (OSError, ValueError):
        cfg = {}
    plan = _ks_saved() if ks.get("enabled") else None
    warnings = ks_warnings(cfg, plan) if cfg else []
    if ks.get("enabled") and not plan:
        warnings.append("Примените Kill switch заново для обновления правил")
    return {"ok": True, "enabled": bool(ks.get("enabled")), "rules_present": present,
            "unit_active": run(["systemctl", "is-active", KS_UNIT])[1].strip() == "active",
            "allow": ks.get("allow") or [], "tun": (plan or {}).get("tun") or tun_name([]),
            "endpoints": [f"{'['+ip+']' if ':' in ip else ip}:{port}/{proto}" for ip, port, proto in (plan or {}).get("endpoints", [])],
            "iptables": all(binaries), "tun_present": has_tun(), "warnings": warnings}


def ks_enable(body):
    with LOCK:
        if not all(shutil.which(x) for x in ("iptables", "ip6tables")):
            rc, out = run(["apt-get", "install", "-y", "-qq", "iptables"], timeout=300)
            if rc != 0 or not all(shutil.which(x) for x in ("iptables", "ip6tables")):
                return {"ok": False, "error": "Для Kill switch необходимы iptables и ip6tables"}
        try:
            cfg = _cfg_read()
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"Не удалось прочитать конфиг: {e}"}
        allow, err = ks_parse_allow(body.get("allow"))
        if err:
            return {"ok": False, "error": err}
        p = _ks_params(cfg, allow, _ks_saved(), refresh=True)
        if not any(i.get("type") == "tun" for i in cfg.get("inbounds") or []):
            return {"ok": False, "error": "В sing-box не включён TUN. Нажмите «Включить TUN» в карточке TUN («Настройки → Сеть») и повторите. Без TUN весь интернет был бы заблокирован"}
        if not p["valid"]:
            return {"ok": False, "error": "Основной выход должен вести к доступному прокси-серверу"}
        st = load_state()
        already = bool((st.get("killswitch") or {}).get("enabled"))
        with open(os.path.join(SYSTEMD_DIR, KS_UNIT + ".service"), "w") as f:
            f.write(ks_unit_text())
        gw_unit = os.path.join(SYSTEMD_DIR, GW_UNIT + ".service")
        if os.path.exists(gw_unit):
            with open(gw_unit, "w") as f:
                f.write(gw_unit_text())
        run(["systemctl", "daemon-reload"])
        rc, out = run(["systemctl", "enable", KS_UNIT])
        if rc != 0:
            return {"ok": False, "error": "Не удалось включить службу Kill switch: " + out[-400:]}
        if already:
            if not _ks_install(p):
                return {"ok": False, "error": "Не удалось обновить правила Kill switch"}
            if run(["systemctl", "start", KS_UNIT], timeout=60)[0] != 0:
                return {"ok": False, "error": "Не удалось включить службу Kill switch: "}
        else:
            _ks_write(p)
            rc, out = run(["systemctl", "start", KS_UNIT], timeout=60)
            if rc != 0:
                run(["sh", os.path.join(KS_DIR, "down.sh")])
                run(["systemctl", "disable", KS_UNIT])
                return {"ok": False, "error": "Не удалось применить правила:\n" + out[-500:]}
            _ks_save_plan(p)
        st["killswitch"] = {"enabled": True, "allow": allow, "since": int(time.time())}
        st["direct_fallback"] = False
        save_state(st)
        fb_release()
        return {**ks_status(), "ok": True, "message": "Kill switch включён: прямой доступ в интернет заблокирован"}


def ks_disable():
    with LOCK:
        run(["systemctl", "disable", "--now", KS_UNIT], timeout=60)
        down = os.path.join(KS_DIR, "down.sh")
        if os.path.exists(down):
            run(["sh", down])                      # на случай, если ExecStop не отработал
        for f in (os.path.join(SYSTEMD_DIR, KS_UNIT + ".service"), os.path.join(KS_DIR, "up.sh"), os.path.join(KS_DIR, "plan.json"), down):
            try:
                os.remove(f)
            except OSError:
                pass
        run(["systemctl", "daemon-reload"])
        st = load_state()
        st.pop("killswitch", None)
        save_state(st)
        return {"ok": True, "message": "Kill switch выключен, правила убраны", **ks_status()}


@app.get("/api/killswitch")
def ks_get(user: str = Depends(auth)):
    return ks_status()


@app.post("/api/killswitch")
def ks_set(body: dict, user: str = Depends(auth)):
    act = body.get("action")
    if act == "enable":
        return ks_enable(body)
    if act == "disable":
        return ks_disable()
    raise HTTPException(400, "Недопустимое действие")


# ------------------------------------------------ доступ к самой панели (LAN)
def effective_host():
    return HOST if load_state().get("web_lan", True) else "127.0.0.1"


def schedule_self_restart():
    if "INVOCATION_ID" not in os.environ:
        return False
    threading.Timer(1.5, lambda: run(["systemctl", "--no-block", "restart", PANEL_UNIT])).start()
    return True


@app.get("/api/webaccess")
def get_webaccess(user: str = Depends(auth)):
    return {"ok": True, "lan": load_state().get("web_lan", True), "host": effective_host(),
            "configured_host": HOST, "port": PORT, "systemd": "INVOCATION_ID" in os.environ}


@app.post("/api/webaccess")
def set_webaccess(body: dict, user: str = Depends(auth)):
    lan = bool(body.get("lan"))
    st = load_state()
    st["web_lan"] = lan
    save_state(st)
    restarted = schedule_self_restart()
    return {"ok": True, "lan": lan, "restarting": restarted,
            "message": ("Применяю: панель перезапускается…" if restarted else "Сохранено. Перезапустите панель вручную: systemctl restart " + PANEL_UNIT)}


def cli(args):
    """singbox-panel lan on|off|status  /  p2p on|off|status  /  gateway off  /  killswitch off|status — запасной выход из консоли."""
    if args[:1] == ["lan"] and args[1:2] in (["on"], ["off"], ["status"]):
        st = load_state()
        if args[1] == "status":
            print("Доступ из локальной сети:", "разрешён" if st.get("web_lan", True) else "запрещён (только localhost)")
            return 0
        st["web_lan"] = args[1] == "on"
        save_state(st)
        print("Доступ из локальной сети:", "разрешён" if st["web_lan"] else "запрещён (только localhost)")
        rc, _ = run(["systemctl", "try-restart", PANEL_UNIT], timeout=30)
        print("Панель перезапущена" if rc == 0 else f"Перезапустите панель: systemctl restart {PANEL_UNIT}")
        return 0
    if args[:1] == ["p2p"] and args[1:2] in (["on"], ["off"], ["status"]):
        global SERVICE, BINARY
        if "SBP_SERVICE" not in os.environ:
            SERVICE = detect_service() or SERVICE
        if "SBP_BINARY" not in os.environ:
            BINARY = service_binary() or BINARY
        print("Конфиг:", CONFIG, "| служба:", SERVICE)
        try:
            on = any(_is_p2p(r) for r in (_cfg_read().get("route") or {}).get("rules", []) or [])
        except (OSError, ValueError) as e:
            print("Конфиг не прочитан:", e)
            return 1
        if args[1] == "status":
            print("BitTorrent напрямую:", "включено" if on else "выключено")
            return 0
        res = p2p_toggle({"enable": args[1] == "on"}, "cli")
        print(res.get("message") or res.get("error"))
        return 0 if res.get("ok") else 1
    if args[:2] == ["gateway", "off"]:
        print(gateway_disable()["message"])
        return 0
    if args[:1] == ["killswitch"] and args[1:2] in (["off"], ["status"]):
        if args[1] == "status":
            ks = ks_status()
            print("Kill switch:", "включён" if ks["enabled"] else "выключен", "| правила:", "на месте" if ks["rules_present"] else "нет")
            return 0
        print(ks_disable()["message"])
        return 0
    print(cli.__doc__)
    return 2


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(cli(sys.argv[1:]))
    app.run(effective_host(), PORT)
