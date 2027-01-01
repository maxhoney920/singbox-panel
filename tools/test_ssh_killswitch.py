#!/usr/bin/env python3
"""Автотесты SSH-туннелей, kill switch и переключателя TUN без root, iptables и sing-box (внешние вызовы подменены).
Запуск: python3 tools/test_ssh_killswitch.py"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = __file__.rsplit("/tools/", 1)[0] if "/tools/" in __file__ else "."
tmp = tempfile.mkdtemp(prefix="sbp-test-")
os.environ["SBP_DATA"] = os.path.join(tmp, "data")
os.environ["SBP_CONFIG"] = os.path.join(tmp, "cfg", "config.json")
os.makedirs(os.environ["SBP_DATA"])
os.makedirs(os.path.dirname(os.environ["SBP_CONFIG"]))
spec = importlib.util.spec_from_file_location("sbapp", f"{ROOT}/app.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

fails = []


def check(name, cond, extra=""):
    print(("ok   " if cond else "FAIL ") + name + (f"  {extra}" if not cond and extra else ""))
    if not cond:
        fails.append(name)


def write_cfg(cfg):
    with open(m.CONFIG, "w") as f:
        json.dump(cfg, f)


def read_cfg():
    with open(m.CONFIG) as f:
        return json.load(f)


BASE = {"inbounds": [], "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "selector", "tag": "proxy", "outbounds": ["direct"]}],
        "route": {"final": "proxy", "rules": []}}
TUN = {"type": "tun", "tag": "panel-tun", "interface_name": "tun0", "address": ["172.19.0.1/30"], "auto_route": True}

# --- подмена внешних вызовов
real_apply_config = m.apply_config
m.apply_config = lambda text, mode="apply": (open(m.CONFIG, "w").write(text), {"ok": True, "message": "ok"})[1]
m.ssh_hostkeys = lambda ip, port: (["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST"], None)
m.ssh_resolve = lambda h: (h, None) if h[0].isdigit() else ("203.0.113.5", None)
m.sb_version = lambda: "1.12.0"
m.net_ifaces = lambda: [{"name": "eth0", "addrs": ["192.168.1.10/24"]}]
m.tun_free_addr = lambda: "172.19.0.1/30"
m.run = lambda cmd, timeout=30, cwd=None: (0, "active" if "is-active" in cmd else "")
m.SYSTEMD_DIR = os.path.join(tmp, "systemd")
os.makedirs(m.SYSTEMD_DIR)
_which = m.shutil.which
m.shutil.which = lambda n, *a, **k: {"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"}.get(n) or _which(n, *a, **k)

# --- 1. добавление туннеля
write_cfg(BASE)
r = m.ssh_set({"action": "save", "name": "home", "host": "vps.example.com", "port": 2222, "user": "root", "auth": "password",
               "password": "pw", "group": "proxy", "make_final": True}, "t")
cfg = read_cfg()
ob = next((o for o in cfg["outbounds"] if o["tag"] == "ssh-home"), {})
check("ssh: туннель сохранён", r.get("ok") and ob.get("type") == "ssh")
check("ssh: домен записан как IP", ob.get("server") == "203.0.113.5" and ob.get("server_port") == 2222)
check("ssh: ключ сервера запомнен", ob.get("host_key") == ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST"])
check("ssh: добавлен в группу и стал основным", "ssh-home" in cfg["outbounds"][1]["outbounds"] and cfg["route"]["final"] == "ssh-home")
r = m.ssh_set({"action": "save", "name": "home", "host": "203.0.113.5", "port": 2222, "user": "root", "auth": "password"}, "t")
check("ssh: пароль сохраняется при правке без ввода", r.get("ok") and next(o for o in read_cfg()["outbounds"] if o["tag"] == "ssh-home").get("password") == "pw")
check("ssh: плохое имя отклонено", not m.ssh_set({"action": "save", "name": "bad name", "host": "1.2.3.4", "user": "u", "password": "x"}, "t")["ok"])
check("ssh: не ключ отклонён", not m.ssh_set({"action": "save", "name": "k", "host": "1.2.3.4", "user": "u", "auth": "key", "key_text": "hello"}, "t")["ok"])
r = m.ssh_set({"action": "save", "name": "k", "host": "198.51.100.9", "user": "u", "auth": "key",
               "key_text": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"}, "t")
check("ssh: приватный ключ принят", r.get("ok") and "private_key" in next(o for o in read_cfg()["outbounds"] if o["tag"] == "ssh-k"))
check("ssh: основной выход удалить нельзя", not m.ssh_set({"action": "delete", "name": "home"}, "t")["ok"])
check("ssh: другой туннель удаляется", m.ssh_set({"action": "delete", "name": "k"}, "t")["ok"] and not any(o["tag"] == "ssh-k" for o in read_cfg()["outbounds"]))

# --- 2. kill switch: отказы
cfg = read_cfg(); cfg["inbounds"] = []; write_cfg(cfg)
check("ks: без TUN отказ", not m.ks_enable({})["ok"])
cfg["inbounds"] = [TUN]; cfg["route"]["final"] = "direct"; write_cfg(cfg)
check("ks: прямой основной выход — отказ", not m.ks_enable({})["ok"])
check("ks: неверный адрес в разрешённых — отказ", not m.ks_enable({"allow": "1.2.3.4 мусор"})["ok"])
cfg["route"]["final"] = "ssh-home"; write_cfg(cfg)

# --- 3. kill switch: включение и скрипты
r = m.ks_enable({"allow": "203.0.113.77 2001:db8::/32 10.1.0.0/16"})
check("ks: включается", r.get("ok"), r.get("error", ""))
up = open(m.KS_DIR + "/up.sh").read()
down = open(m.KS_DIR + "/down.sh").read()
for name, text in (("up.sh", up), ("down.sh", down)):
    f = os.path.join(tmp, name)
    open(f, "w").write(text)
    check(f"ks: {name} проходит sh -n", subprocess.run(["sh", "-n", f]).returncode == 0)
b4 = up[up.index("build4()"):up.index("build4\n")]
b6 = up[up.index("build6()"):up.index("build6\n")]
check("ks v4: разрешён TUN и lo", "-o tun0 -j ACCEPT" in b4 and "-o lo -j ACCEPT" in b4)
check("ks v4: разрешён SSH-сервер по порту", "-d 203.0.113.5 -p tcp --dport 2222 -j ACCEPT" in b4)
check("ks v4: свои адреса только в v4", "-d 203.0.113.77/32 -j ACCEPT" in b4 and "2001:db8::/32" not in b4)
check("ks v6: свои адреса только в v6", "-d 2001:db8::/32 -j ACCEPT" in b6 and "203.0.113.77" not in b6)
check("ks: локальные сети разрешены", "-d 192.168.0.0/16 -j ACCEPT" in b4 and "-d fe80::/10 -j ACCEPT" in b6)
check("ks: DHCP разрешён", "--sport 68 --dport 67" in b4)
check("ks: в конце цепочки REJECT", b4.index("-A SBP-KS-O-$NEW -j REJECT") < b4.index("-I OUTPUT 1") and b4.index("-A SBP-KS-F-$NEW -j REJECT") < b4.index("-I FORWARD 1"))
check("ks: новые цепочки подключаются до удаления старых", b4.index("-I OUTPUT 1") < b4.index("-D OUTPUT -j SBP-KS-O-$OLD"))
check("ks: сохранено состояние", m.load_state().get("killswitch", {}).get("enabled") is True)
check("ks: прямой режим выключен", m.load_state().get("direct_fallback") is False)
check("ks: юнит стартует до сети", "Before=network-pre.target" in open(os.path.join(m.SYSTEMD_DIR, m.KS_UNIT + ".service")).read())

# --- 4. взаимодействие с TUN и прямым режимом
check("tun: при включённом kill switch отключить нельзя", not m.tun_toggle({"enable": False}, "t")["ok"] and m.has_tun())
check("прямой режим: при включённом kill switch не включается", not m.fallback_set({"enable": True}, "t")["ok"])

# --- 5. выключение
r = m.ks_disable()
check("ks: выключается", r.get("ok") and not os.path.exists(m.KS_DIR + "/up.sh") and "killswitch" not in m.load_state())
check("tun: после выключения kill switch отключается", m.tun_toggle({"enable": False}, "t")["ok"] and not m.has_tun())
# --- 6. Universal proxy transport, endpoint parsing and groups (no network calls).
VLESS = {"type":"vless", "tag":"vl", "server":"proxy.example", "server_port":443}
HY = {"type":"hysteria2", "tag":"hy", "server":"2001:db8::19", "server_port":8443,
      "server_ports":["20000:20002"]}
SS = {"type":"shadowsocks", "tag":"ss", "server":"203.0.113.8", "server_port":8388}
WG = {"type":"wireguard", "tag":"wg", "peers":[{"address":"198.51.100.10","port":51820}]}
QR = {"type":"vmess", "tag":"qr", "server":"192.0.2.10", "server_port":9443, "transport":{"type":"quic"}}
DIRECT = {"type":"direct", "tag":"direct", "server":"203.0.113.99", "server_port":80}
UNKNOWN = {"type":"unsupported", "tag":"unknown", "server":"198.51.100.99", "server_port":443}
LOCAL = {"type":"socks", "tag":"local", "server":"127.0.0.1", "server_port":1080}
GROUP = {"type":"selector", "tag":"proxy", "outbounds":["direct","auto","unknown"]}
AUTO = {"type":"urltest", "tag":"auto", "outbounds":["vl","hy","ss","wg","qr","local","proxy"]}
cfg = {"inbounds":[TUN], "outbounds":[DIRECT,GROUP,AUTO,VLESS,HY,SS,QR,UNKNOWN,LOCAL],
       "endpoints":[WG], "route":{"final":"proxy","rules":[]}}
m._ks_resolve = lambda h: ["203.0.113.12","2001:db8::12"] if h == "proxy.example" else []
write_cfg(cfg)
plan = m._ks_params(cfg, [])
eps = set(map(tuple, plan["endpoints"]))
check("ks: nested proxy group works without SSH", plan["valid"])
check("ks: VLESS all A/AAAA TCP addresses", ("203.0.113.12","443","tcp") in eps and ("2001:db8::12","443","tcp") in eps and ("203.0.113.12","443","udp") not in eps)
check("ks: Hysteria2 IPv6 UDP and port hopping", ("2001:db8::19","8443","udp") in eps and ("2001:db8::19","20000:20002","udp") in eps)
check("ks: Shadowsocks both transports", {("203.0.113.8","8388","tcp"),("203.0.113.8","8388","udp")} <= eps)
check("ks: modern WireGuard endpoint UDP", ("198.51.100.10","51820","udp") in eps)
check("ks: QUIC VMess only UDP", ("192.0.2.10","9443","udp") in eps and ("192.0.2.10","9443","tcp") not in eps)
check("ks: direct/unknown/local relay not opened", not any(x[0] in ("203.0.113.99","198.51.100.99","127.0.0.1") for x in eps))
check("ks: cycles without usable proxies rejected", not m._ks_reachable({"outbounds":[{"type":"selector","tag":"a","outbounds":["a"]}]},"a",set()))
check("ks: invalid ports rejected", all(m._ks_port(x) is None for x in [0,65536,"443;echo a","600:1",True]))
m._ks_resolve = lambda h: []
check("ks: DNS failure uses previous addresses of same hostname", m._ks_params(cfg, [], plan, refresh=True)["endpoints"] == plan["endpoints"])
m._ks_resolve = lambda h: ["203.0.113.12","2001:db8::12"] if h == "proxy.example" else []

# Test the panel-managed Xray loopback mapping rather than opening arbitrary local relays.
m.XRAY_CFG = os.path.join(tmp,"xray.json")
with open(m.XRAY_CFG,"w") as f:
    json.dump({"inbounds":[{"protocol":"socks","listen":"127.0.0.1","tag":"in-1080","port":1080}],
               "outbounds":[{"protocol":"vless","tag":"out-1080","settings":{"vnext":[{"address":"198.51.100.88","port":443}]}}]},f)
xp = m._ks_params(cfg, [])
check("ks: Xray XHTTP real remote endpoints", ("198.51.100.88","443","tcp") in set(map(tuple,xp["endpoints"])))
os.remove(m.XRAY_CFG)
check("ks: enable without SSH", m.ks_enable({})["ok"])
up = open(m.KS_DIR + "/up.sh").read()
check("ks: strict ipv6 execution", "build6\n" in up and "build6 ||" not in up)
check("ks: no unrestricted inbound-TUN forwarding", "-i tun0 -j ACCEPT" not in up)
check("ks: TCP and UDP actual rule generation", "-d 203.0.113.8 -p tcp --dport 8388 -j ACCEPT" in up and "-d 203.0.113.8 -p udp --dport 8388 -j ACCEPT" in up)
check("ks: IPv6 actual rule generation", "-d 2001:db8::19 -p udp --dport 8443 -j ACCEPT" in up)
# Simulate configuration application: real writer, all service/firewall commands mocked.
m.apply_config = real_apply_config
m.time.sleep = lambda _: None
new = json.loads(json.dumps(cfg))
new["outbounds"] = [dict(o,server="203.0.113.77") if o["tag"] == "ss" else o for o in new["outbounds"]]
old_plan = m._ks_saved()
calls = []
def fake_run(cmd, timeout=30, cwd=None):
    if cmd[:2] == ["sh",os.path.join(m.KS_DIR,"up.sh")]:
        calls.append(open(cmd[1]).read())
    return (0,"active" if "is-active" in cmd else "")
m.run = fake_run
r = real_apply_config(json.dumps(new),"apply")
check("ks: automatic config sync", r["ok"] and len(calls)==2)
check("ks: pre-restart union then prune old server", "-d 203.0.113.8 " in calls[0] and "-d 203.0.113.77 " in calls[0] and "-d 203.0.113.8 " not in calls[-1])
check("ks: final direct rejected before changing config", not real_apply_config(json.dumps(dict(new,route={"final":"direct"})),"apply")["ok"] and read_cfg()["route"]["final"]=="proxy")
check("ks: reject TUN removal via raw config editor", not real_apply_config(json.dumps(dict(new,inbounds=[])),"apply")["ok"])
def failed_restart(cmd, timeout=30, cwd=None):
    if cmd[:3] == ["systemctl","restart",m.SERVICE]:
        return 1, "simulated restart failure"
    return fake_run(cmd, timeout, cwd)
m.run = failed_restart
r = real_apply_config(json.dumps(cfg),"apply")
check("ks: config and rules rollback on restart failure", not r["ok"] and read_cfg()==new and ("203.0.113.77","8388","tcp") in set(map(tuple,m._ks_saved()["endpoints"])))
m.run = fake_run
m.ks_disable()

print("\nИтого: %s" % ("все проверки пройдены" if not fails else "провалено " + str(len(fails))))
sys.exit(1 if fails else 0)
