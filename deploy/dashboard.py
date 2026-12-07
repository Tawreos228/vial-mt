#!/usr/bin/env python3
"""
Lightweight read-only live web dashboard for vial-mt.
Zero external dependencies (Python 3 stdlib only).
Does NOT touch or restart vial-mt.
"""
import json
import os
import re
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATS_URL = os.environ.get("VIAL_STATS_URL", "http://127.0.0.1:9445/stats")
PROXY_PORT = os.environ.get("VIAL_PROXY_PORT", "24444")
LISTEN_HOST = os.environ.get("DASH_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("DASH_PORT", "9446"))
ACCESS_KEY = os.environ.get("DASH_KEY", "")

MAX_LOGS = 50
MAX_LOG_LINE_LEN = 300
MAX_CONNS = 200
MAX_SUBNETS = 100
MAX_GEO_CACHE = 512
SNAPSHOT_TTL = 3.0

geo_cache = {}
geo_lock = threading.Lock()
conn_first_seen = {}
conn_lock = threading.Lock()
snapshot_cache = {"ts": 0.0, "payload": b"{}"}
snapshot_lock = threading.Lock()


def fmt_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d > 0:
        return f"{d}д {h}ч {m}м"
    if h > 0:
        return f"{h}ч {m}м {s}с"
    if m > 0:
        return f"{m}м {s}с"
    return f"{s}с"


def lookup_geo(ip_str: str) -> dict:
    # Normalize /24 subnet to .1 for ISP lookup
    query_ip = ip_str.split("/")[0]
    if query_ip.endswith(".0"):
        query_ip = query_ip[:-1] + "1"

    with geo_lock:
        if query_ip in geo_cache:
            return geo_cache[query_ip]

    info = {"country": "??", "city": "", "isp": "Unknown", "org": ""}
    try:
        url = f"http://ip-api.com/json/{query_ip}?fields=status,countryCode,city,isp,org,as"
        req = urllib.request.Request(url, headers={"User-Agent": "vial-mt-dash/1.0"})
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("status") == "success":
                info = {
                    "country": data.get("countryCode", "??"),
                    "city": data.get("city", ""),
                    "isp": data.get("isp", ""),
                    "org": data.get("org", ""),
                    "as": data.get("as", ""),
                }
    except Exception:
        pass

    with geo_lock:
        if len(geo_cache) >= MAX_GEO_CACHE:
            geo_cache.clear()
        geo_cache[query_ip] = info
    return info


def run_cmd(cmd, timeout=3):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout)
        return out.decode("utf-8", errors="replace")
    except Exception:
        return ""


def get_service_info() -> dict:
    info = {
        "active": False,
        "status": "unknown",
        "pid": 0,
        "uptime": "-",
        "cpu_pct": "0.0",
        "mem_mb": 0.0,
        "started_at": "-",
    }
    raw = run_cmd([
        "systemctl", "show", "vial-mt",
        "--property=ActiveState,SubState,MainPID,ActiveEnterTimestamp"
    ])
    props = {}
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

    info["status"] = f"{props.get('ActiveState', 'unknown')} ({props.get('SubState', '-')})"
    info["active"] = props.get("ActiveState") == "active"
    info["started_at"] = props.get("ActiveEnterTimestamp", "-")
    try:
        pid = int(props.get("MainPID", "0"))
    except ValueError:
        pid = 0
    info["pid"] = pid

    if pid > 0:
        ps_out = run_cmd(["ps", "-p", str(pid), "-o", "pcpu=,rss=,etime="]).strip()
        parts = ps_out.split()
        if len(parts) >= 3:
            info["cpu_pct"] = parts[0]
            try:
                info["mem_mb"] = round(int(parts[1]) / 1024.0, 1)
            except ValueError:
                pass
            info["uptime"] = parts[2]
    return info


def get_active_sockets() -> list:
    raw = run_cmd(["ss", "-tnpi", f"( sport = :{PROXY_PORT} )"])
    lines = raw.splitlines()
    conns = []
    now = time.time()
    seen_keys = set()
    i = 1  # skip header
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue
        cols = line.split()
        if len(cols) >= 5 and cols[0] in ("ESTAB", "FIN-WAIT-1", "FIN-WAIT-2", "SYN-RECV", "CLOSE-WAIT", "TIME-WAIT"):
            state = cols[0]
            recv_q = cols[1]
            send_q = cols[2]
            peer = cols[4]
            peer_ip = peer.rsplit(":", 1)[0].strip("[]")
            peer_port = peer.rsplit(":", 1)[1] if ":" in peer else ""
            key = f"{peer_ip}:{peer_port}"
            seen_keys.add(key)

            # Determine exact socket open time via /proc/<pid>/fd/<fd> if available
            started_ts = None
            m_fd = re.search(r"pid=(\d+),fd=(\d+)", line)
            if m_fd:
                try:
                    st = os.lstat(f"/proc/{m_fd.group(1)}/fd/{m_fd.group(2)}")
                    started_ts = st.st_mtime
                except OSError:
                    pass

            with conn_lock:
                if started_ts is not None:
                    conn_first_seen[key] = min(started_ts, conn_first_seen.get(key, started_ts))
                elif key not in conn_first_seen:
                    conn_first_seen[key] = now
                uptime_sec = max(0.0, now - conn_first_seen[key])

            detail = ""
            if i + 1 < len(lines) and (lines[i + 1].startswith("\t") or lines[i + 1].startswith(" ")):
                detail = lines[i + 1].strip()
                i += 1

            def find_re(pattern, default="-"):
                m = re.search(pattern, detail)
                return m.group(1) if m else default

            rtt = find_re(r"\brtt:([0-9.]+)")
            minrtt = find_re(r"\bminrtt:([0-9.]+)")
            bytes_sent = int(find_re(r"\bbytes_sent:(\d+)", "0"))
            bytes_recv = int(find_re(r"\bbytes_received:(\d+)", "0"))
            retrans = find_re(r"\bretrans:([0-9/]+)", "0/0")
            bw = find_re(r"bbr:\(bw:([^,)]+)", "-")
            mss = find_re(r"\bmss:(\d+)", "-")
            geo = lookup_geo(peer_ip)

            conns.append({
                "state": state,
                "ip": peer_ip,
                "port": peer_port,
                "uptime_sec": int(uptime_sec),
                "uptime": fmt_duration(uptime_sec),
                "recv_q": recv_q,
                "send_q": send_q,
                "rtt_ms": rtt,
                "minrtt_ms": minrtt,
                "bytes_sent": bytes_sent,
                "bytes_recv": bytes_recv,
                "retrans": retrans,
                "bbr_bw": bw,
                "mss": mss,
                "geo": geo,
            })
        i += 1

    with conn_lock:
        for k in list(conn_first_seen.keys()):
            if k not in seen_keys:
                del conn_first_seen[k]

    conns.sort(key=lambda c: (c["state"] != "ESTAB", -c["uptime_sec"]))
    return conns


def get_recent_logs() -> list:
    raw = run_cmd(["journalctl", "-u", "vial-mt", "-n", str(MAX_LOGS), "--no-pager", "-o", "short-iso"])
    events = []
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        if len(events) >= MAX_LOGS:
            break
        level = "info"
        reason = ""
        if "rotated strategy" in line:
            level = "warn"
            m = re.search(r"reason=([a-zA-Z0-9_]+)", line)
            if m:
                reason = m.group(1)
        elif "[mask]" in line:
            level = "mask"
            m = re.search(r"err=([^,]+)", line)
            if m:
                reason = m.group(1)
        elif "failed" in line.lower() or "error" in line.lower() or "warning" in line.lower():
            level = "error"
        elif "Started " in line or "listening on" in line:
            level = "ok"

        # Strip systemd hostname prefix for cleaner display
        parts = line.split(" ", 3)
        ts = parts[0] if len(parts) > 0 else ""
        msg = parts[3] if len(parts) > 3 else line
        # Strip duplicate Go timestamp
        msg = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ", "", msg)[:MAX_LOG_LINE_LEN]
        events.append({
            "time": ts.replace("T", " ").split("+")[0],
            "level": level,
            "reason": reason,
            "msg": msg,
        })
    return events


def collect_snapshot() -> dict:
    stats = {}
    stats_err = None
    try:
        with urllib.request.urlopen(STATS_URL, timeout=2.0) as resp:
            stats = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        stats_err = str(e)

    conns = get_active_sockets()

    # Map /24 subnet -> active socket count & max active uptime
    subnet_live = {}
    for c in conns:
        if c["state"] != "ESTAB":
            continue
        octets = c["ip"].split(".")
        if len(octets) == 4:
            sn = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
            cur = subnet_live.get(sn, {"active": 0, "max_uptime": 0})
            cur["active"] += 1
            if c["uptime_sec"] > cur["max_uptime"]:
                cur["max_uptime"] = c["uptime_sec"]
            subnet_live[sn] = cur

    # Enrich subnets with GeoIP/ISP and live client uptime
    subnets = []
    try:
        raw_subnets = stats.get("adaptive", {}).get("controller", {}).get("subnets", []) or []
        for s in raw_subnets:
            s_copy = dict(s)
            sn = s.get("subnet", "")
            s_copy["geo"] = lookup_geo(sn)
            live = subnet_live.get(sn)
            if live:
                s_copy["online"] = True
                s_copy["active_sockets"] = live["active"]
                s_copy["client_uptime"] = fmt_duration(live["max_uptime"])
            else:
                s_copy["online"] = False
                s_copy["active_sockets"] = 0
                s_copy["client_uptime"] = "-"
            subnets.append(s_copy)
        subnets.sort(key=lambda x: (not x.get("online", False), x.get("updated_at", "")), reverse=False)
        subnets.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
        subnets.sort(key=lambda x: 0 if x.get("online", False) else 1)
    except Exception:
        pass

    logs = get_recent_logs()
    reason_counts = {}
    for ev in logs:
        if ev["reason"]:
            reason_counts[ev["reason"]] = reason_counts.get(ev["reason"], 0) + 1

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "service": get_service_info(),
        "stats": stats,
        "stats_error": stats_err,
        "subnets": subnets[:MAX_SUBNETS],
        "connections": conns[:MAX_CONNS],
        "logs": logs[:MAX_LOGS],
        "reason_counts": reason_counts,
    }


def get_cached_snapshot_bytes() -> bytes:
    now = time.monotonic()
    with snapshot_lock:
        if now - snapshot_cache["ts"] < SNAPSHOT_TTL and snapshot_cache["payload"] != b"{}":
            return snapshot_cache["payload"]
    payload = json.dumps(collect_snapshot(), ensure_ascii=False).encode("utf-8")
    with snapshot_lock:
        snapshot_cache["ts"] = time.monotonic()
        snapshot_cache["payload"] = payload
    return payload


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vial-mt • Live Dashboard</title>
<style>
  :root {
    --bg: #0b0f17; --card: #131a26; --border: #222d40; --text: #e6edf7;
    --muted: #8b9bb4; --green: #22c55e; --amber: #f59e0b; --red: #ef4444; --blue: #3b82f6; --purple: #a855f7;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; padding: 16px 24px; border-bottom: 1px solid var(--border); background: #0f1520; position: sticky; top: 0; z-index: 10; }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 18px; font-weight: 700; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--green); box-shadow: 0 0 10px var(--green); }
  .dot.off { background: var(--red); box-shadow: 0 0 10px var(--red); }
  .controls { display: flex; align-items: center; gap: 10px; color: var(--muted); font-size: 13px; }
  button { background: #1c2638; color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }
  button:hover { background: #26344d; }
  main { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 22px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .kpi-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; margin-bottom: 6px; }
  .kpi-val { font-size: 24px; font-weight: 700; }
  .kpi-sub { color: var(--muted); font-size: 12px; margin-top: 6px; }
  h2 { font-size: 15px; margin: 0 0 12px; display: flex; align-items: center; justify-content: space-between; }
  .section { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
  tr:last-child td { border-bottom: none; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .b-green { background: rgba(34,197,94,.16); color: #4ade80; }
  .b-blue  { background: rgba(59,130,246,.16); color: #60a5fa; }
  .b-amber { background: rgba(245,158,11,.16); color: #fbbf24; }
  .b-red   { background: rgba(239,68,68,.16); color: #f87171; }
  .b-purple{ background: rgba(168,85,247,.16); color: #c084fc; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .log-list { max-height: 400px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .log-row { display: flex; flex-direction: column; gap: 2px; padding: 6px; border-bottom: 1px solid rgba(255,255,255,.05); }
  .log-top { display: flex; gap: 10px; }
  .log-hint { color: #94a3b8; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 12px; padding-left: 148px; }
  .log-time { color: var(--muted); flex-shrink: 0; }
  details.legend { margin-bottom: 12px; background: rgba(255,255,255,.02); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 12px; color: var(--muted); }
  details.legend summary { cursor: pointer; color: var(--text); font-weight: 600; }
  details.legend ul { margin: 8px 0 2px; padding-left: 18px; line-height: 1.6; }
  details.legend code { color: #fbbf24; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .log-warn { color: #fbbf24; }
  .log-error { color: #f87171; }
  .log-mask { color: #c084fc; }
  .log-ok { color: #4ade80; }
  .empty { color: var(--muted); padding: 14px 4px; text-align: center; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="statusDot" class="dot"></span>
    <span>vial-mt</span>
    <span id="statusBadge" class="badge b-green">loading...</span>
  </div>
  <div class="controls">
    <span id="updatedAt">-</span>
    <button id="toggleBtn" onclick="toggleAuto()">Пауза (5с)</button>
    <button onclick="loadData()">Обновить</button>
  </div>
</header>

<main>
  <div class="grid">
    <div class="card">
      <div class="kpi-label">Аптайм / Ресурсы</div>
      <div class="kpi-val mono" id="kUptime">-</div>
      <div class="kpi-sub" id="kRes">CPU - • RAM -</div>
    </div>
    <div class="card">
      <div class="kpi-label">Активные сокеты</div>
      <div class="kpi-val" id="kActive">-</div>
      <div class="kpi-sub" id="kAuth">Auth OK: - / Accepted: -</div>
    </div>
    <div class="card">
      <div class="kpi-label">Трафик (Down / Up)</div>
      <div class="kpi-val" id="kDown">-</div>
      <div class="kpi-sub" id="kUp">Up: -</div>
    </div>
    <div class="card">
      <div class="kpi-label">Ошибки / Маскировка</div>
      <div class="kpi-val" id="kTimeouts">-</div>
      <div class="kpi-sub" id="kMasked">Masked probes: -</div>
    </div>
    <div class="card">
      <div class="kpi-label">L4 Desync (NFQUEUE)</div>
      <div class="kpi-val" id="kDesync">-</div>
      <div class="kpi-sub" id="kDecoys">Decoys: - • Segments: -</div>
    </div>
    <div class="card">
      <div class="kpi-label">Shadow TLS Домены</div>
      <div class="kpi-val mono" style="font-size:18px" id="kDomain">-</div>
      <div class="kpi-sub" id="kGeom">Flight: - • Reversed: -</div>
    </div>
  </div>

  <div class="section" id="usersSection" style="display:none">
    <h2><span>Пользователи (ключи)</span><span class="badge b-green" id="userCount">0</span></h2>
    <table>
      <thead>
        <tr>
          <th>Пользователь</th><th>Активные сокеты</th><th>Авторизаций (Auth OK)</th><th>Скачано (Down)</th><th>Отправлено (Up)</th><th>Последняя активность</th>
        </tr>
      </thead>
      <tbody id="userBody"></tbody>
    </table>
  </div>

  <div class="section">
    <h2>
      <span>Живые клиенты (порт 24444)</span>
      <span style="display:flex;align-items:center;gap:8px">
        <button id="groupBtn" onclick="toggleGroup()" style="padding:3px 9px;font-size:12px">Показать сокеты</button>
        <span class="badge b-blue" id="connCount">0</span>
      </span>
    </h2>
    <table>
      <thead id="connHead">
        <tr>
          <th>Статус / Сокеты</th><th>Клиент IP</th><th>Аптайм</th><th>Страна / Город</th><th>Провайдер (ISP)</th>
          <th>RTT / min</th><th>Отправлено / Получено</th><th>Ретрансмиты</th>
        </tr>
      </thead>
      <tbody id="connBody"><tr><td colspan="8" class="empty">Загрузка...</td></tr></tbody>
    </table>
  </div>

  <div class="section">
    <h2><span>Подсети /24 и адаптивные стратегии</span><span class="badge b-purple" id="subCount">0</span></h2>
    <table>
      <thead>
        <tr>
          <th>Подсеть /24</th><th>Статус / Аптайм</th><th>Страна / Город</th><th>Провайдер (ISP / Org)</th><th>Стратегия</th>
          <th>Хопы (тек / мин)</th><th>Успехи</th><th>Ошибки</th><th>Ротации</th><th>Последняя активность</th>
        </tr>
      </thead>
      <tbody id="subBody"><tr><td colspan="10" class="empty">Загрузка...</td></tr></tbody>
    </table>
  </div>

  <div class="section">
    <h2><span>Логи, ошибки и причины ротаций (последние 50 событий)</span></h2>
    <details class="legend">
      <summary>Шпаргалка: что означают коды ошибок?</summary>
      <ul>
        <li><code>faketls_hs_timeout</code> — клиент не завершил TLS-рукопожатие. Чаще всего сам Telegram открыл запасной сокет и передумал, либо ТСПУ порезал начало соединения (контроллер пробует другую стратегию).</li>
        <li><code>tcp_info_unacked_stall</code> — соединение открылось, но пакеты перестали подтверждаться (похоже на блокировку ТСПУ — автопилот меняет стратегию).</li>
        <li><code>post_hs_retransmit_stall</code> — много повторных отправок сразу после подключения (плохой мобильный сигнал или ТСПУ тормозит поток).</li>
        <li><code>obfuscated2_hs_timeout</code> — TLS прошёл, но не пришёл заголовок MTProto (обрыв у клиента или неверный клиент).</li>
        <li><code>client hmac mismatch</code> / <code>not a valid faketls client hello</code> — чужой трафик, сканер или неверный секрет; сервер молча отправил его на настоящий <b>ubuntu.com</b>.</li>
        <li><code>replayed client random</code> — активная replay-проба (например, ТСПУ/Ревизор); заблокирована и перенаправлена на <b>ubuntu.com</b>.</li>
        <li><code>client timestamp out of window</code> — сильно сбито время на телефоне/ПК клиента (разница &gt; 2 минут).</li>
      </ul>
    </details>
    <div id="reasonChips" class="chips"></div>
    <div id="logList" class="log-list"><div class="empty">Загрузка...</div></div>
  </div>
</main>

<script>
const params = new URLSearchParams(location.search);
const key = params.get("key") || "";
let auto = true;
let groupByIP = true;
let lastData = null;
let timer = null;

function toggleGroup() {
  groupByIP = !groupByIP;
  document.getElementById("groupBtn").textContent = groupByIP ? "Показать сокеты" : "Группировать по IP";
  if (lastData) render(lastData);
}

function fmtBytes(b) {
  if (!b || b < 0) return "0 B";
  const u = ["B","KB","MB","GB","TB"];
  let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return b.toFixed(i === 0 ? 0 : 1) + " " + u[i];
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}
function toggleAuto() {
  auto = !auto;
  document.getElementById("toggleBtn").textContent = auto ? "Пауза (5с)" : "Возобновить";
  if (auto) schedule(); else clearTimeout(timer);
}
function schedule() {
  clearTimeout(timer);
  if (auto) timer = setTimeout(loadData, 5000);
}

async function loadData() {
  try {
    const r = await fetch("/api/data?key=" + encodeURIComponent(key));
    if (!r.ok) throw new Error("HTTP " + r.status);
    const d = await r.json();
    render(d);
  } catch (e) {
    document.getElementById("statusBadge").textContent = "Ошибка: " + e.message;
    document.getElementById("statusBadge").className = "badge b-red";
  }
  schedule();
}

function render(d) {
  lastData = d;
  const svc = d.service || {};
  const st = d.stats || {};
  const l4 = (st.adaptive && st.adaptive.desync_l4) || {};
  const geom = st.shadow_geometry || {};

  document.getElementById("updatedAt").textContent = "Обновлено: " + (d.generated_at || "-");
  document.getElementById("statusDot").className = "dot" + (svc.active ? "" : " off");
  document.getElementById("statusBadge").textContent = svc.status || "unknown";
  document.getElementById("statusBadge").className = "badge " + (svc.active ? "b-green" : "b-red");

  document.getElementById("kUptime").textContent = svc.uptime || "-";
  document.getElementById("kRes").textContent = `PID ${svc.pid || "-"} • CPU ${svc.cpu_pct || 0}% • RAM ${svc.mem_mb || 0} MB`;

  document.getElementById("kActive").textContent = st.active_connections ?? 0;
  document.getElementById("kAuth").textContent = `Auth OK: ${st.total_auth_ok ?? 0} / Accepted: ${st.total_accepted ?? 0}`;

  document.getElementById("kDown").textContent = fmtBytes(st.bytes_down || 0);
  document.getElementById("kUp").textContent = "Up: " + fmtBytes(st.bytes_up || 0);

  const ctrl = (st.adaptive && st.adaptive.controller) || {};
  document.getElementById("kTimeouts").textContent = st.total_hs_timeouts ?? 0;
  document.getElementById("kMasked").textContent = `Masked: ${st.total_masked ?? 0} • Passthrough: ${st.total_passthrough ?? 0} • InDrop: ${ctrl.ignored_inbound_drop ?? 0}`;

  document.getElementById("kDesync").textContent = l4.server_hellos_desync ?? 0;
  document.getElementById("kDecoys").textContent = `Decoys: ${l4.decoys_injected ?? 0} (PAWS ${l4.paws_decoys ?? 0}, ACK ${l4.badack_decoys ?? 0}) • SeqOvl: ${l4.seqovl_hellos ?? 0}`;

  const domList = Array.isArray(st.tls_domains) && st.tls_domains.length ? st.tls_domains.join(", ") : (st.tls_domain || "-");
  document.getElementById("kDomain").textContent = domList;
  document.getElementById("kGeom").textContent = `Flight: ${geom.approx_flight_bytes || 0}B • RevExt: ${geom.reversed_extensions}`;

  // Per-user stats (v2)
  const usersObj = st.users || null;
  const uSec = document.getElementById("usersSection");
  if (usersObj && Object.keys(usersObj).length > 0) {
    uSec.style.display = "";
    const entries = Object.entries(usersObj).sort((a, b) => (b[1].active_connections || 0) - (a[1].active_connections || 0));
    document.getElementById("userCount").textContent = entries.length;
    document.getElementById("userBody").innerHTML = entries.map(([uname, u]) => {
      const act = u.active_connections || 0;
      const seen = (u.last_seen || "-").replace("T", " ").slice(0, 19);
      return `<tr>
        <td class="mono"><b>${esc(uname)}</b></td>
        <td><span class="badge ${act > 0 ? "b-green" : ""}">${act}</span></td>
        <td class="mono">${u.total_auth_ok || 0}</td>
        <td class="mono">${fmtBytes(u.bytes_down || 0)}</td>
        <td class="mono">${fmtBytes(u.bytes_up || 0)}</td>
        <td class="mono">${esc(seen)}</td>
      </tr>`;
    }).join("");
  } else {
    uSec.style.display = "none";
  }

  // Active connections (grouped by IP by default)
  const conns = d.connections || [];
  const ch = document.getElementById("connHead");
  const cb = document.getElementById("connBody");
  if (groupByIP) {
    ch.innerHTML = '<tr><th>Статус / Сокеты</th><th>Клиент IP</th><th>Аптайм</th><th>Страна / Город</th><th>Провайдер (ISP)</th><th>RTT / min</th><th>Отправлено / Получено</th><th>Ретрансмиты</th></tr>';
    const byIP = new Map();
    for (const c of conns) {
      let g = byIP.get(c.ip);
      if (!g) {
        g = {
          ip: c.ip, estab: 0, other: 0, maxUptimeSec: -1, uptime: "-",
          geo: c.geo || {}, bestRtt: Infinity, bestMinRtt: Infinity,
          sent: 0, recv: 0, retransTotal: 0
        };
        byIP.set(c.ip, g);
      }
      if (c.state === "ESTAB") g.estab++; else g.other++;
      if ((c.uptime_sec ?? 0) > g.maxUptimeSec) {
        g.maxUptimeSec = c.uptime_sec ?? 0;
        g.uptime = c.uptime || "-";
      }
      const rtt = parseFloat(c.rtt_ms);
      if (!isNaN(rtt) && rtt < g.bestRtt) g.bestRtt = rtt;
      const mrtt = parseFloat(c.minrtt_ms);
      if (!isNaN(mrtt) && mrtt < g.bestMinRtt) g.bestMinRtt = mrtt;
      g.sent += (c.bytes_sent || 0);
      g.recv += (c.bytes_recv || 0);
      const rtParts = String(c.retrans || "0/0").split("/");
      g.retransTotal += parseInt(rtParts[rtParts.length - 1] || "0", 10) || 0;
    }
    const clients = Array.from(byIP.values()).sort((a, b) => (b.estab > 0) - (a.estab > 0) || b.maxUptimeSec - a.maxUptimeSec);
    document.getElementById("connCount").textContent = `${clients.length} кл. (${conns.length} сок.)`;
    if (!clients.length) {
      cb.innerHTML = '<tr><td colspan="8" class="empty">Нет активных клиентов в данный момент</td></tr>';
    } else {
      cb.innerHTML = clients.map(cl => {
        const cls = cl.estab > 0 ? "b-green" : "b-amber";
        const sockLabel = cl.estab > 0
          ? `online • ${cl.estab} сок.${cl.other ? " (+" + cl.other + ")" : ""}`
          : `closing • ${cl.other} сок.`;
        const geo = cl.geo || {};
        const loc = `${esc(geo.country || "??")}${geo.city ? " • " + esc(geo.city) : ""}`;
        const isp = esc(geo.isp || geo.org || "-");
        const rttStr = isFinite(cl.bestRtt) ? cl.bestRtt.toFixed(1) : "-";
        const mrttStr = isFinite(cl.bestMinRtt) ? cl.bestMinRtt.toFixed(1) : "-";
        return `<tr>
          <td><span class="badge ${cls}">${esc(sockLabel)}</span></td>
          <td class="mono">${esc(cl.ip)}</td>
          <td class="mono">${esc(cl.uptime)}</td>
          <td>${loc}</td>
          <td>${isp}</td>
          <td class="mono">${rttStr} / ${mrttStr} ms</td>
          <td class="mono">${fmtBytes(cl.sent)} / ${fmtBytes(cl.recv)}</td>
          <td class="mono">${cl.retransTotal}</td>
        </tr>`;
      }).join("");
    }
  } else {
    ch.innerHTML = '<tr><th>Состояние</th><th>Клиент IP:Port</th><th>Аптайм</th><th>Страна / Город</th><th>Провайдер (ISP)</th><th>RTT / min</th><th>BBR BW</th><th>Отправлено / Получено</th><th>Ретрансмиты</th><th>MSS</th></tr>';
    document.getElementById("connCount").textContent = `${conns.length} сок.`;
    if (!conns.length) {
      cb.innerHTML = '<tr><td colspan="10" class="empty">Нет активных TCP-соединений в данный момент</td></tr>';
    } else {
      cb.innerHTML = conns.map(c => {
        const cls = c.state === "ESTAB" ? "b-green" : "b-amber";
        const g = c.geo || {};
        const loc = `${esc(g.country || "??")}${g.city ? " • " + esc(g.city) : ""}`;
        const isp = esc(g.isp || g.org || "-");
        return `<tr>
          <td><span class="badge ${cls}">${esc(c.state)}</span></td>
          <td class="mono">${esc(c.ip)}:${esc(c.port)}</td>
          <td class="mono">${esc(c.uptime || "-")}</td>
          <td>${loc}</td>
          <td>${isp}</td>
          <td class="mono">${esc(c.rtt_ms)} / ${esc(c.minrtt_ms)} ms</td>
          <td class="mono">${esc(c.bbr_bw)}</td>
          <td class="mono">${fmtBytes(c.bytes_sent)} / ${fmtBytes(c.bytes_recv)}</td>
          <td class="mono">${esc(c.retrans)}</td>
          <td class="mono">${esc(c.mss)}</td>
        </tr>`;
      }).join("");
    }
  }

  // Subnets
  const subs = d.subnets || [];
  document.getElementById("subCount").textContent = subs.length;
  const sb = document.getElementById("subBody");
  if (!subs.length) {
    sb.innerHTML = '<tr><td colspan="10" class="empty">Подсети ещё не зафиксированы</td></tr>';
  } else {
    sb.innerHTML = subs.map(s => {
      const g = s.geo || {};
      const loc = `${esc(g.country || "??")}${g.city ? " • " + esc(g.city) : ""}`;
      const isp = esc(g.isp || g.org || "-");
      const upd = (s.updated_at || "").replace("T", " ").slice(0, 19);
      const statusHtml = s.online
        ? `<span class="badge b-green mono">online (${s.active_sockets}) • ${esc(s.client_uptime)}</span>`
        : `<span class="badge" style="background:rgba(139,155,180,.14);color:#8b9bb4">offline</span>`;
      return `<tr>
        <td class="mono">${esc(s.subnet)}</td>
        <td>${statusHtml}</td>
        <td>${loc}</td>
        <td>${isp}</td>
        <td><span class="badge b-blue mono">${esc(s.current_strategy)}</span></td>
        <td class="mono">${s.estimated_hops} / ${s.min_estimated_hops || s.estimated_hops}</td>
        <td><span class="badge b-green">${s.total_successes}</span></td>
        <td><span class="badge ${s.total_failures > 0 ? "b-amber" : "b-green"}">${s.total_failures}</span></td>
        <td class="mono">${s.rotations}</td>
        <td class="mono">${esc(upd)}</td>
      </tr>`;
    }).join("");
  }

const REASON_RU = {
  "faketls_hs_timeout": { short: "таймаут TLS-рукопожатия", desc: "Клиент не завершил TLS-рукопожатие" },
  "client_hello_partial_drop": { short: "входящий срез ClientHello (волна ТСПУ)", desc: "Начало ClientHello пришло, но хвост порезан ТСПУ на входе (исходящая стратегия сохраняется без лишней ротации)" },
  "ccs_timeout": { short: "не дошёл ответ на ServerHello", desc: "Сервер отправил ServerHello, но клиент не подтвердил рукопожатие — автопилот меняет стратегию" },
  "hello_idle_timeout": { short: "пустой коннект (сканер)", desc: "Открыт TCP-сокет без отправки данных (игнорируется автопилотом)" },
  "client_early_eof": { short: "отмена запасного сокета", desc: "Клиент сам закрыл резервный сокет до начала TLS (игнорируется автопилотом)" },
  "tcp_info_unacked_stall": { short: "зависание пакетов (ТСПУ)", desc: "Пакеты перестали подтверждаться после подключения — автопилот сменил стратегию обхода" },
  "post_hs_retransmit_stall": { short: "потери/ретрансмиты", desc: "Много повторных отправок после рукопожатия (плохая связь или ТСПУ тормозит поток)" },
  "obfuscated2_hs_timeout": { short: "таймаут MTProto", desc: "TLS прошёл, но заголовок MTProto не пришёл (обрыв связи у клиента)" },
  "client hmac mismatch": { short: "неверный секрет", desc: "Кто-то подключился с неправильным секретом — отправлен на настоящий домен маскировки" },
  "not a valid faketls client hello": { short: "сканер / не Telegram", desc: "Обычный браузер или бот — прозрачно перенаправлен на настоящий домен маскировки" },
  "replayed client random": { short: "replay-атака", desc: "Повторная проба ТСПУ/сканера — отклонена и отправлена на домен маскировки" },
  "client timestamp out of window": { short: "сбито время", desc: "У клиента сильно сбиты часы на устройстве (> 2 мин)" }
};

function explainEvent(ev) {
  if (ev.reason && REASON_RU[ev.reason]) {
    return REASON_RU[ev.reason].desc;
  }
  const m = ev.msg || "";
  if (m.includes("SIGHUP reload OK")) return "Горячая перезагрузка конфига выполнена без остановки прокси";
  if (m.includes("restored") && m.includes("subnet profiles")) return "Восстановлены сохранённые профили стратегий /24 с диска";
  if (m.includes("listening on")) return "Прокси успешно запущен и слушает входящие подключения";
  if (m.includes("L4 NFQUEUE engine active")) return "Встроенный движок обхода DPI (NFQUEUE) активирован";
  if (m.includes("cloned TLS 1.3 geometry")) return "Скопирована реальная геометрия TLS 1.3 с домена маскировки";
  if (m.includes("MiddleProxy pool initialized")) return "Подключён официальный пул Telegram MiddleProxy";
  if (m.includes("ME DC") && m.includes("falling back")) return "Временный сбой MiddleProxy — трафик автоматически пущен напрямую в дата-центр Telegram";
  if (m.includes("Direct DC") && m.includes("failed")) return "Не удалось достучаться до дата-центра Telegram (временный сетевой сбой)";
  if (m.includes("shutting down")) return "Штатная остановка сервиса";
  return "";
}

  // Reason summary chips
  const rc = d.reason_counts || {};
  const chips = Object.entries(rc).map(([k,v]) => {
    const ru = REASON_RU[k];
    const label = ru ? `${k} (${ru.short}): ${v}` : `${k}: ${v}`;
    const tip = ru ? ru.desc : k;
    return `<span class="badge b-amber mono" title="${esc(tip)}">${esc(label)}</span>`;
  });
  document.getElementById("reasonChips").innerHTML = chips.length
    ? chips.join("")
    : '<span class="badge b-green">В последних 50 логах ошибок/ротаций нет</span>';

  // Logs
  const logs = d.logs || [];
  const ll = document.getElementById("logList");
  if (!logs.length) {
    ll.innerHTML = '<div class="empty">Логи пусты</div>';
  } else {
    ll.innerHTML = logs.map(ev => {
      const cls = ev.level === "warn" ? "log-warn" : ev.level === "error" ? "log-error" : ev.level === "mask" ? "log-mask" : ev.level === "ok" ? "log-ok" : "";
      const hint = explainEvent(ev);
      const hintHtml = hint ? `<div class="log-hint">↳ ${esc(hint)}</div>` : "";
      return `<div class="log-row"><div class="log-top"><span class="log-time">${esc(ev.time)}</span><span class="${cls}">${esc(ev.msg)}</span></div>${hintHtml}</div>`;
    }).join("");
  }
}

loadData();
</script>
</body>
</html>
"""


class DashHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return  # quiet

    def _authorized(self) -> bool:
        if not ACCESS_KEY:
            return True
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        return qs.get("key", [""])[0] == ACCESS_KEY

    def do_GET(self):
        if not self._authorized():
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"403 Forbidden")
            return

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/data":
            payload = get_cached_snapshot_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
            return

        if parsed.path in ("/", "/index.html"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    srv = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), DashHandler)
    print(f"[vial-mt-dash] listening on http://{LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    srv.serve_forever()
