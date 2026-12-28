#!/usr/bin/env python3
"""
Queen of Bounty — 真钱运营服务器
================================
  - /        玩家前台（登录、充值、提现、游戏）
  - /admin   运营后台（密码保护、订单审核、账号管理）
  - 支付通道：易支付 V1/V2、支付宝官方、微信支付官方、本地 Mock
  - 充值/提现：订单落库、回调验签、幂等入账、提现冻结与失败退款
  - 多账号余额、流水、统计与 HMAC 持久化登录态
  - 零第三方 Web 框架，Python 3 标准库 + cryptography（仅支付签名/解密需要）
"""
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import io
import threading
import time
import zipfile
from decimal import Decimal, ROUND_HALF_UP
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv():
    """极简 .env 加载器：KEY=VALUE，支持引号与 # 注释，不覆盖已有环境变量。"""
    path = os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                if key and key not in os.environ:
                    os.environ[key] = value.replace("\\n", "\n")
    except Exception:
        pass


_load_dotenv()

from payments import (
    PaymentError,
    get_provider,
    get_public_config,
    resolve_provider_name,
    to_money,
    money_str,
    env_float,
)

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
STATE_FILE = os.path.join(DATA_DIR, "gm_accounts_v2.json")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "888888")
PORT = int(os.environ.get("PORT", "8765"))
WELCOME_BONUS = max(0.0, env_float("WELCOME_BONUS", 5.0))

os.makedirs(DATA_DIR, exist_ok=True)

mimetypes.add_type("application/manifest+json", ".json")
mimetypes.add_type("video/mp4", ".mp4")
mimetypes.add_type("audio/mpeg", ".mp3")
mimetypes.add_type("application/javascript", ".js")

LOCK = threading.Lock()
TOKEN_TTL = 86400 * 14
SECRET_FILE = os.path.join(DATA_DIR, ".token_secret")

def _load_or_create_secret():
    if os.path.isfile(SECRET_FILE):
        try:
            s = open(SECRET_FILE, "r", encoding="utf-8").read().strip()
            if len(s) >= 32:
                return s.encode("utf-8")
        except Exception:
            pass
    s = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(s)
    return s.encode("utf-8")

TOKEN_SECRET = _load_or_create_secret()

def _sign_token(role, subject, ttl=TOKEN_TTL):
    exp = int(time.time()) + ttl
    payload = f"{role}|{subject}|{exp}"
    sig = hmac.new(TOKEN_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{role}.{subject}.{exp}.{sig}"

def _verify_token(tok, expected_role):
    if not tok or tok.count(".") < 3:
        return None
    try:
        role, rest = tok.split(".", 1)
        if role != expected_role:
            return None
        subject, exp_s, sig = rest.rsplit(".", 2)
        exp = int(exp_s)
        if exp < time.time():
            return None
        expected = hmac.new(TOKEN_SECRET, f"{role}|{subject}|{exp}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        return subject
    except Exception:
        return None

DEFAULT_CFG = {
    "rtpMode": "dynamic",
    "baseWinRate": 40,
    "honeymoonPct": 75,
    "rescueFloor": 20,
    "maxRescues": 2,
    "neverZero": False,
    "suppressWin": 86,
    "suppressFs": 94,
    "miracle": 6,
    "maxBet": 500,
    "allowBuyFs": True,
    "nextSpinCmd": None,
}

def _roll_luck_tier():
    # Realistic survivorship-bias distribution:
    # 0.1% (1/1000) steady_profit | 0.9% (combined 1/100) lucky_profit | 99.0% normal (2x-cap dynamic mode)
    r = secrets.randbelow(1000)
    if r == 0:
        return "steady_profit"
    if r < 10:
        return "lucky_profit"
    return "normal"

def _default_wave_state(cost=WELCOME_BONUS, luck_tier=None):
    c = round(max(0.0, float(cost or 0.0)), 2)
    tier = luck_tier if luck_tier in ("normal", "lucky_profit", "steady_profit") else _roll_luck_tier()
    lbl_map = {
        "steady_profit": "千分之一天命号 (稳盈)",
        "lucky_profit": "百分之一爆发号 (真盈)",
        "normal": "蜜月甜头 (40% · 封顶2×)",
    }
    return {
        "luckTier": tier,
        "phase": "honeymoon",
        "costBasis": c,
        "peakBal": c,
        "ratchetCap": round(c * 1.95, 2),
        "honeymoonTarget": round(c * 1.55, 2),
        "honeymoonDone": False,
        "noProfitStreak": 0,
        "honeymoonSpins": 0,
        "drainSpins": 0,
        "bounceCD": 5,
        "sniperSpins": 0,
        "switchBoostSpins": 0,
        "rescueCount": 0,
        "ldwCount": 0,
        "rescueTarget": 0.0,
        "driftTrigger": 19.5,
        "avgStake": 0.0,
        "liveWinRate": 40,
        "liveBigRate": 14,
        "lastLabel": lbl_map[tier],
    }

def _hash_pw(pw, salt=None):
    if not salt:
        salt = secrets.token_hex(8)
    h = hashlib.sha256((salt + ":" + pw).encode("utf-8")).hexdigest()
    return f"{salt}${h}"

def _verify_pw(pw, stored):
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.sha256((salt + ":" + pw).encode("utf-8")).hexdigest()
    return hmac.compare_digest(check, digest)

def _new_user_record(username, pw_hash, global_cfg):
    now_ms = int(time.time() * 1000)
    return {
        "username": username,
        "pwHash": pw_hash,
        "createdAt": now_ms,
        "lastSeenTs": now_ms,
        "balance": WELCOME_BONUS,
        "currentBetVal": 0.0,
        "customBet": None,
        "betSizeIdx": 0,
        "betMultIdx": 0,
        "currentMachineId": 7,
        "stats": {"spins": 0, "totalBet": 0.0, "totalWin": 0.0, "maxMult": 1},
        "historyLog": [],
        "pnlSeries": [0],
        "jackpots": {"mini": 188.0, "major": 1280.0, "grand": 18888.0},
        "cfg": json.loads(json.dumps(global_cfg)),
        "waveState": _default_wave_state(WELCOME_BONUS),
        "cmdQueue": [],
        "ackedCmdIds": [],
    }

def _load_db():
    if os.path.isfile(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            gcfg = {**DEFAULT_CFG, **(raw.get("globalCfg") or {})}
            users = raw.get("users") if isinstance(raw.get("users"), dict) else {}
            for u in users.values():
                u["cfg"] = {**DEFAULT_CFG, **(u.get("cfg") or {})}
                if not isinstance(u.get("waveState"), dict):
                    u["waveState"] = _default_wave_state(max(WELCOME_BONUS, u.get("balance", WELCOME_BONUS)))
                else:
                    u["waveState"] = {**_default_wave_state(u["waveState"].get("costBasis", WELCOME_BONUS)), **u["waveState"]}
            db = {
                "globalCfg": gcfg,
                "users": users,
                "broadcasts": raw.get("broadcasts") if isinstance(raw.get("broadcasts"), list) else [],
                "orders": raw.get("orders") if isinstance(raw.get("orders"), dict) else {},
                "withdrawals": raw.get("withdrawals") if isinstance(raw.get("withdrawals"), dict) else {},
                "ledger": raw.get("ledger") if isinstance(raw.get("ledger"), list) else [],
            }
            return db
        except Exception:
            pass
    return {
        "globalCfg": json.loads(json.dumps(DEFAULT_CFG)),
        "users": {},
        "broadcasts": [],
        "orders": {},
        "withdrawals": {},
        "ledger": [],
    }

DB = _load_db()

def _save_db_locked():
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(DB, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)

def _check_admin_token(headers, qs=None):
    tok = headers.get("X-Admin-Token", "").strip()
    if not tok and qs:
        tok = (qs.get("token") or [""])[0].strip()
    return _verify_token(tok, "adm") == "admin"

def _get_player_from_token(headers):
    tok = headers.get("X-Player-Token", "").strip()
    uname = _verify_token(tok, "usr")
    if not uname:
        return None
    return DB["users"].get(uname)

def _total_deposit_for_user_locked(username):
    """累计已支付充值金额（只统计真实充值订单，不含注册赠送/后台调账）。"""
    total = Decimal("0")
    for order in DB.get("orders", {}).values():
        if order.get("username") == username and order.get("status") == "paid":
            try:
                total += to_money(order.get("amount"))
            except PaymentError:
                continue
    return float(total)


def _public_user_snapshot(u):
    acked = set(u.get("ackedCmdIds", []))
    pending = [c for c in u.get("cmdQueue", []) if c["id"] not in acked]
    return {
        "username": u["username"],
        "balance": u["balance"],
        "totalDeposit": _total_deposit_for_user_locked(u["username"]),
        "currentBetVal": u.get("currentBetVal", 0.0),
        "customBet": u.get("customBet"),
        "betSizeIdx": u.get("betSizeIdx", 0),
        "betMultIdx": u.get("betMultIdx", 0),
        "currentMachineId": u.get("currentMachineId", 7),
        "stats": u.get("stats", {"spins": 0, "totalBet": 0.0, "totalWin": 0.0, "maxMult": 1}),
        "historyLog": u.get("historyLog", [])[:30],
        "pnlSeries": u.get("pnlSeries", [0])[-40:],
        "jackpots": u.get("jackpots", {"mini": 188.0, "major": 1280.0, "grand": 18888.0}),
        "cfg": {**DEFAULT_CFG, **(u.get("cfg") or {})},
        "waveState": {**_default_wave_state(), **(u.get("waveState") or {})},
        "pendingCmds": pending,
    }


# ---------------------------------------------------------------------------
# 支付/提现公共辅助（调用方需持有 LOCK 的会以 _locked 结尾）
# ---------------------------------------------------------------------------

RATE_LOCK = threading.Lock()
RATE_BUCKETS = {}


def _rate_allow(key, limit, window_sec):
    now = time.time()
    with RATE_LOCK:
        bucket = RATE_BUCKETS.get(key)
        if not bucket or bucket[1] <= now:
            RATE_BUCKETS[key] = [1, now + window_sec]
            return True
        if bucket[0] >= limit:
            return False
        bucket[0] += 1
        if len(RATE_BUCKETS) > 4000:
            cutoff = now
            for k in [k for k, v in RATE_BUCKETS.items() if v[1] <= cutoff]:
                RATE_BUCKETS.pop(k, None)
        return True


def _mock_enabled():
    return any(os.environ.get(name, "").strip().lower() == "mock"
               for name in ("PAY_PROVIDER", "ALIPAY_PROVIDER", "WECHAT_PROVIDER"))


def _money_f(value):
    try:
        return float(to_money(value))
    except PaymentError:
        return 0.0


def _now_ms():
    return int(time.time() * 1000)


def _new_payment_id(prefix):
    return f"{prefix}{time.strftime('%y%m%d%H%M%S', time.localtime())}{secrets.token_hex(4).upper()}"


def _mask_account(account):
    text = str(account or "")
    if len(text) <= 4:
        return text[:1] + "***"
    return text[:2] + "***" + text[-2:]


def _day_start_ms():
    lt = time.localtime()
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)) * 1000)


def _append_ledger_locked(kind, username, amount, balance_after, ref, note=""):
    DB.setdefault("ledger", []).append({
        "ts": _now_ms(),
        "type": kind,
        "username": username,
        "amount": round(float(amount), 2),
        "balanceAfter": round(float(balance_after), 2),
        "ref": ref,
        "note": note,
    })
    DB["ledger"] = DB["ledger"][-3000:]


def _public_order(order, include_payment=False):
    out = {
        "id": order.get("id"),
        "amount": order.get("amount"),
        "channel": order.get("channel"),
        "provider": order.get("provider"),
        "status": order.get("status"),
        "createdAt": order.get("createdAt"),
        "paidAt": order.get("paidAt", 0),
        "expiresAt": int(order.get("createdAt", 0)) + int(env_float("PAY_ORDER_TTL_MIN", 30.0) * 60 * 1000),
    }
    if include_payment:
        out.update({
            "payUrl": order.get("payUrl", ""),
            "qrData": order.get("qrData", ""),
            "qrImage": order.get("qrImage", ""),
            "mode": order.get("mode", "qrcode"),
            "tradeNo": order.get("tradeNo", ""),
            "error": order.get("error", ""),
        })
    return out


def _public_withdrawal(w, admin=False):
    out = {
        "id": w.get("id"),
        "amount": w.get("amount"),
        "fee": w.get("fee", 0.0),
        "netAmount": w.get("netAmount", w.get("amount")),
        "channel": w.get("channel"),
        "provider": w.get("provider"),
        "status": w.get("status"),
        "createdAt": w.get("createdAt"),
        "processedAt": w.get("processedAt", 0),
        "transferNo": w.get("transferNo", ""),
        "error": w.get("error", ""),
        "account": w.get("account", "") if admin else _mask_account(w.get("account", "")),
    }
    if admin:
        out.update({"username": w.get("username"), "realName": w.get("realName", ""), "updatedAt": w.get("updatedAt", 0)})
    return out


def _expire_orders_locked():
    ttl_ms = int(env_float("PAY_ORDER_TTL_MIN", 30.0) * 60 * 1000)
    now = _now_ms()
    changed = False
    for order in DB.get("orders", {}).values():
        if order.get("status") == "pending" and now - int(order.get("createdAt", now)) > ttl_ms:
            order["status"] = "expired"
            order["updatedAt"] = now
            changed = True
    if changed:
        _save_db_locked()


def _credit_deposit_locked(order, trade_no="", source="notify", raw=None):
    """幂等入账。已支付订单不会重复入账；通道确认到账的订单即使已过期/关闭也补入账。"""
    if not order:
        return False
    if order.get("status") == "paid":
        return False
    user = DB["users"].get(order.get("username"))
    if not user:
        order["status"] = "orphan"
        order["updatedAt"] = _now_ms()
        _save_db_locked()
        return False
    amount = _money_f(order.get("amount"))
    user["balance"] = _money_f(float(user.get("balance", 0.0)) + amount)
    ws = {**_default_wave_state(0.0), **(user.get("waveState") or {})}
    ws["costBasis"] = _money_f(float(ws.get("costBasis", 0.0)) + amount)
    ws["peakBal"] = max(_money_f(ws.get("peakBal", 0.0)), user["balance"])
    ws["phase"] = "honeymoon"
    ws["honeymoonSpins"] = 0
    ws["noProfitStreak"] = 0
    ws["lastLabel"] = "充值到账"
    user["waveState"] = ws
    user["lastSeenTs"] = _now_ms()

    order["status"] = "paid"
    order["paidAt"] = _now_ms()
    order["updatedAt"] = order["paidAt"]
    order["tradeNo"] = trade_no or order.get("tradeNo", "")
    order["paidSource"] = source
    if raw is not None:
        order["notifyRaw"] = raw
    _append_ledger_locked("deposit", order["username"], amount, user["balance"], order["id"],
                          f"{order.get('channel')} / {order.get('provider')}")
    _save_db_locked()
    return True


def _refund_withdrawal_locked(w, fail_status="failed", reason=""):
    """把已冻结的提现金额退回余额。对终态幂等，重复调用不会重复退款。"""
    if w.get("status") in ("paid", "rejected", "failed"):
        return False
    user = DB["users"].get(w.get("username"))
    amount = _money_f(w.get("amount"))
    if user:
        user["balance"] = _money_f(float(user.get("balance", 0.0)) + amount)
        _append_ledger_locked("withdraw_refund", w["username"], amount, user["balance"], w["id"], reason)
    w["status"] = fail_status
    w["error"] = reason
    w["processedAt"] = _now_ms()
    w["updatedAt"] = w["processedAt"]
    return True


def _apply_withdrawal_result_locked(w, result, source="provider"):
    """把通道返回的提现状态写回数据库；失败/拒绝会退款。"""
    if not w:
        return w
    status = str((result or {}).get("status") or "processing")
    if w.get("status") in ("paid", "rejected", "failed"):
        return w
    now = _now_ms()
    if status == "paid":
        w["status"] = "paid"
        w["transferNo"] = str(result.get("transferNo") or w.get("transferNo") or "")
        w["processedAt"] = now
        w["updatedAt"] = now
        w["error"] = ""
    elif status == "failed":
        _refund_withdrawal_locked(w, "failed", str(result.get("error") or "支付通道打款失败"))
    elif status in ("pending", "unsupported"):
        w["status"] = "pending"
        w["updatedAt"] = now
        if result.get("error"):
            w["error"] = str(result.get("error"))
    else:
        w["status"] = "processing"
        w["transferNo"] = str(result.get("transferNo") or w.get("transferNo") or "")
        w["updatedAt"] = now
        if result.get("error"):
            w["error"] = str(result.get("error"))
    w["lastResultSource"] = source
    w["lastResultRaw"] = result.get("raw") if isinstance(result.get("raw"), (dict, list)) else None
    _save_db_locked()
    return w


def _payments_overview_locked():
    _expire_orders_locked()
    orders = sorted(DB.get("orders", {}).values(), key=lambda o: o.get("createdAt", 0), reverse=True)
    withdrawals = sorted(DB.get("withdrawals", {}).values(), key=lambda w: w.get("createdAt", 0), reverse=True)
    paid_orders = [o for o in orders if o.get("status") == "paid"]
    paid_wds = [w for w in withdrawals if w.get("status") == "paid"]
    day_start = _day_start_ms()
    stats = {
        "totalDeposit": round(sum(float(o.get("amount", 0)) for o in paid_orders), 2),
        "totalWithdraw": round(sum(float(w.get("amount", 0)) for w in paid_wds), 2),
        "todayDeposit": round(sum(float(o.get("amount", 0)) for o in paid_orders if int(o.get("paidAt", 0)) >= day_start), 2),
        "todayWithdraw": round(sum(float(w.get("amount", 0)) for w in paid_wds if int(w.get("processedAt", 0)) >= day_start), 2),
        "pendingDeposits": sum(1 for o in orders if o.get("status") == "pending"),
        "pendingWithdrawals": sum(1 for w in withdrawals if w.get("status") == "pending"),
        "processingWithdrawals": sum(1 for w in withdrawals if w.get("status") == "processing"),
    }
    return {
        "ok": True,
        "stats": stats,
        "deposits": [{
            **_public_order(o, include_payment=True),
            "username": o.get("username"),
            "paidSource": o.get("paidSource", ""),
            "error": o.get("error", ""),
        } for o in orders[:150]],
        "withdrawals": [_public_withdrawal(w, admin=True) for w in withdrawals[:150]],
        "config": get_public_config(),
        "ts": _now_ms(),
    }


ALLOWED_STATIC_PREFIXES = (
    "assets/bounty-ai/",
    "manifest-bounty.json",
    "queen-of-bounty-pro.html",
    "queen-of-bounty-admin.html",
)

class BountyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, code, text, content_type="text/plain; charset=utf-8"):
        body = text.encode("utf-8") if isinstance(text, str) else text
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        try:
            ln = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            ln = 0
        if ln <= 0 or ln > 1024 * 1024:
            return b""
        return self.rfile.read(ln)

    def _read_json(self, raw=None):
        raw = self._read_body() if raw is None else raw
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _public_base_url(self):
        configured = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
        if configured:
            return configured
        proto = (self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() or "http")
        host = (self.headers.get("X-Forwarded-Host", "").split(",")[0].strip()
                or self.headers.get("Host", "").strip()
                or f"localhost:{PORT}")
        return f"{proto}://{host}"

    def _client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _serve_file(self, rel_path, head_only=False):
        rel = rel_path.lstrip("/")
        if ".." in rel.split("/") or not any(rel == p or rel.startswith(p) for p in ALLOWED_STATIC_PREFIXES):
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        full = os.path.realpath(os.path.join(BASE_DIR, rel))
        if not full.startswith(os.path.realpath(BASE_DIR)) or not os.path.isfile(full):
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        size = os.path.getsize(full)
        ctype, _ = mimetypes.guess_type(full)
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/"):
            ctype += "; charset=utf-8"

        range_hdr = self.headers.get("Range")
        start, end = 0, size - 1
        status = HTTPStatus.OK

        if range_hdr and size > 0:
            m = re.match(r"bytes=(\d*)-(\d*)", range_hdr.strip())
            if m:
                s_str, e_str = m.group(1), m.group(2)
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else size - 1
                elif e_str:
                    suffix = int(e_str)
                    start = max(0, size - suffix)
                    end = size - 1
                if start >= size or start > end:
                    self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                end = min(end, size - 1)
                status = HTTPStatus.PARTIAL_CONTENT

        length = end - start + 1
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if status == HTTPStatus.PARTIAL_CONTENT:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        if rel.endswith(".html"):
            self.send_header("Cache-Control", "no-cache")
        else:
            self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()

        if head_only:
            return
        with open(full, "rb") as f:
            f.seek(start)
            rem = length
            while rem > 0:
                chunk = f.read(min(65536, rem))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except BrokenPipeError:
                    break
                rem -= len(chunk)

    # ------------------------------------------------------------------
    # 支付回调 / 模拟收银台
    # ------------------------------------------------------------------
    def _process_pay_notify(self, provider_name, headers, form, raw_body):
        if provider_name not in ("epay", "alipay", "wechat", "mock"):
            return False, "unknown provider"
        if provider_name == "mock" and not _mock_enabled():
            return False, "mock disabled"
        try:
            provider = get_provider(provider_name)
            result = provider.verify_notify(headers, form, raw_body)
        except PaymentError as exc:
            return False, exc.message
        out_trade_no = str(result.get("outTradeNo") or "").strip()
        if not out_trade_no:
            return False, "missing out_trade_no"
        with LOCK:
            order = DB.get("orders", {}).get(out_trade_no)
            if not order:
                return False, "order not found"
            if order.get("provider") != provider_name:
                return False, "provider mismatch"
            if not result.get("paid"):
                return True, "ignored non-paid notify"
            try:
                notified_amount = to_money(result.get("amount"))
            except PaymentError:
                order["error"] = "回调金额格式错误"
                order["updatedAt"] = _now_ms()
                _save_db_locked()
                return False, "bad amount"
            if notified_amount != to_money(order.get("amount")):
                order["error"] = f"回调金额不一致：{notified_amount}"
                order["updatedAt"] = _now_ms()
                _save_db_locked()
                return False, "amount mismatch"
            _credit_deposit_locked(order, str(result.get("tradeNo") or ""), "notify", result.get("raw"))
        return True, "ok"

    def _send_notify_ack(self, provider_name, ok, msg=""):
        if provider_name == "wechat":
            if ok:
                self._send_json(200, {"code": "SUCCESS", "message": "成功"})
            else:
                self._send_json(400, {"code": "FAIL", "message": msg[:200]})
        else:
            self._send_text(200 if ok else 400, "success" if ok else "fail")

    def _serve_mock_checkout(self, order_id):
        if not _mock_enabled():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        with LOCK:
            order = DB.get("orders", {}).get(order_id)
            snapshot = dict(order) if order else None
        if not snapshot or snapshot.get("provider") != "mock":
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        oid = json.dumps(str(snapshot["id"]))
        amount = money_str(snapshot["amount"])
        status = snapshot.get("status")
        html = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>模拟支付收银台</title><style>
body{{margin:0;background:#150e1f;color:#fff4d4;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh}}
.box{{width:min(92vw,380px);background:#21162f;border:1.5px solid #d9a441;border-radius:16px;padding:24px;text-align:center}}
h1{{font-size:20px;margin:0 0 10px}}.amt{{font-size:38px;font-weight:900;margin:14px 0;color:#ffd84d}}
button{{width:100%;padding:13px;border:0;border-radius:10px;background:#e5a321;color:#2a0e00;font-size:16px;font-weight:900;cursor:pointer;margin-top:8px}}
.st{{font-size:13px;color:#bda9d6;margin-top:12px}}
</style></head><body><div class="box"><h1>模拟支付收银台</h1>
<div class="st">订单号：{snapshot['id']}</div><div class="amt">¥{amount}</div>
<div class="st">此页面仅在测试通道开启时出现，用于本地联调。</div>
<button id="payBtn" {'disabled' if status == 'paid' else ''}>{'已完成支付' if status == 'paid' else '确认模拟支付'}</button>
<div class="st" id="msg"></div></div>
<script>
document.getElementById("payBtn").onclick = async () => {{
  const btn = document.getElementById("payBtn"); btn.disabled = true; btn.textContent = "处理中...";
  try {{
    const r = await fetch("/api/pay/notify/mock", {{
      method: "POST", headers: {{"Content-Type": "application/x-www-form-urlencoded"}},
      body: "out_trade_no=" + encodeURIComponent({oid}) + "&money={amount}"
    }});
    const ok = r.ok;
    document.getElementById("msg").textContent = ok ? "支付成功，可以返回游戏页面查看余额。" : "支付失败，请返回重试。";
    btn.textContent = ok ? "支付成功" : "支付失败";
  }} catch (e) {{
    document.getElementById("msg").textContent = "网络错误，请返回重试。";
    btn.disabled = false; btn.textContent = "确认模拟支付";
  }}
}};
</script></body></html>"""
        self._send_text(200, html, "text/html; charset=utf-8")

    def do_HEAD(self):
        path = urlparse(self.path).path
        if path in ("/", "/play", "/index.html"):
            self._serve_file("queen-of-bounty-pro.html", head_only=True)
        elif path in ("/admin", "/admin/"):
            self._serve_file("queen-of-bounty-admin.html", head_only=True)
        else:
            self._serve_file(path, head_only=True)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            pay_cfg = get_public_config()
            self._send_json(200, {
                "ok": True,
                "users": len(DB["users"]),
                "payments": {"enabled": pay_cfg.get("enabled"), "mode": pay_cfg.get("mode")},
                "ts": int(time.time() * 1000),
            })
            return

        if path == "/api/pay/config":
            self._send_json(200, get_public_config())
            return

        if path.startswith("/api/pay/notify/"):
            provider_name = path.rsplit("/", 1)[-1].strip().lower()
            form = {k: v[0] for k, v in qs.items()}
            ok, msg = self._process_pay_notify(provider_name, self.headers, form, b"")
            self._send_notify_ack(provider_name, ok, msg)
            return

        if path == "/api/pay/mock/checkout":
            self._serve_mock_checkout((qs.get("order_id") or [""])[0].strip())
            return

        if path.startswith("/api/pay/order/"):
            order_id = path.rsplit("/", 1)[-1].strip()
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"ok": False, "error": "login_required"})
                    return
                _expire_orders_locked()
                order = DB.get("orders", {}).get(order_id)
                if not order or order.get("username") != u["username"]:
                    self._send_json(404, {"ok": False, "error": "order_not_found"})
                    return
                if order.get("status") == "pending" and _now_ms() - int(order.get("lastQueryAt", 0)) >= 4000:
                    order["lastQueryAt"] = _now_ms()
                    query_snapshot = dict(order)
                    provider_name = order.get("provider", "")
                else:
                    query_snapshot = None
                    provider_name = ""
            if query_snapshot:
                try:
                    q_status = get_provider(provider_name).query_deposit(query_snapshot)
                except PaymentError:
                    q_status = "pending"
                if q_status == "paid":
                    with LOCK:
                        _credit_deposit_locked(DB["orders"].get(order_id), query_snapshot.get("tradeNo", ""), "query", {"query": "paid"})
                elif q_status == "failed":
                    with LOCK:
                        o = DB["orders"].get(order_id)
                        if o and o.get("status") == "pending":
                            o["status"] = "failed"
                            o["error"] = "支付通道订单已关闭"
                            o["updatedAt"] = _now_ms()
                            _save_db_locked()
            with LOCK:
                u = _get_player_from_token(self.headers)
                order = DB.get("orders", {}).get(order_id)
                if not u or not order:
                    self._send_json(404, {"ok": False, "error": "order_not_found"})
                    return
                resp = {
                    "ok": True,
                    "order": _public_order(order, include_payment=True),
                    "paid": order.get("status") == "paid",
                    "balance": u.get("balance", 0.0),
                    "totalDeposit": _total_deposit_for_user_locked(u["username"]),
                    "withdrawMinDeposit": env_float("WITHDRAW_MIN_DEPOSIT", 10.0),
                }
            self._send_json(200, resp)
            return

        if path == "/api/pay/history":
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"ok": False, "error": "login_required"})
                    return
                _expire_orders_locked()
                orders = sorted(
                    [o for o in DB.get("orders", {}).values() if o.get("username") == u["username"]],
                    key=lambda o: o.get("createdAt", 0), reverse=True
                )[:30]
                withdrawals = sorted(
                    [w for w in DB.get("withdrawals", {}).values() if w.get("username") == u["username"]],
                    key=lambda w: w.get("createdAt", 0), reverse=True
                )[:30]
                resp = {
                    "ok": True,
                    "balance": u.get("balance", 0.0),
                    "totalDeposit": _total_deposit_for_user_locked(u["username"]),
                    "withdrawMinDeposit": env_float("WITHDRAW_MIN_DEPOSIT", 10.0),
                    "deposits": [_public_order(o, include_payment=False) for o in orders],
                    "withdrawals": [_public_withdrawal(w, admin=False) for w in withdrawals],
                }
            self._send_json(200, resp)
            return

        if path == "/api/public/state":
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"error": "login_required"})
                    return
                u["lastSeenTs"] = int(time.time() * 1000)
                snap = _public_user_snapshot(u)
                resp = {
                    "ok": True,
                    "username": snap["username"],
                    "serverBalance": snap["balance"],
                    "totalDeposit": snap["totalDeposit"],
                    "withdrawMinDeposit": env_float("WITHDRAW_MIN_DEPOSIT", 10.0),
                    "cfg": snap["cfg"],
                    "waveState": snap["waveState"],
                    "pendingCmds": snap["pendingCmds"],
                    "ts": int(time.time() * 1000),
                }
            self._send_json(200, resp)
            return

        if path == "/api/admin/download":
            if not _check_admin_token(self.headers, qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            kind = (qs.get("type") or ["full"])[0].strip()
            if kind == "data":
                with LOCK:
                    _save_db_locked()
                    with open(STATE_FILE, "rb") as f:
                        body = f.read()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="gm_accounts_v2.json"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            fname = "queen-of-bounty-source-only.zip" if kind == "source" else "queen-of-bounty-full-package.zip"
            try:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                    for root, dirs, files in os.walk(BASE_DIR):
                        dirs[:] = [d for d in dirs if d not in ("data", "__pycache__", ".git", "keys")]
                        for name in files:
                            full_path = os.path.join(root, name)
                            rel = os.path.relpath(full_path, BASE_DIR).replace(os.sep, "/")
                            if rel.startswith(("data/", "__pycache__/")):
                                continue
                            if name in (".env", ".token_secret") or name.endswith((".pyc", ".zip", ".tar.gz")):
                                continue
                            if name.endswith((".pem", ".key", ".p12", ".pfx", ".crt")) or name.startswith(".env.") and name != ".env.example":
                                continue
                            if kind == "source" and (rel.startswith("assets/") or name.endswith((".mp4", ".mp3", ".jpg", ".jpeg", ".png", ".webp"))):
                                continue
                            zf.write(full_path, "queen-of-bounty/" + rel)
                payload = buf.getvalue()
            except Exception as exc:
                self._send_json(500, {"error": "archive_build_failed", "detail": str(exc)})
                return
            size = len(payload)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(payload)
            except BrokenPipeError:
                pass
            return

        if path == "/api/admin/payments":
            if not _check_admin_token(self.headers):
                self._send_json(401, {"error": "unauthorized"})
                return
            with LOCK:
                resp = _payments_overview_locked()
            self._send_json(200, resp)
            return

        if path == "/api/admin/state":
            if not _check_admin_token(self.headers):
                self._send_json(401, {"error": "unauthorized"})
                return
            req_user = (qs.get("user") or [""])[0].strip()
            with LOCK:
                now_ms = int(time.time() * 1000)
                accounts = []
                for uname, u in sorted(DB["users"].items(), key=lambda kv: kv[1].get("lastSeenTs", 0), reverse=True):
                    st = u.get("stats", {})
                    tb = st.get("totalBet", 0.0)
                    tw = st.get("totalWin", 0.0)
                    accounts.append({
                        "username": uname,
                        "online": (now_ms - u.get("lastSeenTs", 0)) < 5000,
                        "balance": u.get("balance", 0.0),
                        "totalDeposit": _total_deposit_for_user_locked(uname),
                        "currentBetVal": u.get("currentBetVal", 0.0),
                        "currentMachineId": u.get("currentMachineId", 7),
                        "spins": st.get("spins", 0),
                        "totalBet": tb,
                        "totalWin": tw,
                    "rtp": round(tw / tb * 100, 1) if tb > 0 else 0.0,
                    "rtpMode": u.get("cfg", {}).get("rtpMode", "dynamic"),
                    "waveState": {**_default_wave_state(), **(u.get("waveState") or {})},
                    "nextSpinCmd": u.get("cfg", {}).get("nextSpinCmd"),
                    "createdAt": u.get("createdAt", 0),
                })
                sel = None
                if req_user and req_user in DB["users"]:
                    sel = DB["users"][req_user]
                elif accounts:
                    sel = DB["users"][accounts[0]["username"]]

                selected_detail = None
                if sel:
                    selected_detail = {
                        "username": sel["username"],
                        "online": (now_ms - sel.get("lastSeenTs", 0)) < 5000,
                        "balance": sel.get("balance", 0.0),
                        "totalDeposit": _total_deposit_for_user_locked(sel["username"]),
                        "currentBetVal": sel.get("currentBetVal", 0.0),
                        "currentMachineId": sel.get("currentMachineId", 7),
                        "stats": sel.get("stats", {}),
                        "historyLog": sel.get("historyLog", [])[:30],
                        "cfg": {**DEFAULT_CFG, **(sel.get("cfg") or {})},
                        "waveState": {**_default_wave_state(), **(sel.get("waveState") or {})},
                    }
                resp = {
                    "accounts": accounts,
                    "selected": selected_detail,
                    "globalCfg": DB["globalCfg"],
                    "ts": now_ms,
                }
            self._send_json(200, resp)
            return

        if path in ("/", "/play", "/index.html"):
            self._serve_file("queen-of-bounty-pro.html")
        elif path in ("/admin", "/admin/"):
            self._serve_file("queen-of-bounty-admin.html")
        else:
            self._serve_file(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        raw_body = self._read_body()
        data = self._read_json(raw_body)

        # 支付异步通知（易支付/支付宝为表单，微信为 JSON）
        if path.startswith("/api/pay/notify/"):
            provider_name = path.rsplit("/", 1)[-1].strip().lower()
            content_type = self.headers.get("Content-Type", "")
            if provider_name == "wechat" or "application/json" in content_type.lower():
                form = {}
            else:
                parsed_form = parse_qs(raw_body.decode("utf-8", "replace"), keep_blank_values=True)
                form = {k: v[0] for k, v in parsed_form.items()}
            ok, msg = self._process_pay_notify(provider_name, self.headers, form, raw_body)
            self._send_notify_ack(provider_name, ok, msg)
            return

        # 创建充值订单
        if path == "/api/pay/deposit":
            if not _rate_allow(f"deposit:{self._client_ip()}", 30, 60):
                self._send_json(429, {"ok": False, "error": "操作过于频繁，请稍后再试"})
                return
            channel = str(data.get("channel") or "").strip().lower()
            if channel not in ("alipay", "wechat"):
                self._send_json(400, {"ok": False, "error": "请选择支付宝或微信支付"})
                return
            try:
                amount = to_money(data.get("amount"))
            except PaymentError as exc:
                self._send_json(400, {"ok": False, "error": exc.message})
                return
            cfg = get_public_config()["channels"].get(channel, {})
            dep_cfg = cfg.get("deposit", {})
            if not dep_cfg.get("enabled"):
                self._send_json(503, {"ok": False, "error": "该支付通道尚未配置，请联系管理员"})
                return
            if amount < to_money(dep_cfg.get("min", 10)) or amount > to_money(dep_cfg.get("max", 50000)) or amount <= 0:
                self._send_json(400, {"ok": False, "error": f"充值金额需在 ¥{dep_cfg.get('min')} ~ ¥{dep_cfg.get('max')} 之间"})
                return
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"ok": False, "error": "login_required"})
                    return
                provider_name = resolve_provider_name(channel)
                order_id = _new_payment_id("D")
                now = _now_ms()
                order = {
                    "id": order_id,
                    "username": u["username"],
                    "amount": float(amount),
                    "channel": channel,
                    "provider": provider_name,
                    "subject": os.environ.get("DEPOSIT_SUBJECT", "赏金女王充值"),
                    "status": "pending",
                    "createdAt": now,
                    "updatedAt": now,
                    "paidAt": 0,
                    "clientIp": self._client_ip(),
                    "tradeNo": "",
                    "lastQueryAt": 0,
                    "error": "",
                }
                DB.setdefault("orders", {})[order_id] = order
                _save_db_locked()
            base_url = self._public_base_url()
            notify_url = f"{base_url}/api/pay/notify/{provider_name}"
            return_url = f"{base_url}/?paid=1&order={order_id}"
            try:
                provider = get_provider(provider_name)
                result = provider.create_deposit(order, notify_url, return_url, self._client_ip())
            except PaymentError as exc:
                with LOCK:
                    o = DB["orders"].get(order_id)
                    if o:
                        o["status"] = "failed"
                        o["error"] = exc.message
                        o["updatedAt"] = _now_ms()
                        _save_db_locked()
                self._send_json(exc.http_status, {"ok": False, "error": exc.message})
                return
            with LOCK:
                o = DB["orders"].get(order_id)
                if o:
                    o["mode"] = result.get("mode", "qrcode")
                    o["payUrl"] = result.get("payUrl", "")
                    o["qrData"] = result.get("qrData", "")
                    o["qrImage"] = result.get("qrImage", "")
                    o["tradeNo"] = result.get("tradeNo", "")
                    o["providerRaw"] = result.get("raw")
                    o["updatedAt"] = _now_ms()
                    _save_db_locked()
                    pub = _public_order(o, include_payment=True)
                else:
                    pub = None
            self._send_json(200, {"ok": True, "order": pub, "provider": provider_name})
            return

        # 发起提现
        if path == "/api/pay/withdraw":
            if not _rate_allow(f"withdraw:{self._client_ip()}", 12, 60):
                self._send_json(429, {"ok": False, "error": "操作过于频繁，请稍后再试"})
                return
            channel = str(data.get("channel") or "").strip().lower()
            if channel not in ("alipay", "wechat"):
                self._send_json(400, {"ok": False, "error": "请选择支付宝或微信提现"})
                return
            cfg = get_public_config()["channels"].get(channel, {})
            wd_cfg = cfg.get("withdraw", {})
            if not wd_cfg.get("enabled"):
                self._send_json(503, {"ok": False, "error": "该提现通道尚未开放"})
                return
            try:
                amount = to_money(data.get("amount"))
            except PaymentError as exc:
                self._send_json(400, {"ok": False, "error": exc.message})
                return
            min_amt = to_money(wd_cfg.get("min", 10))
            max_amt = to_money(wd_cfg.get("max", 50000))
            if amount < min_amt or amount > max_amt or amount <= 0:
                self._send_json(400, {"ok": False, "error": f"提现金额需在 ¥{min_amt} ~ ¥{max_amt} 之间"})
                return
            fee = (amount * Decimal(str(wd_cfg.get("feePct", 0))) / Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            net = amount - fee
            if net <= 0:
                self._send_json(400, {"ok": False, "error": "提现金额过小，扣除手续费后不足 ¥0.01"})
                return
            account = str(data.get("account") or "").strip()
            real_name = str(data.get("realName") or "").strip()
            if len(account) < 2 or len(account) > 64 or not re.match(r"^[A-Za-z0-9@._+\-\u4e00-\u9fa5]+$", account):
                self._send_json(400, {"ok": False, "error": wd_cfg.get("accountHint") or "请填写正确的收款账号"})
                return
            if wd_cfg.get("requiresName"):
                if len(real_name) < 2 or len(real_name) > 32 or not re.match(r"^[A-Za-z\u4e00-\u9fa5·.\s]+$", real_name):
                    self._send_json(400, {"ok": False, "error": "请填写与收款账号实名一致的真实姓名"})
                    return
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"ok": False, "error": "login_required"})
                    return
                total_deposit = _total_deposit_for_user_locked(u["username"])
                min_deposit = env_float("WITHDRAW_MIN_DEPOSIT", 10.0)
                if total_deposit + 1e-9 < min_deposit:
                    self._send_json(403, {
                        "ok": False,
                        "error": f"累计充值满 ¥{min_deposit:.2f} 后才可提现，当前累计充值 ¥{total_deposit:.2f}",
                        "totalDeposit": total_deposit,
                        "withdrawMinDeposit": min_deposit,
                    })
                    return
                pending_count = sum(
                    1 for w in DB.get("withdrawals", {}).values()
                    if w.get("username") == u["username"] and w.get("status") in ("pending", "processing")
                )
                if pending_count >= int(env_float("WITHDRAW_MAX_PENDING", 1.0)):
                    self._send_json(409, {"ok": False, "error": "您有一笔提现正在处理中，请到账后再提交新的提现"})
                    return
                if float(u.get("balance", 0.0)) < float(amount):
                    self._send_json(400, {"ok": False, "error": "余额不足"})
                    return
                day_start = _day_start_ms()
                daily_total = sum(
                    float(w.get("amount", 0.0)) for w in DB.get("withdrawals", {}).values()
                    if w.get("username") == u["username"] and int(w.get("createdAt", 0)) >= day_start
                    and w.get("status") in ("pending", "processing", "paid")
                )
                daily_limit = env_float("WITHDRAW_DAILY_MAX", 100000.0)
                if daily_total + float(amount) > daily_limit + 0.001:
                    self._send_json(400, {"ok": False, "error": f"超出单日提现限额 ¥{daily_limit:.2f}"})
                    return
                provider_name = resolve_provider_name(channel)
                wd_id = _new_payment_id("W")
                now = _now_ms()
                u["balance"] = _money_f(float(u.get("balance", 0.0)) - float(amount))
                wd = {
                    "id": wd_id,
                    "username": u["username"],
                    "amount": float(amount),
                    "fee": float(fee),
                    "netAmount": float(net),
                    "channel": channel,
                    "provider": provider_name,
                    "account": account,
                    "realName": real_name,
                    "status": "pending",
                    "createdAt": now,
                    "updatedAt": now,
                    "processedAt": 0,
                    "transferNo": "",
                    "error": "",
                }
                DB.setdefault("withdrawals", {})[wd_id] = wd
                _append_ledger_locked("withdraw_freeze", u["username"], -float(amount), u["balance"], wd_id,
                                      f"{channel} / {provider_name}")
                _save_db_locked()
                wd_snapshot = dict(wd)
                balance_after = u["balance"]
                total_deposit_after = total_deposit
            provider = get_provider(provider_name)
            if os.environ.get("WITHDRAW_AUTO", "1") in ("0", "false", "False"):
                result = {"status": "pending", "error": "已关闭自动打款，等待后台审核"}
            else:
                try:
                    result = provider.payout(wd_snapshot)
                except PaymentError as exc:
                    # 网络异常时结果未知，保持处理中，避免重复打款或误退款
                    result = {"status": "processing", "error": exc.message}
            with LOCK:
                wd = DB["withdrawals"].get(wd_id)
                _apply_withdrawal_result_locked(wd, result, "provider")
                user_now = DB["users"].get(wd.get("username")) if wd else None
                balance_after = user_now.get("balance", balance_after) if user_now else balance_after
                wd_out = _public_withdrawal(wd) if wd else None
                status = wd.get("status") if wd else "failed"
                err = wd.get("error") if wd else ""
            if status == "paid":
                message = f"提现成功，¥{float(net):.2f} 已提交打款"
            elif status == "processing":
                message = "提现申请已受理，到账可能稍有延迟"
            elif status == "pending":
                message = "提现申请已提交，等待后台审核打款"
            else:
                message = f"提现失败，¥{float(amount):.2f} 已退回余额" + (f"：{err}" if err else "")
            self._send_json(200, {
                "ok": True,
                "withdrawal": wd_out,
                "balance": balance_after,
                "totalDeposit": total_deposit_after,
                "withdrawMinDeposit": env_float("WITHDRAW_MIN_DEPOSIT", 10.0),
                "message": message,
            })
            return

        # 管理员刷新/审核充值提现订单
        if path == "/api/admin/payment/review":
            if not _check_admin_token(self.headers):
                self._send_json(401, {"error": "unauthorized"})
                return
            kind = str(data.get("kind") or "")
            item_id = str(data.get("id") or "")
            action = str(data.get("action") or "")
            if kind == "deposit":
                with LOCK:
                    order = DB.get("orders", {}).get(item_id)
                    if not order:
                        self._send_json(404, {"ok": False, "error": "order_not_found"})
                        return
                    if action == "mark_paid":
                        ok = _credit_deposit_locked(order, "ADMIN-" + _new_payment_id("M"), "admin", {"admin": True})
                        resp = {"ok": True, "credited": ok, "order": _public_order(order, include_payment=True)}
                    elif action == "close":
                        if order.get("status") in ("pending", "expired"):
                            order["status"] = "closed"
                            order["updatedAt"] = _now_ms()
                            _save_db_locked()
                        resp = {"ok": True, "order": _public_order(order, include_payment=True)}
                    else:
                        self._send_json(400, {"ok": False, "error": "invalid_action"})
                        return
                self._send_json(200, resp)
                return
            if kind == "withdraw":
                if action == "refresh":
                    with LOCK:
                        wd = DB.get("withdrawals", {}).get(item_id)
                        if not wd:
                            self._send_json(404, {"ok": False, "error": "withdrawal_not_found"})
                            return
                        if wd.get("status") in ("paid", "failed", "rejected"):
                            self._send_json(200, {"ok": True, "withdrawal": _public_withdrawal(wd, admin=True)})
                            return
                        snap = dict(wd)
                    try:
                        result = get_provider(snap.get("provider", "")).query_payout(snap)
                    except PaymentError as exc:
                        result = {"status": "processing", "error": exc.message}
                    with LOCK:
                        wd = DB["withdrawals"].get(item_id)
                        _apply_withdrawal_result_locked(wd, result, "admin_refresh")
                        resp = {"ok": True, "withdrawal": _public_withdrawal(wd, admin=True)}
                    self._send_json(200, resp)
                    return
                with LOCK:
                    wd = DB.get("withdrawals", {}).get(item_id)
                    if not wd:
                        self._send_json(404, {"ok": False, "error": "withdrawal_not_found"})
                        return
                    if action == "approve":
                        if wd.get("status") in ("pending", "processing"):
                            wd["status"] = "paid"
                            wd["processedAt"] = _now_ms()
                            wd["updatedAt"] = wd["processedAt"]
                            wd["error"] = ""
                            wd["lastResultSource"] = "admin_approve"
                            _save_db_locked()
                        resp = {"ok": True, "withdrawal": _public_withdrawal(wd, admin=True)}
                    elif action == "reject":
                        if wd.get("status") in ("pending", "processing"):
                            _refund_withdrawal_locked(wd, "rejected", "管理员驳回")
                            _save_db_locked()
                        resp = {"ok": True, "withdrawal": _public_withdrawal(wd, admin=True)}
                    else:
                        self._send_json(400, {"ok": False, "error": "invalid_action"})
                        return
                self._send_json(200, resp)
                return
            self._send_json(400, {"ok": False, "error": "invalid_kind"})
            return

        # Player Register (zero verification)
        if path == "/api/auth/register":
            if not _rate_allow(f"register:{self._client_ip()}", 20, 3600):
                self._send_json(429, {"ok": False, "error": "注册过于频繁，请稍后再试"})
                return
            uname = str(data.get("username", "")).strip()
            pw = str(data.get("password", ""))
            if len(uname) < 2 or len(uname) > 20 or not re.match(r"^[A-Za-z0-9_\u4e00-\u9fa5-]+$", uname):
                self._send_json(400, {"ok": False, "error": "账号需为 2~20 位中英文、数字或下划线"})
                return
            if len(pw) < 3 or len(pw) > 32:
                self._send_json(400, {"ok": False, "error": "密码长度需为 3~32 位"})
                return
            with LOCK:
                if uname in DB["users"]:
                    self._send_json(409, {"ok": False, "error": "该账号已存在，请直接登录"})
                    return
                u = _new_user_record(uname, _hash_pw(pw), DB["globalCfg"])
                DB["users"][uname] = u
                _save_db_locked()
                tok = _sign_token("usr", uname)
                snap = _public_user_snapshot(u)
            self._send_json(200, {"ok": True, "token": tok, "welcomeBonus": WELCOME_BONUS, "user": snap})
            return

        # Player Login
        if path == "/api/auth/login":
            if not _rate_allow(f"login:{self._client_ip()}:{str(data.get('username', '')).strip()}", 15, 300):
                self._send_json(429, {"ok": False, "error": "尝试次数过多，请 5 分钟后再试"})
                return
            uname = str(data.get("username", "")).strip()
            pw = str(data.get("password", ""))
            with LOCK:
                u = DB["users"].get(uname)
                if not u or not _verify_pw(pw, u.get("pwHash", "")):
                    self._send_json(401, {"ok": False, "error": "账号或密码错误"})
                    return
                u["lastSeenTs"] = int(time.time() * 1000)
                tok = _sign_token("usr", uname)
                snap = _public_user_snapshot(u)
            self._send_json(200, {"ok": True, "token": tok, "user": snap})
            return

        if path == "/api/public/sync":
            with LOCK:
                u = _get_player_from_token(self.headers)
                if not u:
                    self._send_json(401, {"error": "login_required"})
                    return
                u["lastSeenTs"] = int(time.time() * 1000)
                new_acks = data.get("ackCmdIds") or []
                if new_acks:
                    for cid in new_acks:
                        if cid not in u["ackedCmdIds"]:
                            u["ackedCmdIds"].append(cid)
                    u["ackedCmdIds"] = u["ackedCmdIds"][-60:]

                if data.get("consumedNextSpinCmd"):
                    u["cfg"]["nextSpinCmd"] = None

                acked = set(u["ackedCmdIds"])
                has_unacked_bal = any(
                    c["id"] not in acked and c["action"] in ("add_balance", "sub_balance", "set_balance", "reset_zero")
                    for c in u["cmdQueue"]
                )
                if not has_unacked_bal and isinstance(data.get("balance"), (int, float)):
                    u["balance"] = max(0.0, round(float(data["balance"]), 2))
                for key in ("currentBetVal", "customBet", "betSizeIdx", "betMultIdx", "currentMachineId"):
                    if key in data:
                        u[key] = data[key]
                if isinstance(data.get("stats"), dict):
                    u["stats"] = data["stats"]
                if isinstance(data.get("historyLog"), list):
                    u["historyLog"] = data["historyLog"][:30]
                if isinstance(data.get("pnlSeries"), list):
                    u["pnlSeries"] = data["pnlSeries"][-40:]
                if isinstance(data.get("jackpots"), dict):
                    u["jackpots"] = data["jackpots"]
                if isinstance(data.get("waveState"), dict):
                    u["waveState"] = {**_default_wave_state(), **(u.get("waveState") or {}), **data["waveState"]}
                _save_db_locked()
                pending = [c for c in u["cmdQueue"] if c["id"] not in acked]
                resp = {"ok": True, "cfg": u["cfg"], "pendingCmds": pending}
            self._send_json(200, resp)
            return

        # Admin Login
        if path == "/api/admin/login":
            if not _rate_allow(f"adminlogin:{self._client_ip()}", 12, 300):
                self._send_json(429, {"ok": False, "error": "尝试次数过多，请稍后再试"})
                return
            pw = str(data.get("password", ""))
            if hmac.compare_digest(pw, ADMIN_PASS):
                tok = _sign_token("adm", "admin")
                self._send_json(200, {"ok": True, "token": tok})
            else:
                self._send_json(401, {"ok": False, "error": "管理员密码错误"})
            return

        # Admin Config Update (per-user or global __all__)
        if path == "/api/admin/cfg":
            if not _check_admin_token(self.headers):
                self._send_json(401, {"error": "unauthorized"})
                return
            target = str(data.get("username", "__all__")).strip()
            with LOCK:
                targets = []
                if target == "__all__":
                    targets.append(DB["globalCfg"])
                    for u in DB["users"].values():
                        targets.append(u["cfg"])
                elif target in DB["users"]:
                    targets.append(DB["users"][target]["cfg"])
                else:
                    self._send_json(404, {"error": "user_not_found"})
                    return

                for cfg in targets:
                    if data.get("rtpMode") in ("dynamic", "ultralow", "low", "normal", "high"):
                        cfg["rtpMode"] = data["rtpMode"]
                    if isinstance(data.get("baseWinRate"), (int, float)):
                        cfg["baseWinRate"] = max(10, min(80, int(data["baseWinRate"])))
                    if isinstance(data.get("honeymoonPct"), (int, float)):
                        cfg["honeymoonPct"] = max(15, min(100, int(data["honeymoonPct"])))
                    if isinstance(data.get("rescueFloor"), (int, float)):
                        cfg["rescueFloor"] = max(5, min(200, int(data["rescueFloor"])))
                    if isinstance(data.get("maxRescues"), (int, float)):
                        cfg["maxRescues"] = max(0, min(10, int(data["maxRescues"])))
                    if isinstance(data.get("neverZero"), bool):
                        cfg["neverZero"] = data["neverZero"]
                    if isinstance(data.get("suppressWin"), (int, float)):
                        cfg["suppressWin"] = max(0, min(95, int(data["suppressWin"])))
                    if isinstance(data.get("suppressFs"), (int, float)):
                        cfg["suppressFs"] = max(0, min(98, int(data["suppressFs"])))
                    if isinstance(data.get("miracle"), (int, float)):
                        cfg["miracle"] = max(0, min(40, int(data["miracle"])))
                    if isinstance(data.get("maxBet"), (int, float)):
                        cfg["maxBet"] = max(10, min(5000, int(data["maxBet"])))
                    if isinstance(data.get("allowBuyFs"), bool):
                        cfg["allowBuyFs"] = data["allowBuyFs"]
                    if "nextSpinCmd" in data:
                        v = data["nextSpinCmd"]
                        cfg["nextSpinCmd"] = v if v in ("force_fs", "force_miracle", "force_cascade", "force_dead") else None
                _save_db_locked()
            self._send_json(200, {"ok": True})
            return

        # Admin Command Dispatch (per-user or broadcast to all)
        if path == "/api/admin/cmd":
            if not _check_admin_token(self.headers):
                self._send_json(401, {"error": "unauthorized"})
                return
            action = str(data.get("action", ""))
            target = str(data.get("username", "")).strip()
            payload = data.get("payload") if isinstance(data.get("payload"), dict) else {}
            if action not in ("add_balance", "sub_balance", "set_balance", "reset_zero", "clear_history", "reset_wave", "set_luck_tier", "broadcast", "delete_user"):
                self._send_json(400, {"error": "invalid_action"})
                return
            with LOCK:
                if action == "broadcast":
                    cmd = {
                        "id": f"{int(time.time()*1000)}_{secrets.token_hex(3)}",
                        "action": "broadcast",
                        "payload": payload,
                        "ts": int(time.time() * 1000),
                    }
                    for u in DB["users"].values():
                        u["cmdQueue"].append(cmd)
                        u["cmdQueue"] = u["cmdQueue"][-25:]
                    _save_db_locked()
                    self._send_json(200, {"ok": True, "cmd": cmd})
                    return

                u = DB["users"].get(target)
                if not u:
                    self._send_json(404, {"error": "请先在账号列表中选择一个玩家账号"})
                    return

                if action == "delete_user":
                    del DB["users"][target]
                    _save_db_locked()
                    self._send_json(200, {"ok": True})
                    return

                amt = payload.get("amount", 0)
                ws = {**_default_wave_state(), **(u.get("waveState") or {})}
                if action == "add_balance" and isinstance(amt, (int, float)) and amt > 0:
                    u["balance"] = round(u["balance"] + float(amt), 2)
                    ws["costBasis"] = round(max(ws.get("costBasis", WELCOME_BONUS), 0.0) + float(amt), 2)
                    ws["peakBal"] = max(ws.get("peakBal", u["balance"]), u["balance"])
                    ws["phase"] = "honeymoon"
                    ws["honeymoonSpins"] = 0
                    ws["noProfitStreak"] = 0
                    ws["lastLabel"] = "上分新蜜月 (40%)"
                    u["waveState"] = ws
                elif action == "sub_balance" and isinstance(amt, (int, float)) and amt > 0:
                    u["balance"] = max(0.0, round(u["balance"] - float(amt), 2))
                elif action == "set_balance" and isinstance(amt, (int, float)) and amt >= 0:
                    u["balance"] = round(float(amt), 2)
                    if amt > 0:
                        ws["costBasis"] = round(float(amt), 2)
                        ws["peakBal"] = round(float(amt), 2)
                        ws["phase"] = "honeymoon"
                        ws["honeymoonSpins"] = 0
                        ws["noProfitStreak"] = 0
                        u["waveState"] = ws
                elif action == "reset_zero":
                    u["balance"] = 0.0
                    u["currentBetVal"] = 0.0
                    u["customBet"] = None
                    u["betSizeIdx"] = 0
                    u["betMultIdx"] = 0
                elif action == "reset_wave":
                    u["waveState"] = _default_wave_state(max(WELCOME_BONUS, u.get("balance", WELCOME_BONUS)))
                elif action == "set_luck_tier":
                    tier = str(payload.get("tier", "normal"))
                    if tier in ("normal", "lucky_profit", "steady_profit"):
                        ws["luckTier"] = tier
                        ws["lastLabel"] = {
                            "steady_profit": "千分之一天命号 (稳盈)",
                            "lucky_profit": "百分之一爆发号 (真盈)",
                            "normal": "蜜月甜头 (40% · 封顶2×)",
                        }[tier]
                        u["waveState"] = ws
                elif action == "clear_history":
                    u["historyLog"] = []
                    u["pnlSeries"] = [0]
                    u["stats"] = {"spins": 0, "totalBet": 0.0, "totalWin": 0.0, "maxMult": 1}

                cmd = {
                    "id": f"{int(time.time()*1000)}_{secrets.token_hex(3)}",
                    "action": action,
                    "payload": payload,
                    "ts": int(time.time() * 1000),
                }
                u["cmdQueue"].append(cmd)
                u["cmdQueue"] = u["cmdQueue"][-25:]
                _save_db_locked()
                resp = {"ok": True, "cmd": cmd, "balance": u["balance"]}
            self._send_json(200, resp)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), BountyHandler)
    print(f"[Queen of Bounty] Server listening on http://0.0.0.0:{PORT}")
    print(f"  Frontend: http://localhost:{PORT}/")
    print(f"  Backend : http://localhost:{PORT}/admin  (ADMIN_PASS={'*' * len(ADMIN_PASS)})")
    srv.serve_forever()

if __name__ == "__main__":
    main()
