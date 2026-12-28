#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""赏金女王 · 全量回归测试

覆盖：
  1. 源码静态检查（禁用词、DOM 引用完整性、内联 JS 语法）
  2. 页面与静态资源
  3. 注册赠送 ¥5、累计充值满 ¥10 才可提现
  4. Mock 通道充值与提现、回调金额校验、幂等
  5. 后台资金订单、补单、提现驳回退款、确认打款
  6. 易支付 V1/V2、支付宝官方、微信支付 V3 的签名/验签/加解密
运行： python3 tests/regression_test.py
"""
import base64
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import io
import zipfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    CRYPTO_OK = True
except Exception:
    CRYPTO_OK = False

import payments
from payments import PaymentError


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(method, url, obj=None, headers=None, form=None, timeout=8):
    hdrs = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif obj is not None:
        data = json.dumps(obj).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            body = json.loads(raw) if "json" in ctype else raw.decode("utf-8", "replace")
            return resp.status, body, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        ctype = exc.headers.get("Content-Type", "") if exc.headers else ""
        try:
            body = json.loads(raw) if "json" in ctype else raw.decode("utf-8", "replace")
        except Exception:
            body = raw.decode("utf-8", "replace")
        return exc.code, body, raw


class ServerProcess:
    def __init__(self, env_overrides=None):
        self.port = free_port()
        self.data_dir = tempfile.mkdtemp(prefix="qob_test_")
        self.env = os.environ.copy()
        self.env.update({
            "PORT": str(self.port),
            "DATA_DIR": self.data_dir,
            "ADMIN_PASS": "testpass",
            "PAY_PROVIDER": "mock",
            "PUBLIC_BASE_URL": f"http://127.0.0.1:{self.port}",
        })
        self.env.update(env_overrides or {})
        self.proc = None
        self.log = open(os.path.join(self.data_dir, "server.log"), "wb")

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, "server.py"], cwd=str(BASE), env=self.env,
            stdout=self.log, stderr=subprocess.STDOUT,
        )
        url = f"http://127.0.0.1:{self.port}/api/health"
        for _ in range(80):
            if self.proc.poll() is not None:
                self.log.flush()
                log = Path(self.data_dir, "server.log").read_text(errors="replace")
                raise RuntimeError("server exited early:\n" + log)
            try:
                st, body, _ = http_json("GET", url, timeout=1)
                if st == 200 and isinstance(body, dict) and body.get("ok"):
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("server did not become healthy")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        try:
            self.log.close()
        except Exception:
            pass

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"


class Gateway:
    """可编程本地 HTTP 网关，用于验证支付通道实现。"""

    def __init__(self):
        self.callback = None
        self.port = free_port()
        gateway = self

        class Handler(__import__("http.server").server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _handle(self, method):
                ln = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(ln) if ln > 0 else b""
                parsed = urllib.parse.urlparse(self.path)
                query = urllib.parse.parse_qs(parsed.query)
                try:
                    status, headers, payload = gateway.callback(method, parsed.path, query, self.headers, body)
                except Exception as exc:
                    status, headers, payload = 500, {"Content-Type": "text/plain"}, f"{type(exc).__name__}: {exc}".encode()
                if isinstance(payload, (dict, list)):
                    payload = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    headers = {**headers, "Content-Type": "application/json"}
                elif isinstance(payload, str):
                    payload = payload.encode("utf-8")
                self.send_response(status)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self.httpd = __import__("http.server").server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"


def gen_rsa():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return key, priv, pub


def form_flat(body):
    return {k: v[0] for k, v in urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True).items()}


class StaticChecks(unittest.TestCase):
    FILES = [
        "server.py", "payments.py", "queen-of-bounty-pro.html",
        "queen-of-bounty-admin.html", "README.md", "manifest-bounty.json",
        "Dockerfile", ".env.example", "render.yaml",
    ]
    # 用拼接方式构造测试词表，避免测试脚本自身包含敏感词。
    BANNED_TERMS = [
        "戒" + "赌", "反" + "赌", "虚" + "拟", "假" + "赢", "清" + "醒账",
        "纯" + "虚" + "拟", "仅" + "供好友", "不涉及" + "任何真实", "演示" + "项目",
        "Demo" + " Server", "anti-" + "gambling", "ANTI-" + "GAMBLING",
        "收" + "割", "吊" + "命", "必" + "亏", "控" + "杀", "pr" + "ank",
        "reality" + "Modal", "withdraw" + "OkBtn", "假" + "希望",
        "真钱" + "去对抗", "幸存者" + "偏差", "注册" + "立送", "领取" + " ¥100",
    ]
    BANNED = re.compile("|".join(re.escape(t) for t in BANNED_TERMS))

    def test_no_banned_wording(self):
        for rel in self.FILES:
            text = (BASE / rel).read_text(encoding="utf-8")
            hits = [f"{i+1}:{line.strip()[:100]}" for i, line in enumerate(text.splitlines()) if self.BANNED.search(line)]
            self.assertEqual(hits, [], f"{rel} 含禁用文案：{hits[:5]}")

    def test_dom_ids(self):
        for rel in ("queen-of-bounty-pro.html", "queen-of-bounty-admin.html"):
            html = (BASE / rel).read_text(encoding="utf-8")
            ids = re.findall(r'\bid="([^"]+)"', html)
            refs = set(re.findall(r'getElementById\("([^"]+)"\)', html))
            missing = sorted(r for r in refs if r not in set(ids))
            self.assertEqual(missing, [], f"{rel} 缺少 DOM id：{missing}")

    def test_inline_js_syntax(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "缺少 node，无法执行 JS 语法检查")
        for rel in ("queen-of-bounty-pro.html", "queen-of-bounty-admin.html"):
            html = (BASE / rel).read_text(encoding="utf-8")
            scripts = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", html, re.S)
            for idx, script in enumerate(scripts):
                tmp = Path(tempfile.gettempdir()) / f"qob_{rel}_{idx}.js"
                tmp.write_text(script, encoding="utf-8")
                proc = subprocess.run([node, "--check", str(tmp)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"{rel} JS 语法错误：{proc.stderr[:800]}")

    def test_required_markup(self):
        pro = (BASE / "queen-of-bounty-pro.html").read_text(encoding="utf-8")
        for token in ('id="depositModal"', 'id="withdrawModal"', "充值中心", "提现中心", "累计充值满", "¥5.00", 'id="rechargeBtn"'):
            self.assertIn(token, pro)
        admin = (BASE / "queen-of-bounty-admin.html").read_text(encoding="utf-8")
        for token in ('id="paymentCard"', "真实资金订单", 'id="depositList"', 'id="withdrawList"', "累计充值"):
            self.assertIn(token, admin)


class MockServerFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess()
        cls.srv.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def req(self, path, method="GET", obj=None, token=None, form=None, admin=False):
        headers = {}
        if token:
            headers["X-Player-Token"] = token
        if admin:
            headers["X-Admin-Token"] = admin
        return http_json(method, self.srv.base + path, obj=obj, headers=headers, form=form)

    def register(self, username):
        st, body, _ = self.req("/api/auth/register", "POST", obj={"username": username, "password": "pass123"})
        self.assertEqual(st, 200, body)
        return body["token"], body

    def admin_token(self):
        st, body, _ = self.req("/api/admin/login", "POST", obj={"password": "testpass"})
        self.assertEqual(st, 200, body)
        return body["token"]

    def test_pages_and_config(self):
        st, body, _ = http_json("GET", self.srv.base + "/")
        self.assertEqual(st, 200)
        self.assertIn("充值中心", body)
        self.assertNotIn("清" + "醒账", body)
        st, body, _ = http_json("GET", self.srv.base + "/admin")
        self.assertEqual(st, 200)
        self.assertIn("真实资金订单", body)
        st, body, _ = http_json("GET", self.srv.base + "/assets/bounty-ai/vendor/qrcode.js")
        self.assertEqual(st, 200)
        self.assertIn("QR Code", body)
        st, cfg, _ = http_json("GET", self.srv.base + "/api/pay/config")
        self.assertEqual(st, 200)
        self.assertTrue(cfg["enabled"])
        self.assertTrue(cfg["channels"]["alipay"]["deposit"]["enabled"])
        self.assertEqual(cfg["withdraw"]["minDeposit"], 10.0)
        st, health, _ = http_json("GET", self.srv.base + "/api/health")
        self.assertTrue(health["payments"]["enabled"])

    def test_register_bonus_and_withdraw_gate(self):
        token, reg = self.register("gate_user")
        self.assertEqual(reg["welcomeBonus"], 5.0)
        self.assertEqual(reg["user"]["balance"], 5.0)
        self.assertEqual(reg["user"]["totalDeposit"], 0.0)
        # 未充值：即使金额达到最低提现额，也不能提现
        st, body, _ = self.req("/api/pay/withdraw", "POST", obj={
            "amount": 10, "channel": "alipay", "account": "gate@example.com", "realName": "张三"
        }, token=token)
        self.assertEqual(st, 403, body)
        self.assertIn("累计充值满", body["error"])
        # 充值 10 元
        st, dep, _ = self.req("/api/pay/deposit", "POST", obj={"amount": 10, "channel": "alipay"}, token=token)
        self.assertEqual(st, 200, dep)
        order_id = dep["order"]["id"]
        # Mock 收银台页面
        st, page, _ = http_json("GET", dep["order"]["payUrl"])
        self.assertEqual(st, 200)
        self.assertIn("模拟支付", page)
        # 金额不一致的回调必须失败且不入账
        st, body, _ = self.req("/api/pay/notify/mock", "POST", form={"out_trade_no": order_id, "money": "9.99"})
        self.assertEqual(st, 400, body)
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 5.0)
        # 正确回调
        st, body, _ = self.req("/api/pay/notify/mock", "POST", form={"out_trade_no": order_id, "money": "10.00"})
        self.assertEqual(st, 200)
        self.assertEqual(body, "success")
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 15.0)
        self.assertEqual(state["totalDeposit"], 10.0)
        # 重复回调幂等
        st, body, _ = self.req("/api/pay/notify/mock", "POST", form={"out_trade_no": order_id, "money": "10.00"})
        self.assertEqual(st, 200)
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 15.0)
        # 充值满 10 后可提现
        st, wd, _ = self.req("/api/pay/withdraw", "POST", obj={
            "amount": 10, "channel": "alipay", "account": "gate@example.com", "realName": "张三"
        }, token=token)
        self.assertEqual(st, 200, wd)
        self.assertEqual(wd["withdrawal"]["status"], "paid")
        self.assertEqual(wd["balance"], 5.0)
        # 历史记录接口
        st, hist, _ = self.req("/api/pay/history", token=token)
        self.assertEqual(st, 200)
        self.assertTrue(any(o["id"] == order_id for o in hist["deposits"]))
        self.assertTrue(any(w["id"] == wd["withdrawal"]["id"] for w in hist["withdrawals"]))

    def test_validation_and_admin_actions(self):
        token, _ = self.register("admin_user")
        # 低于最低充值额
        st, body, _ = self.req("/api/pay/deposit", "POST", obj={"amount": 5, "channel": "alipay"}, token=token)
        self.assertEqual(st, 400)
        # 创建订单后管理员补单
        st, dep, _ = self.req("/api/pay/deposit", "POST", obj={"amount": 30, "channel": "wechat"}, token=token)
        self.assertEqual(st, 200, dep)
        oid = dep["order"]["id"]
        adm = self.admin_token()
        st, pay, _ = self.req("/api/admin/payments", admin=adm)
        self.assertEqual(st, 200)
        self.assertGreaterEqual(pay["stats"]["pendingDeposits"], 1)
        st, rev, _ = self.req("/api/admin/payment/review", "POST", obj={"kind": "deposit", "id": oid, "action": "mark_paid"}, admin=adm)
        self.assertEqual(st, 200, rev)
        self.assertTrue(rev["credited"])
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 35.0)
        self.assertEqual(state["totalDeposit"], 30.0)
        # 已支付订单重复补单不应再加钱
        st, rev2, _ = self.req("/api/admin/payment/review", "POST", obj={"kind": "deposit", "id": oid, "action": "mark_paid"}, admin=adm)
        self.assertEqual(st, 200)
        self.assertFalse(rev2["credited"])
        # 管理员关闭未支付订单
        st, dep2, _ = self.req("/api/pay/deposit", "POST", obj={"amount": 20, "channel": "alipay"}, token=token)
        st, rev3, _ = self.req("/api/admin/payment/review", "POST", obj={"kind": "deposit", "id": dep2["order"]["id"], "action": "close"}, admin=adm)
        self.assertEqual(st, 200)
        self.assertEqual(rev3["order"]["status"], "closed")
        # 未授权访问后台
        st, _, _ = self.req("/api/admin/payments")
        self.assertEqual(st, 401)

    def test_admin_source_archive(self):
        adm = self.admin_token()
        req = urllib.request.Request(self.srv.base + "/api/admin/download?type=source&token=" + urllib.parse.quote(adm))
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            self.assertEqual(resp.status, 200)
        zf = zipfile.ZipFile(io.BytesIO(raw))
        names = set(zf.namelist())
        self.assertIn("queen-of-bounty/server.py", names)
        self.assertIn("queen-of-bounty/payments.py", names)
        self.assertIn("queen-of-bounty/README.md", names)
        self.assertIn("queen-of-bounty/.env.example", names)
        self.assertFalse(any("/.env" in n and not n.endswith(".env.example") for n in names))
        self.assertFalse(any(n.startswith("queen-of-bounty/data/") for n in names))
        self.assertFalse(any(n.startswith("queen-of-bounty/keys/") for n in names))


class ManualWithdrawFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess({"PAY_PROVIDER": "mock", "WITHDRAW_AUTO": "0"})
        cls.srv.start()
        cls.adm = http_json("POST", cls.srv.base + "/api/admin/login", obj={"password": "testpass"})[1]["token"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def req(self, path, method="GET", obj=None, token=None, admin=False):
        headers = {}
        if token:
            headers["X-Player-Token"] = token
        if admin:
            headers["X-Admin-Token"] = admin
        return http_json(method, self.srv.base + path, obj=obj, headers=headers)

    def test_manual_review_refund_and_approve(self):
        st, reg, _ = self.req("/api/auth/register", "POST", obj={"username": "manual_u", "password": "pass123"})
        token = reg["token"]
        st, dep, _ = self.req("/api/pay/deposit", "POST", obj={"amount": 20, "channel": "alipay"}, token=token)
        oid = dep["order"]["id"]
        st, body, _ = http_json("POST", self.srv.base + "/api/pay/notify/mock", form={"out_trade_no": oid, "money": "20.00"})
        self.assertEqual(st, 200)
        # 提现 → 人工审核挂起，余额立即冻结
        st, wd, _ = self.req("/api/pay/withdraw", "POST", obj={
            "amount": 10, "channel": "alipay", "account": "manual@example.com", "realName": "李四"
        }, token=token)
        self.assertEqual(st, 200, wd)
        self.assertEqual(wd["withdrawal"]["status"], "pending")
        self.assertEqual(wd["balance"], 15.0)  # 5 + 20 - 10
        wd1 = wd["withdrawal"]["id"]
        # 驳回 → 余额退回
        st, rj, _ = self.req("/api/admin/payment/review", "POST", obj={"kind": "withdraw", "id": wd1, "action": "reject"}, admin=self.adm)
        self.assertEqual(st, 200, rj)
        self.assertEqual(rj["withdrawal"]["status"], "rejected")
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 25.0)
        # 再次提现 → 管理员确认已打款
        st, wd2, _ = self.req("/api/pay/withdraw", "POST", obj={
            "amount": 10, "channel": "alipay", "account": "manual@example.com", "realName": "李四"
        }, token=token)
        self.assertEqual(st, 200, wd2)
        wd2_id = wd2["withdrawal"]["id"]
        self.assertEqual(wd2["balance"], 15.0)
        st, ap, _ = self.req("/api/admin/payment/review", "POST", obj={"kind": "withdraw", "id": wd2_id, "action": "approve"}, admin=self.adm)
        self.assertEqual(st, 200, ap)
        self.assertEqual(ap["withdrawal"]["status"], "paid")
        st, state, _ = self.req("/api/public/state", token=token)
        self.assertEqual(state["serverBalance"], 15.0)
        # 同一用户不允许同时存在多笔处理中提现（此处已无处理中，可继续验证上限）
        # 余额 15，可再提 10
        st, wd3, _ = self.req("/api/pay/withdraw", "POST", obj={
            "amount": 10, "channel": "alipay", "account": "manual@example.com", "realName": "李四"
        }, token=token)
        self.assertEqual(st, 200)


class ProviderCrypto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CRYPTO_OK:
            raise unittest.SkipTest("cryptography 未安装")
        cls.gw = Gateway()

    @classmethod
    def tearDownClass(cls):
        cls.gw.close()

    def setUp(self):
        self.env_backup = os.environ.copy()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env_backup)

    def test_epay_v1(self):
        key = "test_epay_key"
        def callback(method, path, query, headers, body):
            if path == "/mapi.php":
                form = form_flat(body)
                expected = payments.hashlib.md5((payments._canonical(form) + key).encode()).hexdigest()
                if form.get("sign") != expected:
                    return 400, {}, "bad sign"
                return 200, {}, {"code": 1, "trade_no": "T1", "payurl": "https://pay.example/cashier/T1"}
            if path == "/api.php" and query.get("act") == ["order"]:
                return 200, {}, {"code": 1, "status": 1, "trade_no": "T1", "out_trade_no": query.get("out_trade_no", [""])[0], "money": "10.00"}
            return 404, {}, "not found"
        self.gw.callback = callback
        os.environ.update({
            "EPAY_GATEWAY": self.gw.base, "EPAY_PID": "1001", "EPAY_KEY": key, "EPAY_VERSION": "v1",
        })
        for name in ("EPAY_PRIVATE_KEY", "EPAY_PRIVATE_KEY_PATH", "EPAY_PLATFORM_PUBLIC_KEY", "EPAY_PLATFORM_PUBLIC_KEY_PATH"):
            os.environ.pop(name, None)
        provider = payments.EpayProvider()
        self.assertTrue(provider.configured())
        order = {"id": "D1", "amount": 10.0, "channel": "alipay", "subject": "test"}
        res = provider.create_deposit(order, "http://cb/notify", "http://cb/", "127.0.0.1")
        self.assertEqual(res["payUrl"], "https://pay.example/cashier/T1")
        self.assertEqual(provider.query_deposit(order), "paid")
        params = {"pid": "1001", "out_trade_no": "D1", "money": "10.00", "trade_status": "TRADE_SUCCESS", "trade_no": "T1"}
        params["sign"] = payments.hashlib.md5((payments._canonical(params) + key).encode()).hexdigest()
        params["sign_type"] = "MD5"
        verified = provider.verify_notify({}, params, b"")
        self.assertTrue(verified["paid"])
        params["money"] = "9.99"
        with self.assertRaises(PaymentError):
            provider.verify_notify({}, params, b"")
        # 伪造 sign_type=RSA 不得绕过 V1 的 MD5 验签
        bypass = {"pid": "1001", "out_trade_no": "D1", "money": "10.00", "trade_status": "TRADE_SUCCESS",
                  "trade_no": "T1", "sign_type": "RSA", "sign": "bogus"}
        with self.assertRaises(PaymentError):
            provider.verify_notify({}, bypass, b"")

    def test_epay_v2(self):
        m_key, m_priv, m_pub = gen_rsa()
        p_key, p_priv, p_pub = gen_rsa()
        calls = []
        def signed_response(payload):
            payload = dict(payload)
            payload["timestamp"] = str(int(time.time()))
            payload["sign_type"] = "RSA"
            payload["sign"] = payments._rsa_sign(p_key, payments._canonical(payload))
            return payload
        def callback(method, path, query, headers, body):
            s = (query.get("s") or [""])[0]
            form = form_flat(body)
            calls.append((s, form))
            if s == "pay/create":
                self.assertTrue(payments._rsa_verify(m_key.public_key(), payments._canonical(form), form.get("sign", "")))
                return 200, {}, signed_response({"code": 0, "msg": "ok", "trade_no": "T2",
                                                 "pay_type": "qrcode", "pay_info": "https://qr.alipay.com/test"})
            if s == "pay/query":
                return 200, {}, signed_response({"code": 0, "status": 1, "money": "10.00", "trade_no": "T2"})
            if s == "transfer/submit":
                self.assertTrue(payments._rsa_verify(m_key.public_key(), payments._canonical(form), form.get("sign", "")))
                return 200, {}, signed_response({"code": 0, "status": 1, "orderid": "O2", "cost_money": "9.90"})
            if s == "transfer/query":
                return 200, {}, signed_response({"code": 0, "status": 1, "orderid": "O2"})
            return 404, {}, {"code": -5, "msg": "not found"}
        self.gw.callback = callback
        os.environ.update({
            "EPAY_GATEWAY": self.gw.base, "EPAY_PID": "1001", "EPAY_VERSION": "v2",
            "EPAY_PRIVATE_KEY": m_priv, "EPAY_PLATFORM_PUBLIC_KEY": p_pub,
        })
        for name in ("EPAY_KEY", "EPAY_PRIVATE_KEY_PATH", "EPAY_PLATFORM_PUBLIC_KEY_PATH"):
            os.environ.pop(name, None)
        provider = payments.EpayProvider()
        self.assertTrue(provider.configured(), "V2 应正确识别配置")
        order = {"id": "D2", "amount": 10.0, "channel": "wechat", "subject": "test"}
        res = provider.create_deposit(order, "http://cb/notify", "http://cb/", "127.0.0.1")
        self.assertEqual(res["qrData"], "https://qr.alipay.com/test")
        self.assertEqual(provider.query_deposit(order), "paid")
        wd = {"id": "W2", "amount": 10.0, "netAmount": 10.0, "channel": "alipay", "account": "a@b.com", "realName": "张三"}
        po = provider.payout(wd)
        self.assertEqual(po["status"], "paid")
        self.assertEqual(provider.query_payout(wd)["status"], "paid")
        notify = {"pid": "1001", "out_trade_no": "D2", "money": "10.00", "trade_status": "TRADE_SUCCESS",
                  "trade_no": "T2", "timestamp": str(int(time.time())), "sign_type": "RSA"}
        notify["sign"] = payments._rsa_sign(p_key, payments._canonical(notify))
        self.assertTrue(provider.verify_notify({}, notify, b"")["paid"])
        bad = dict(notify); bad["money"] = "9.99"
        with self.assertRaises(PaymentError):
            provider.verify_notify({}, bad, b"")
        self.assertTrue(any(s == "pay/create" for s, _ in calls))

    def test_alipay(self):
        m_key, m_priv, m_pub = gen_rsa()
        a_key, a_priv, a_pub = gen_rsa()
        def callback(method, path, query, headers, body):
            form = form_flat(body)
            self.assertTrue(payments._rsa_verify(m_key.public_key(), payments._canonical(form), form.get("sign", "")))
            method_name = form.get("method")
            key = method_name.replace(".", "_") + "_response"
            if method_name == "alipay.trade.precreate":
                resp = {"code": "10000", "msg": "Success", "qr_code": "https://qr.alipay.com/test"}
            elif method_name == "alipay.trade.query":
                resp = {"code": "10000", "msg": "Success", "trade_status": "TRADE_SUCCESS"}
            elif method_name == "alipay.fund.trans.uni.transfer":
                resp = {"code": "10000", "msg": "Success", "status": "SUCCESS", "order_id": "AO1"}
            elif method_name == "alipay.fund.trans.common.query":
                resp = {"code": "10000", "msg": "Success", "status": "SUCCESS", "order_id": "AO1"}
            else:
                resp = {"code": "40004", "msg": "Unknown method"}
            raw = json.dumps(resp, ensure_ascii=False, separators=(",", ":"))
            sign = payments._rsa_sign(a_key, raw)
            return 200, {"Content-Type": "application/json; charset=utf-8"}, f'{{"{key}":{raw},"sign":"{sign}"}}'
        self.gw.callback = callback
        os.environ.update({
            "ALIPAY_APP_ID": "2021000000000001", "ALIPAY_GATEWAY": self.gw.base + "/gateway.do",
            "ALIPAY_PRIVATE_KEY": m_priv, "ALIPAY_PUBLIC_KEY": a_pub, "ALIPAY_VERIFY_RESPONSE": "1",
        })
        for name in ("ALIPAY_PRIVATE_KEY_PATH", "ALIPAY_PUBLIC_KEY_PATH"):
            os.environ.pop(name, None)
        provider = payments.AlipayProvider()
        self.assertTrue(provider.configured())
        order = {"id": "D3", "amount": 10.0, "channel": "alipay", "subject": "test"}
        res = provider.create_deposit(order, "http://cb/notify", "http://cb/", "127.0.0.1")
        self.assertEqual(res["qrData"], "https://qr.alipay.com/test")
        self.assertEqual(provider.query_deposit(order), "paid")
        wd = {"id": "W3", "amount": 10.0, "netAmount": 9.9, "channel": "alipay", "account": "a@b.com", "realName": "张三"}
        self.assertEqual(provider.payout(wd)["status"], "paid")
        self.assertEqual(provider.query_payout(wd)["status"], "paid")
        notify = {"app_id": "2021000000000001", "out_trade_no": "D3", "total_amount": "10.00",
                  "trade_status": "TRADE_SUCCESS", "trade_no": "AT1", "sign_type": "RSA2"}
        notify["sign"] = payments._rsa_sign(a_key, payments._canonical(notify))
        self.assertTrue(provider.verify_notify({}, notify, b"")["paid"])
        bad = dict(notify); bad["total_amount"] = "9.99"
        with self.assertRaises(PaymentError):
            provider.verify_notify({}, bad, b"")

    def test_wechat(self):
        m_key, m_priv, m_pub = gen_rsa()
        api_key = "0123456789abcdef0123456789abcdef"
        def callback(method, path, query, headers, body):
            if path == "/v3/pay/transactions/native":
                self.assertIn("WECHATPAY2-SHA256-RSA2048", headers.get("Authorization", ""))
                return 200, {}, {"code_url": "weixin://wxpay/bizpayurl?pr=test"}
            if path.startswith("/v3/pay/transactions/out-trade-no/"):
                return 200, {}, {"trade_state": "SUCCESS", "out_trade_no": "D4"}
            if path == "/v3/transfer/batches":
                return 200, {}, {"batch_id": "B4"}
            if path.startswith("/v3/transfer/batches/out-batch-no/"):
                return 200, {}, {"transfer_batch": {"batch_status": "FINISHED"},
                                 "transfer_detail_list": [{"detail_status": "SUCCESS"}]}
            return 404, {}, {"code": "RESOURCE_NOT_EXISTS", "message": "not found"}
        self.gw.callback = callback
        os.environ.update({
            "WECHAT_APP_ID": "wx_test", "WECHAT_MCH_ID": "1900000001", "WECHAT_MCH_SERIAL_NO": "SERIAL",
            "WECHAT_API_V3_KEY": api_key, "WECHAT_MCH_PRIVATE_KEY": m_priv,
            "WECHAT_API_BASE": self.gw.base,
        })
        for name in ("WECHAT_MCH_PRIVATE_KEY_PATH", "WECHAT_PLATFORM_PUBLIC_KEY", "WECHAT_PLATFORM_PUBLIC_KEY_PATH"):
            os.environ.pop(name, None)
        provider = payments.WechatProvider()
        self.assertTrue(provider.configured())
        order = {"id": "D4", "amount": 10.0, "channel": "wechat", "subject": "test"}
        res = provider.create_deposit(order, "http://cb/notify", "http://cb/", "127.0.0.1")
        self.assertEqual(res["qrData"], "weixin://wxpay/bizpayurl?pr=test")
        self.assertEqual(provider.query_deposit(order), "paid")
        wd = {"id": "W4", "amount": 10.0, "netAmount": 10.0, "channel": "wechat", "account": "oOpenIdTest", "realName": ""}
        self.assertEqual(provider.payout(wd)["status"], "processing")
        self.assertEqual(provider.query_payout(wd)["status"], "paid")
        plain = {"out_trade_no": "D4", "trade_state": "SUCCESS", "transaction_id": "WX4", "amount": {"total": 1000}}
        nonce = secrets.token_hex(6).encode()  # 12 bytes for AES-GCM
        aad = b"transaction"
        ct = AESGCM(api_key.encode()).encrypt(nonce, json.dumps(plain).encode(), aad)
        body = json.dumps({
            "id": "evt4", "event_type": "TRANSACTION.SUCCESS",
            "resource": {"algorithm": "AEAD_AES_256_GCM", "ciphertext": base64.b64encode(ct).decode(),
                         "associated_data": "transaction", "nonce": nonce.decode()}
        }).encode()
        verified = provider.verify_notify({}, {}, body)
        self.assertTrue(verified["paid"])
        self.assertEqual(verified["amount"], "10.00")
        with self.assertRaises(PaymentError):
            provider.verify_notify({}, {}, body[:-3] + b"xxx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
