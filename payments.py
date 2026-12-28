#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
赏金女王 · 真实支付通道适配层
================================
支持三类生产通道：
1. 易支付 / Epay（V1 MD5 / V2 RSA）：一次接入支付宝 + 微信支付，V2 支持自动代付提现。
2. 支付宝官方开放平台：当面付（alipay.trade.precreate）+ 单笔转账（alipay.fund.trans.uni.transfer）。
3. 微信支付官方 API v3：Native 扫码支付 + 商家转账到零钱（OpenID）。

所有金额对外均以「元」为单位（字符串，两位小数），内部换算为分。
配置全部来自环境变量（可由 .env 加载），不把任何密钥写入源码或前端。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, Optional, Tuple

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography import x509
    CRYPTO_OK = True
except Exception:  # pragma: no cover
    CRYPTO_OK = False


class PaymentError(Exception):
    """可安全展示给前端的支付错误。"""

    def __init__(self, message: str, code: str = "payment_error", http_status: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status


def env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None else str(value).strip()


def env_float(name: str, default: float) -> float:
    try:
        return float(env(name) or default)
    except (TypeError, ValueError):
        return default


def to_money(value: Any) -> Decimal:
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        raise PaymentError("金额格式不正确", "invalid_amount")
    if not dec.is_finite():
        raise PaymentError("金额格式不正确", "invalid_amount")
    return dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def money_str(value: Any) -> str:
    return format(to_money(value), "f")


# ---------------------------------------------------------------------------
# HTTP / 签名工具
# ---------------------------------------------------------------------------

def _http(
    method: str,
    url: str,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 18,
) -> Tuple[int, bytes, Dict[str, str]]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read(), hdrs
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return exc.code, exc.read(), hdrs
    except Exception as exc:
        raise PaymentError(f"支付网关连接失败：{exc}", "gateway_unreachable", 502)


def _post_form(url: str, params: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes]:
    payload = urllib.parse.urlencode({k: str(v) for k, v in params.items() if v is not None}).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Accept": "application/json, text/plain, */*"}
    if extra_headers:
        headers.update(extra_headers)
    status, body, _ = _http("POST", url, payload, headers)
    return status, body


def _get(url: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes]:
    status, body, _ = _http("GET", url, None, headers)
    return status, body


def _json_loads(body: bytes, label: str = "支付网关") -> Dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception:
        raise PaymentError(f"{label}返回了无法解析的数据", "gateway_bad_response", 502)
    if not isinstance(data, dict):
        raise PaymentError(f"{label}返回格式异常", "gateway_bad_response", 502)
    return data


def _canonical(params: Dict[str, Any], exclude=("sign", "sign_type")) -> str:
    parts = []
    for key in sorted(params.keys()):
        if key in exclude:
            continue
        value = params[key]
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            continue
        text = str(value)
        if text == "":
            continue
        parts.append(f"{key}={text}")
    return "&".join(parts)


def _pem_candidates(text: str, private: bool) -> list:
    raw = (text or "").strip().replace("\\n", "\n")
    if not raw:
        return []
    if "BEGIN" in raw:
        candidates = [raw]
        if private and "RSA PRIVATE KEY" in raw:
            candidates.append(raw.replace("RSA PRIVATE KEY", "PRIVATE KEY"))
        if private and "BEGIN PRIVATE KEY" in raw:
            candidates.append(raw.replace("PRIVATE KEY", "RSA PRIVATE KEY", 1))
        return candidates
    body = "".join(raw.split())
    wrapped = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    labels = ["PRIVATE KEY", "RSA PRIVATE KEY"] if private else ["PUBLIC KEY"]
    return [f"-----BEGIN {label}-----\n{wrapped}\n-----END {label}-----\n" for label in labels]


def _load_private_key(text: str):
    if not CRYPTO_OK:
        raise PaymentError("服务器缺少 cryptography 依赖，请执行 pip install cryptography", "server_dependency_missing", 500)
    last = None
    for candidate in _pem_candidates(text, private=True):
        try:
            return serialization.load_pem_private_key(candidate.encode("utf-8"), password=None)
        except Exception as exc:
            last = exc
    raise PaymentError(f"商户私钥格式错误：{last}", "invalid_private_key", 500)


def _load_public_key(text: str):
    if not CRYPTO_OK:
        raise PaymentError("服务器缺少 cryptography 依赖，请执行 pip install cryptography", "server_dependency_missing", 500)
    last = None
    for candidate in _pem_candidates(text, private=False):
        try:
            return serialization.load_pem_public_key(candidate.encode("utf-8"))
        except Exception as exc:
            last = exc
            try:
                return x509.load_pem_x509_certificate(candidate.encode("utf-8")).public_key()
            except Exception as cert_exc:
                last = cert_exc
    raise PaymentError(f"平台公钥格式错误：{last}", "invalid_public_key", 500)


def _rsa_sign(key, content: str) -> str:
    signature = key.sign(content.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


def _rsa_verify(public_key, content: str, signature_b64: str) -> bool:
    if not signature_b64:
        return False
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, content.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


def _key_material(value_name: str, path_name: str) -> str:
    path = env(path_name)
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read()
        except OSError as exc:
            raise PaymentError(f"无法读取密钥文件 {path}：{exc}", "key_file_unreadable", 500)
    value = env(value_name)
    if value.startswith("@"):
        try:
            with open(value[1:], "r", encoding="utf-8") as fh:
                return fh.read()
        except OSError as exc:
            raise PaymentError(f"无法读取密钥文件 {value[1:]}：{exc}", "key_file_unreadable", 500)
    return value


def _header(headers: Any, name: str) -> str:
    if not headers:
        return ""
    try:
        value = headers.get(name)
        if value:
            return str(value)
    except Exception:
        pass
    lname = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lname:
            return str(value)
    return ""


CHANNEL_LABELS = {"alipay": "支付宝", "wechat": "微信支付"}


class BaseProvider:
    name = "base"
    label = "支付通道"
    supported_channels: Tuple[str, ...] = ()
    auto_payout = False

    def configured(self) -> bool:
        return False

    def supports(self, channel: str) -> bool:
        return channel in self.supported_channels

    def create_deposit(self, order: Dict[str, Any], notify_url: str, return_url: str, client_ip: str) -> Dict[str, Any]:
        raise PaymentError("当前支付通道不支持充值", "provider_unsupported")

    def verify_notify(self, headers: Any, form: Dict[str, str], raw_body: bytes = b"") -> Dict[str, Any]:
        raise PaymentError("当前支付通道不支持回调", "provider_unsupported")

    def query_deposit(self, order: Dict[str, Any]) -> str:
        return "pending"

    def payout(self, withdrawal: Dict[str, Any]) -> Dict[str, Any]:
        return {"status": "unsupported", "error": "当前支付通道未配置自动代付"}

    def query_payout(self, withdrawal: Dict[str, Any]) -> Dict[str, Any]:
        return {"status": "unsupported"}


class DisabledProvider(BaseProvider):
    name = "disabled"
    label = "未配置"
    supported_channels = ("alipay", "wechat")

    def configured(self) -> bool:
        return False


class MockProvider(BaseProvider):
    """仅用于本地联调：PAY_PROVIDER=mock 时启用，不会自动开启。"""

    name = "mock"
    label = "模拟支付"
    supported_channels = ("alipay", "wechat")
    auto_payout = True

    def configured(self) -> bool:
        return True

    def create_deposit(self, order, notify_url, return_url, client_ip):
        return {
            "mode": "mock",
            "payUrl": f"{return_url.split('/?')[0]}/api/pay/mock/checkout?order_id={urllib.parse.quote(order['id'])}",
            "raw": {"mock": True},
        }

    def verify_notify(self, headers, form, raw_body=b""):
        return {
            "ok": True,
            "paid": True,
            "outTradeNo": form.get("out_trade_no", ""),
            "amount": form.get("money") or form.get("amount"),
            "tradeNo": "MOCK" + secrets.token_hex(6).upper(),
            "raw": dict(form),
        }

    def query_deposit(self, order):
        return "pending"

    def payout(self, withdrawal):
        return {"status": "paid", "transferNo": "MOCKWD" + secrets.token_hex(6).upper(), "raw": {"mock": True}}

    def query_payout(self, withdrawal):
        return {"status": "paid", "transferNo": withdrawal.get("transferNo") or "MOCK"}


# ---------------------------------------------------------------------------
# 易支付 / Epay
# ---------------------------------------------------------------------------

class EpayProvider(BaseProvider):
    name = "epay"
    label = "易支付"
    supported_channels = ("alipay", "wechat")

    def __init__(self):
        self.gateway = env("EPAY_GATEWAY").rstrip("/")
        self.pid = env("EPAY_PID")
        self.key = env("EPAY_KEY")
        self.version = (env("EPAY_VERSION") or ("v2" if self._private_key_text() else "v1")).lower()
        self._private_key_cache = None
        self._platform_public_key_cache = None
        self._platform_public_key_loaded = False

    def _private_key_text(self) -> str:
        return _key_material("EPAY_PRIVATE_KEY", "EPAY_PRIVATE_KEY_PATH")

    def _platform_public_key_text(self) -> str:
        return _key_material("EPAY_PLATFORM_PUBLIC_KEY", "EPAY_PLATFORM_PUBLIC_KEY_PATH")

    def _private_key(self):
        if self._private_key_cache is None:
            text = self._private_key_text()
            if text:
                self._private_key_cache = _load_private_key(text)
        return self._private_key_cache

    def _platform_public_key(self):
        if not self._platform_public_key_loaded:
            self._platform_public_key_loaded = True
            text = self._platform_public_key_text()
            if text:
                self._platform_public_key_cache = _load_public_key(text)
        return self._platform_public_key_cache

    def configured(self) -> bool:
        if not (self.gateway and self.pid):
            return False
        if self.version == "v2":
            return bool(self._private_key_text() and self._platform_public_key_text())
        return bool(self.key)

    @property
    def auto_payout(self) -> bool:
        return self.version == "v2"

    def _channel_type(self, channel: str, for_transfer: bool = False) -> str:
        if channel == "alipay":
            return "alipay"
        if for_transfer:
            return env("EPAY_WECHAT_TRANSFER_TYPE", "wechat")
        return env("EPAY_WECHAT_PAY_TYPE", "wxpay")

    def _sign_params(self, params: Dict[str, Any], with_timestamp: bool) -> Dict[str, str]:
        out = {k: str(v) for k, v in params.items() if v is not None and str(v) != ""}
        if self.version == "v2":
            if with_timestamp:
                out["timestamp"] = str(int(time.time()))
            out["sign_type"] = "RSA"
            out["sign"] = _rsa_sign(self._private_key(), _canonical(out))
        else:
            out["sign_type"] = "MD5"
            out["sign"] = hashlib.md5((_canonical(out) + self.key).encode("utf-8")).hexdigest()
        return out

    def _verify_signed(self, data: Dict[str, Any], require_key: bool = False) -> bool:
        sign_type = str(data.get("sign_type") or "").upper()
        signature = str(data.get("sign") or "")
        if self.version == "v2":
            if sign_type not in ("", "RSA"):
                raise PaymentError("易支付 V2 签名类型不匹配", "invalid_signature", 400)
            pub = self._platform_public_key()
            if pub is None:
                if require_key:
                    raise PaymentError("未配置 EPAY_PLATFORM_PUBLIC_KEY，无法校验易支付 V2 回调签名", "provider_not_configured", 500)
                return True
            if not _rsa_verify(pub, _canonical(data), signature):
                raise PaymentError("易支付签名校验失败", "invalid_signature", 400)
            return True
        # V1 固定使用 MD5，禁止通过伪造 sign_type=RSA 绕过验签。
        if sign_type not in ("", "MD5"):
            raise PaymentError("易支付 V1 签名类型不匹配", "invalid_signature", 400)
        expected = hashlib.md5((_canonical(data) + self.key).encode("utf-8")).hexdigest()
        if not hmac_compare(expected, signature):
            raise PaymentError("易支付签名校验失败", "invalid_signature", 400)
        return True

    def _v2_request(self, path: str, params: Dict[str, Any], require_platform_key: bool = False) -> Dict[str, Any]:
        signed = self._sign_params(params, with_timestamp=True)
        status, body = _post_form(self.gateway + path, signed)
        data = _json_loads(body)
        if self.version == "v2" and not data.get("sign"):
            raise PaymentError("易支付响应缺少签名", "invalid_signature", 400)
        if data.get("sign"):
            self._verify_signed(data, require_key=require_platform_key)
        return data

    @staticmethod
    def _pay_info_url(pay_info: Any) -> str:
        if isinstance(pay_info, str):
            return pay_info
        if isinstance(pay_info, dict):
            for key in ("url", "payurl", "pay_url", "qr_code", "code_url", "qrcode", "urlscheme"):
                value = pay_info.get(key)
                if isinstance(value, str) and value:
                    return value
        return ""

    def create_deposit(self, order, notify_url, return_url, client_ip):
        channel = order["channel"]
        base_params = {
            "pid": self.pid,
            "type": self._channel_type(channel),
            "out_trade_no": order["id"],
            "notify_url": notify_url,
            "return_url": return_url,
            "name": order.get("subject") or "赏金女王充值",
            "money": money_str(order["amount"]),
            "clientip": client_ip or "127.0.0.1",
        }
        if self.version == "v2":
            base_params["method"] = env("EPAY_PAY_METHOD", "scan")
            data = self._v2_request("/api.php?s=pay/create", base_params)
            code = str(data.get("code"))
            if code not in ("0", "1"):
                raise PaymentError(str(data.get("msg") or "易支付下单失败"), "epay_create_failed", 502)
            pay_info = data.get("pay_info")
            pay_url = self._pay_info_url(pay_info) or str(data.get("payurl") or data.get("url") or "")
            if not pay_url:
                raise PaymentError("易支付未返回支付链接", "epay_create_failed", 502)
            return {
                "mode": "qrcode",
                "payUrl": pay_url,
                "qrData": pay_url,
                "tradeNo": str(data.get("trade_no") or ""),
                "raw": data,
            }

        signed = self._sign_params(base_params, with_timestamp=False)
        status, body = _post_form(self.gateway + "/mapi.php", signed)
        data = _json_loads(body)
        if str(data.get("code")) not in ("0", "1"):
            raise PaymentError(str(data.get("msg") or "易支付下单失败"), "epay_create_failed", 502)
        payurl = str(data.get("payurl") or data.get("url") or "")
        qrcode = str(data.get("qrcode") or "")
        pay_info = self._pay_info_url(data.get("pay_info"))
        payurl = payurl or pay_info
        if not payurl and not qrcode:
            raise PaymentError("易支付未返回支付链接或二维码", "epay_create_failed", 502)
        qr_data = ""
        qr_image = ""
        lower_qr = qrcode.lower()
        if qrcode.startswith("data:image") or any(lower_qr.split("?")[0].endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".webp", ".gif")):
            qr_image = qrcode
        elif qrcode:
            qr_data = qrcode
        if not qr_data and payurl:
            qr_data = payurl
        return {
            "mode": "qrcode",
            "payUrl": payurl or qrcode,
            "qrData": qr_data,
            "qrImage": qr_image,
            "tradeNo": str(data.get("trade_no") or ""),
            "raw": data,
        }

    def query_deposit(self, order):
        order_id = order["id"]
        try:
            if self.version == "v2":
                data = self._v2_request("/api.php?s=pay/query", {"pid": self.pid, "out_trade_no": order_id})
                return "paid" if str(data.get("status")) == "1" else ("pending" if str(data.get("code")) == "0" else "pending")
            query = urllib.parse.urlencode({"act": "order", "pid": self.pid, "key": self.key, "out_trade_no": order_id})
            status, body = _get(self.gateway + "/api.php?" + query)
            data = _json_loads(body)
            if str(data.get("status")) == "1":
                return "paid"
            return "pending"
        except PaymentError:
            return "pending"

    def verify_notify(self, headers, form, raw_body=b""):
        params = {str(k): str(v) for k, v in (form or {}).items()}
        if self.version == "v2":
            self._verify_signed(params, require_key=True)
        else:
            self._verify_signed(params, require_key=False)
        pid = str(params.get("pid") or "")
        if pid and pid != str(self.pid):
            raise PaymentError("易支付回调商户号不匹配", "invalid_notify", 400)
        paid = str(params.get("trade_status") or "").upper() == "TRADE_SUCCESS" or str(params.get("status") or "") == "1"
        return {
            "ok": True,
            "paid": paid,
            "outTradeNo": str(params.get("out_trade_no") or ""),
            "amount": params.get("money"),
            "tradeNo": str(params.get("trade_no") or ""),
            "raw": params,
        }

    def payout(self, withdrawal):
        if self.version != "v2":
            return {"status": "unsupported", "error": "易支付 V1 未配置自动代付，请由后台审核打款或升级 V2"}
        params = {
            "pid": self.pid,
            "type": self._channel_type(withdrawal["channel"], for_transfer=True),
            "out_biz_no": withdrawal["id"],
            "account": withdrawal.get("account", ""),
            "name": withdrawal.get("realName", ""),
            "money": money_str(withdrawal.get("netAmount", withdrawal["amount"])),
            "remark": env("EPAY_TRANSFER_REMARK", "赏金女王提现"),
        }
        data = self._v2_request("/api.php?s=transfer/submit", params)
        code = str(data.get("code"))
        if code not in ("0", "1"):
            return {"status": "failed", "error": str(data.get("msg") or "易支付代付失败"), "raw": data}
        st = str(data.get("status"))
        mapped = "paid" if st == "1" else ("failed" if st == "2" else "processing")
        return {
            "status": mapped,
            "transferNo": str(data.get("orderid") or data.get("order_id") or ""),
            "error": str(data.get("msg") or "") if mapped == "failed" else "",
            "raw": data,
        }

    def query_payout(self, withdrawal):
        if self.version != "v2":
            return {"status": "unsupported"}
        last_error = ""
        for key in ("out_biz_no", "out_transfer_no"):
            try:
                data = self._v2_request("/api.php?s=transfer/query", {"pid": self.pid, key: withdrawal["id"]})
                if str(data.get("code")) not in ("0", "1"):
                    last_error = str(data.get("msg") or "")
                    continue
                st = str(data.get("status"))
                mapped = "paid" if st == "1" else ("failed" if st == "2" else "processing")
                return {
                    "status": mapped,
                    "transferNo": str(data.get("orderid") or data.get("order_id") or withdrawal.get("transferNo") or ""),
                    "error": str(data.get("msg") or "") if mapped == "failed" else "",
                    "raw": data,
                }
            except PaymentError as exc:
                last_error = exc.message
        return {"status": "processing", "error": last_error}


def hmac_compare(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(str(a), str(b))


# ---------------------------------------------------------------------------
# 支付宝官方开放平台
# ---------------------------------------------------------------------------

class AlipayProvider(BaseProvider):
    name = "alipay"
    label = "支付宝官方"
    supported_channels = ("alipay",)
    auto_payout = True

    def __init__(self):
        self.app_id = env("ALIPAY_APP_ID")
        self.gateway = env("ALIPAY_GATEWAY", "https://openapi.alipay.com/gateway.do").rstrip("/")
        self.private_key_text = _key_material("ALIPAY_PRIVATE_KEY", "ALIPAY_PRIVATE_KEY_PATH")
        self.public_key_text = _key_material("ALIPAY_PUBLIC_KEY", "ALIPAY_PUBLIC_KEY_PATH")
        self._private_key = _load_private_key(self.private_key_text) if self.private_key_text else None
        self._public_key = _load_public_key(self.public_key_text) if self.public_key_text else None
        self.verify_response = env("ALIPAY_VERIFY_RESPONSE", "1") not in ("0", "false", "False")

    def configured(self) -> bool:
        return bool(self.app_id and self.private_key_text and self.public_key_text)

    def _request(self, method: str, biz_content: Dict[str, Any], notify_url: str = "", return_url: str = "") -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "app_id": self.app_id,
            "method": method,
            "format": "JSON",
            "charset": "utf-8",
            "sign_type": "RSA2",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "version": "1.0",
            "biz_content": json.dumps(biz_content, ensure_ascii=False, separators=(",", ":")),
        }
        if notify_url:
            params["notify_url"] = notify_url
        if return_url:
            params["return_url"] = return_url
        params["sign"] = _rsa_sign(self._private_key, _canonical(params))
        status, body = _post_form(self.gateway, params)
        text = body.decode("utf-8", "replace")
        try:
            data = json.loads(text)
        except Exception:
            raise PaymentError("支付宝网关返回了无法解析的数据", "alipay_bad_response", 502)
        key = method.replace(".", "_") + "_response"
        resp = data.get(key)
        if not isinstance(resp, dict):
            raise PaymentError(f"支付宝网关返回异常（HTTP {status}）", "alipay_bad_response", 502)
        if self.verify_response and self._public_key and data.get("sign"):
            raw_resp = _extract_json_object(text, key)
            if raw_resp is None or not _rsa_verify(self._public_key, raw_resp, str(data.get("sign"))):
                raise PaymentError("支付宝响应签名校验失败", "alipay_invalid_response_sign", 502)
        if str(resp.get("code")) != "10000":
            msg = resp.get("sub_msg") or resp.get("msg") or "支付宝接口调用失败"
            raise PaymentError(str(msg), "alipay_api_error", 502)
        return resp

    def create_deposit(self, order, notify_url, return_url, client_ip):
        resp = self._request(
            "alipay.trade.precreate",
            {
                "out_trade_no": order["id"],
                "total_amount": money_str(order["amount"]),
                "subject": order.get("subject") or "赏金女王充值",
                "timeout_express": env("ALIPAY_ORDER_TIMEOUT", "30m"),
            },
            notify_url=notify_url,
        )
        qr_code = str(resp.get("qr_code") or "")
        if not qr_code:
            raise PaymentError("支付宝未返回收款二维码", "alipay_create_failed", 502)
        return {"mode": "qrcode", "payUrl": "", "qrData": qr_code, "tradeNo": "", "raw": resp}

    def query_deposit(self, order):
        try:
            resp = self._request("alipay.trade.query", {"out_trade_no": order["id"]})
            if str(resp.get("trade_status")) in ("TRADE_SUCCESS", "TRADE_FINISHED"):
                return "paid"
            if str(resp.get("trade_status")) == "TRADE_CLOSED":
                return "failed"
        except PaymentError:
            pass
        return "pending"

    def verify_notify(self, headers, form, raw_body=b""):
        params = {str(k): str(v) for k, v in (form or {}).items()}
        sign = params.pop("sign", "")
        params.pop("sign_type", None)
        if not _rsa_verify(self._public_key, _canonical(params), sign):
            raise PaymentError("支付宝回调签名校验失败", "invalid_signature", 400)
        if str(params.get("app_id") or "") != self.app_id:
            raise PaymentError("支付宝回调 app_id 不匹配", "invalid_notify", 400)
        return {
            "ok": True,
            "paid": str(params.get("trade_status") or "") in ("TRADE_SUCCESS", "TRADE_FINISHED"),
            "outTradeNo": str(params.get("out_trade_no") or ""),
            "amount": params.get("total_amount"),
            "tradeNo": str(params.get("trade_no") or ""),
            "raw": params,
        }

    def payout(self, withdrawal):
        biz = {
            "out_biz_no": withdrawal["id"],
            "trans_amount": money_str(withdrawal.get("netAmount", withdrawal["amount"])),
            "product_code": "TRANS_ACCOUNT_NO_PWD",
            "biz_scene": "DIRECT_TRANSFER",
            "order_title": env("ALIPAY_TRANSFER_TITLE", "赏金女王提现"),
            "payee_info": {
                "identity": withdrawal.get("account", ""),
                "identity_type": env("ALIPAY_PAYEE_IDENTITY_TYPE", "ALIPAY_LOGON_ID"),
                "name": withdrawal.get("realName", ""),
            },
            "remark": env("ALIPAY_TRANSFER_REMARK", "账户余额提现"),
        }
        try:
            resp = self._request("alipay.fund.trans.uni.transfer", biz)
        except PaymentError as exc:
            return {"status": "failed", "error": exc.message}
        st = str(resp.get("status") or "").upper()
        mapped = "paid" if st == "SUCCESS" else ("failed" if st == "FAIL" else "processing")
        return {
            "status": mapped,
            "transferNo": str(resp.get("order_id") or resp.get("out_biz_no") or ""),
            "error": str(resp.get("fail_reason") or "") if mapped == "failed" else "",
            "raw": resp,
        }

    def query_payout(self, withdrawal):
        try:
            resp = self._request(
                "alipay.fund.trans.common.query",
                {
                    "out_biz_no": withdrawal["id"],
                    "product_code": "TRANS_ACCOUNT_NO_PWD",
                    "biz_scene": "DIRECT_TRANSFER",
                },
            )
        except PaymentError as exc:
            return {"status": "processing", "error": exc.message}
        st = str(resp.get("status") or "").upper()
        mapped = "paid" if st == "SUCCESS" else ("failed" if st == "FAIL" else "processing")
        return {
            "status": mapped,
            "transferNo": str(resp.get("order_id") or withdrawal.get("transferNo") or ""),
            "error": str(resp.get("fail_reason") or "") if mapped == "failed" else "",
            "raw": resp,
        }


def _extract_json_object(text: str, key: str) -> Optional[str]:
    marker = f'"{key}"'
    start = text.find(marker)
    if start < 0:
        return None
    brace = text.find("{", start)
    if brace < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for idx in range(brace, len(text)):
        ch = text[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace:idx + 1]
    return None


# ---------------------------------------------------------------------------
# 微信支付官方 API v3
# ---------------------------------------------------------------------------

class WechatProvider(BaseProvider):
    name = "wechat"
    label = "微信支付官方"
    supported_channels = ("wechat",)
    auto_payout = True

    def __init__(self):
        self.app_id = env("WECHAT_APP_ID")
        self.mch_id = env("WECHAT_MCH_ID")
        self.api_v3_key = env("WECHAT_API_V3_KEY")
        self.mch_serial_no = env("WECHAT_MCH_SERIAL_NO")
        self.private_key_text = _key_material("WECHAT_MCH_PRIVATE_KEY", "WECHAT_MCH_PRIVATE_KEY_PATH")
        self.platform_key_text = _key_material("WECHAT_PLATFORM_PUBLIC_KEY", "WECHAT_PLATFORM_PUBLIC_KEY_PATH")
        self.api_base = env("WECHAT_API_BASE", "https://api.mch.weixin.qq.com").rstrip("/")
        self._private_key = _load_private_key(self.private_key_text) if self.private_key_text else None
        self._platform_key = _load_public_key(self.platform_key_text) if self.platform_key_text else None

    def configured(self) -> bool:
        return bool(self.app_id and self.mch_id and self.mch_serial_no and self.private_key_text and len(self.api_v3_key.encode("utf-8")) == 32)

    def _authorization(self, method: str, path_with_query: str, body_text: str) -> str:
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        message = f"{method}\n{path_with_query}\n{timestamp}\n{nonce}\n{body_text}\n"
        signature = _rsa_sign(self._private_key, message)
        return (
            'WECHATPAY2-SHA256-RSA2048 '
            f'mchid="{self.mch_id}",nonce_str="{nonce}",signature="{signature}",'
            f'timestamp="{timestamp}",serial_no="{self.mch_serial_no}"'
        )

    def _request(self, method: str, path_with_query: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body_text = json.dumps(body, ensure_ascii=False, separators=(",", ":")) if body is not None else ""
        headers = {
            "Authorization": self._authorization(method, path_with_query, body_text),
            "Accept": "application/json",
            "User-Agent": "QueenOfBounty/1.0",
        }
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        status, resp_body, _ = _http(
            method,
            self.api_base + path_with_query,
            body_text.encode("utf-8") if body is not None else None,
            headers,
        )
        if status >= 400:
            msg = "微信支付接口调用失败"
            try:
                err = json.loads(resp_body.decode("utf-8"))
                msg = err.get("message") or err.get("detail") or msg
            except Exception:
                pass
            raise PaymentError(str(msg), "wechat_api_error", 502)
        if not resp_body:
            return {}
        return _json_loads(resp_body, "微信支付")

    def create_deposit(self, order, notify_url, return_url, client_ip):
        cents = int((to_money(order["amount"]) * 100).to_integral_value())
        resp = self._request(
            "POST",
            "/v3/pay/transactions/native",
            {
                "appid": self.app_id,
                "mchid": self.mch_id,
                "description": order.get("subject") or "赏金女王充值",
                "out_trade_no": order["id"],
                "notify_url": notify_url,
                "amount": {"total": cents, "currency": "CNY"},
            },
        )
        code_url = str(resp.get("code_url") or "")
        if not code_url:
            raise PaymentError("微信支付未返回收款二维码链接", "wechat_create_failed", 502)
        return {"mode": "qrcode", "payUrl": code_url, "qrData": code_url, "tradeNo": "", "raw": resp}

    def query_deposit(self, order):
        try:
            resp = self._request(
                "GET",
                f"/v3/pay/transactions/out-trade-no/{urllib.parse.quote(order['id'])}?mchid={urllib.parse.quote(self.mch_id)}",
            )
            if str(resp.get("trade_state")) == "SUCCESS":
                return "paid"
        except PaymentError:
            pass
        return "pending"

    def verify_notify(self, headers, form, raw_body=b""):
        if self._platform_key is not None:
            timestamp = _header(headers, "Wechatpay-Timestamp")
            nonce = _header(headers, "Wechatpay-Nonce")
            signature = _header(headers, "Wechatpay-Signature")
            body_text = raw_body.decode("utf-8", "replace") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)
            if not _rsa_verify(self._platform_key, f"{timestamp}\n{nonce}\n{body_text}\n", signature):
                raise PaymentError("微信支付回调签名校验失败", "invalid_signature", 400)
        if not isinstance(raw_body, (bytes, bytearray)) or not raw_body:
            raise PaymentError("微信支付回调内容为空", "invalid_notify", 400)
        data = _json_loads(bytes(raw_body), "微信支付回调")
        if not CRYPTO_OK:
            raise PaymentError("服务器缺少 cryptography 依赖，无法解密微信支付回调", "server_dependency_missing", 500)
        resource = data.get("resource") or {}
        try:
            plaintext = AESGCM(self.api_v3_key.encode("utf-8")).decrypt(
                str(resource.get("nonce") or "").encode("utf-8"),
                base64.b64decode(str(resource.get("ciphertext") or "")),
                str(resource.get("associated_data") or "").encode("utf-8"),
            )
            obj = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise PaymentError(f"微信支付回调解密失败：{exc}", "invalid_notify", 400)
        if str(data.get("event_type")) != "TRANSACTION.SUCCESS":
            return {"ok": True, "paid": False, "outTradeNo": str(obj.get("out_trade_no") or ""), "amount": None, "tradeNo": "", "raw": obj}
        return {
            "ok": True,
            "paid": str(obj.get("trade_state") or "") == "SUCCESS",
            "outTradeNo": str(obj.get("out_trade_no") or ""),
            "amount": format(Decimal(int((obj.get("amount") or {}).get("total") or 0)) / Decimal(100), ".2f"),
            "tradeNo": str(obj.get("transaction_id") or ""),
            "raw": obj,
        }

    def payout(self, withdrawal):
        cents = int((to_money(withdrawal.get("netAmount", withdrawal["amount"])) * 100).to_integral_value())
        openid = str(withdrawal.get("account") or "").strip()
        if not openid:
            return {"status": "failed", "error": "缺少微信 OpenID"}
        batch_no = withdrawal["id"]
        detail_no = (batch_no + "D1")[:32]
        try:
            resp = self._request(
                "POST",
                "/v3/transfer/batches",
                {
                    "appid": self.app_id,
                    "out_batch_no": batch_no,
                    "batch_name": env("WECHAT_TRANSFER_BATCH_NAME", "赏金女王提现"),
                    "batch_remark": env("WECHAT_TRANSFER_REMARK", "用户提现"),
                    "total_amount": cents,
                    "total_num": 1,
                    "transfer_detail_list": [
                        {
                            "out_detail_no": detail_no,
                            "transfer_amount": cents,
                            "transfer_remark": env("WECHAT_TRANSFER_REMARK", "用户提现"),
                            "openid": openid,
                        }
                    ],
                },
            )
        except PaymentError as exc:
            return {"status": "failed", "error": exc.message}
        return {
            "status": "processing",
            "transferNo": str(resp.get("batch_id") or batch_no),
            "raw": resp,
        }

    def query_payout(self, withdrawal):
        try:
            resp = self._request("GET", f"/v3/transfer/batches/out-batch-no/{urllib.parse.quote(withdrawal['id'])}")
        except PaymentError as exc:
            return {"status": "processing", "error": exc.message}
        details = resp.get("transfer_detail_list") or []
        detail_status = ""
        if details and isinstance(details[0], dict):
            detail_status = str(details[0].get("detail_status") or details[0].get("status") or "").upper()
        batch_status = str((resp.get("transfer_batch") or {}).get("batch_status") or resp.get("batch_status") or "").upper()
        if detail_status in ("SUCCESS", "SUCCESSFULLY"):
            mapped = "paid"
        elif detail_status in ("FAIL", "FAILED", "CANCELLED") or batch_status in ("FAILED", "CANCELLED", "CLOSED"):
            mapped = "failed"
        else:
            mapped = "processing"
        return {
            "status": mapped,
            "transferNo": str(resp.get("batch_id") or withdrawal.get("transferNo") or ""),
            "error": str((details[0] if details and isinstance(details[0], dict) else {}).get("fail_reason") or "") if mapped == "failed" else "",
            "raw": resp,
        }


# ---------------------------------------------------------------------------
# 通道选择与前端配置
# ---------------------------------------------------------------------------

PROVIDER_CLASSES = {
    "epay": EpayProvider,
    "alipay": AlipayProvider,
    "wechat": WechatProvider,
    "mock": MockProvider,
    "disabled": DisabledProvider,
}


def get_provider(name: str) -> BaseProvider:
    cls = PROVIDER_CLASSES.get((name or "").lower())
    if not cls:
        return DisabledProvider()
    return cls()


def _provider_works(name: str, channel: str) -> bool:
    try:
        provider = get_provider(name)
        return provider.configured() and provider.supports(channel)
    except PaymentError:
        return False


def resolve_provider_name(channel: str) -> str:
    if channel not in CHANNEL_LABELS:
        return "disabled"
    override = env("ALIPAY_PROVIDER" if channel == "alipay" else "WECHAT_PROVIDER").lower()
    raw = override or env("PAY_PROVIDER", "auto").lower() or "auto"
    if raw == "auto":
        candidates = ["epay", "alipay" if channel == "alipay" else "wechat"]
        for candidate in candidates:
            if _provider_works(candidate, channel):
                return candidate
        return "disabled"
    if raw == "official":
        raw = "alipay" if channel == "alipay" else "wechat"
    if raw not in PROVIDER_CLASSES:
        return "disabled"
    if raw == "mock":
        return "mock"
    return raw if _provider_works(raw, channel) else "disabled"


def _channel_ui(channel: str, provider: BaseProvider) -> Dict[str, Any]:
    is_wechat = channel == "wechat"
    if provider.name == "alipay":
        return {
            "accountLabel": "支付宝账号",
            "accountHint": "填写收款支付宝账号（手机号或邮箱），需与真实姓名一致",
            "requiresName": True,
        }
    if provider.name == "wechat":
        return {
            "accountLabel": "微信 OpenID",
            "accountHint": "微信支付「商家转账」要求填写该用户在本应用下的 OpenID",
            "requiresName": False,
        }
    if provider.name == "epay":
        if is_wechat:
            return {
                "accountLabel": "微信收款账号 / OpenID",
                "accountHint": "按易支付通道要求填写微信收款账号、OpenID 或手机号",
                "requiresName": True,
            }
        return {
            "accountLabel": "支付宝账号",
            "accountHint": "填写收款支付宝账号（手机号或邮箱），需与真实姓名一致",
            "requiresName": True,
        }
    return {"accountLabel": "收款账号", "accountHint": "填写收款账号", "requiresName": False}


def get_public_config() -> Dict[str, Any]:
    deposit_min = env_float("DEPOSIT_MIN", 10.0)
    deposit_max = env_float("DEPOSIT_MAX", 50000.0)
    withdraw_min = env_float("WITHDRAW_MIN", 10.0)
    withdraw_max = env_float("WITHDRAW_MAX", 50000.0)
    withdraw_fee_pct = env_float("WITHDRAW_FEE_PCT", 0.0)
    withdraw_enabled = env("WITHDRAW_ENABLED", "1") not in ("0", "false", "False")
    auto_allowed = env("WITHDRAW_AUTO", "1") not in ("0", "false", "False")
    channels: Dict[str, Any] = {}
    for channel, label in CHANNEL_LABELS.items():
        name = resolve_provider_name(channel)
        provider = get_provider(name)
        enabled = name != "disabled" and provider.configured() and provider.supports(channel)
        ui = _channel_ui(channel, provider)
        auto_payout = bool(enabled and auto_allowed and provider.auto_payout)
        channels[channel] = {
            "key": channel,
            "label": label,
            "enabled": enabled,
            "provider": name,
            "providerLabel": provider.label,
            "deposit": {
                "enabled": enabled,
                "min": deposit_min,
                "max": deposit_max,
            },
            "withdraw": {
                "enabled": bool(enabled and withdraw_enabled),
                "min": withdraw_min,
                "max": withdraw_max,
                "feePct": withdraw_fee_pct,
                "autoPayout": auto_payout,
                "manualReview": bool(enabled and withdraw_enabled and not auto_payout),
                **ui,
            },
        }
    any_enabled = any(c["deposit"]["enabled"] for c in channels.values())
    return {
        "ok": True,
        "enabled": any_enabled,
        "mode": env("PAY_PROVIDER", "auto"),
        "mock": any(env(name, "").lower() == "mock" for name in ("PAY_PROVIDER", "ALIPAY_PROVIDER", "WECHAT_PROVIDER")),
        "channels": channels,
        "withdraw": {
            "min": withdraw_min,
            "max": withdraw_max,
            "feePct": withdraw_fee_pct,
            "enabled": bool(any_enabled and withdraw_enabled),
            "auto": auto_allowed,
            "minDeposit": max(0.0, env_float("WITHDRAW_MIN_DEPOSIT", 10.0)),
        },
    }
