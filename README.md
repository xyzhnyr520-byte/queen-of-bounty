<div align="center">
  <img src="docs/screenshot-main.jpg" alt="游戏主界面" width="300" />
  <img src="docs/screenshot-free-spins.jpg" alt="免费旋转" width="300" />
  <br />
  <img src="docs/social-preview.jpg" alt="Queen of Bounty preview" width="100%" />
  <h1>Queen of Bounty · 赏金女王</h1>
  <p><strong>PixiJS 老虎机 · Python 后端 · 支付通道适配 · 运营后台</strong></p>
  <p>
    <img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="GPL-3.0" />
    <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python" />
    <img src="https://img.shields.io/badge/PixiJS-7.4.2-e31b5d?logo=pixijs&logoColor=white" alt="PixiJS" />
    <img src="https://img.shields.io/badge/tests-13%20passed-brightgreen" alt="13 tests passed" />
  </p>
</div>

## English Overview

**Queen of Bounty** is a self-hosted 5×3 slot machine web application: a PixiJS v7 WebGL front end, a dependency-light Python backend, multi-user accounts, deposit/withdraw order flows, verified payment callbacks, an admin console and a regression suite. Payment adapters cover Epay V1/V2, Alipay, WeChat Pay V3 and a local mock provider.

The repository contains the full source, documentation, Docker/systemd deployment files and the test suite; the built archive is published as a Release asset instead of being committed to the source tree.

## 项目亮点

- **完整可运行**：5×3 盘面、20 条赔付线、连消掉落、免费旋转、买免费与本地音视频素材，打开即玩。
- **支付层可插拔**：`payments.py` 统一封装易支付 V1（MD5）/ V2（RSA）、支付宝官方、微信支付 V3 与本地 Mock。
- **真实订单流程**：充值下单、异步回调验签、金额核对、幂等入账、提现冻结、失败退款、后台补单与人工审核。
- **运营后台**：多账号管理、充值/提现订单、结算统计、余额调整、远程指令与操作审计。
- **自动回归测试**：13 项测试覆盖支付签名、金额校验、幂等、退款、后台操作、DOM/JS 语法与禁用词检查。
- **轻量部署**：Python 标准库 HTTP 服务 + `cryptography`；Docker、systemd 与 Caddy 示例齐全。

## 架构

![Architecture](docs/architecture.svg)

## 目录

- [English Overview](#english-overview)
- [项目亮点](#项目亮点)
- [架构](#架构)
- [1. 快速启动](#1-快速启动)
- [2. 业务规则](#2-业务规则)
- [3. 支付通道配置](#3-支付通道配置)
- [4. 接口速查](#4-接口速查)
- [5. 目录结构](#5-目录结构)
- [6. 回归测试](#6-回归测试)
- [7. 运维与安全](#7-运维与安全)
- [8. License](#8-license)

---

## 1. 快速启动

### 方式 A：本机 / 服务器直接运行

```bash
cd queen-of-bounty
python3 -m pip install -r requirements.txt
cp .env.example .env
# 编辑 .env：至少设置 ADMIN_PASS、PUBLIC_BASE_URL 与支付通道参数
python3 server.py
```

- 玩家前台：`http://<host>:8765/`
- 运营后台：`http://<host>:8765/admin`（密码由 `ADMIN_PASS` 指定，默认 `888888`，上线前务必修改）
- 健康检查：`GET /api/health`

### 方式 B：Docker

```bash
docker build -t queen-of-bounty .
docker run -d --name queen-of-bounty \
  --env-file .env \
  -p 8765:8765 \
  -v $(pwd)/data:/app/data \
  --restart unless-stopped \
  queen-of-bounty
```

### 方式 C：Ubuntu + systemd + Caddy

1. 将本目录放到 `/opt/queen-of-bounty/`，配置 `.env`。
2. `/etc/systemd/system/queen-of-bounty.service`：

```ini
[Unit]
Description=Queen of Bounty Server
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/queen-of-bounty
EnvironmentFile=/opt/queen-of-bounty/.env
ExecStart=/usr/bin/python3 /opt/queen-of-bounty/server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

3. `systemctl daemon-reload && systemctl enable --now queen-of-bounty`
4. Caddy 反向代理（支付回调必须走公网 HTTPS）：

```caddyfile
game.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8765
}
```

---

## 2. 业务规则

| 项目 | 默认值 | 环境变量 |
| :--- | :--- | :--- |
| 注册赠送 | ¥5.00 | `WELCOME_BONUS=5` |
| 提现门槛 | 累计充值满 ¥10.00 | `WITHDRAW_MIN_DEPOSIT=10` |
| 单笔充值 | ¥10 ~ ¥50,000 | `DEPOSIT_MIN` / `DEPOSIT_MAX` |
| 单笔提现 | ¥10 ~ ¥50,000 | `WITHDRAW_MIN` / `WITHDRAW_MAX` |
| 提现手续费 | 0% | `WITHDRAW_FEE_PCT` |
| 同时处理中的提现 | 最多 1 笔 | `WITHDRAW_MAX_PENDING` |
| 单日提现上限 | ¥100,000 | `WITHDRAW_DAILY_MAX` |
| 充值订单有效期 | 30 分钟 | `PAY_ORDER_TTL_MIN` |

- 注册赠送 ¥5.00 计入账户余额。
- 提现前必须累计充值满 ¥10.00（只统计已支付充值订单，不含注册赠送、后台调账）。
- 提现时先冻结余额；通道打款成功则完成，通道失败或后台驳回则原路退回余额。
- 支付回调验签、金额核对、幂等入账；重复回调不会重复加钱。

---

## 3. 支付通道配置

`.env` 中的 `PAY_PROVIDER` 决定全局默认通道，也可用 `ALIPAY_PROVIDER`、`WECHAT_PROVIDER` 分别指定：

| 值 | 说明 |
| :--- | :--- |
| `auto` | 自动检测：优先易支付，其次支付宝/微信官方 |
| `epay` | 易支付（支付宝 + 微信支付） |
| `alipay` | 支付宝官方 |
| `wechat` | 微信支付官方 |
| `mock` | 本地联调通道（仅测试） |
| `disabled` | 关闭支付 |

### 3.1 易支付（推荐：一个通道同时接支付宝和微信）

**V2（RSA，支持自动充值 + 自动代付提现）**

```env
PAY_PROVIDER=epay
EPAY_VERSION=v2
EPAY_GATEWAY=https://pay.example.com
EPAY_PID=1001
EPAY_PRIVATE_KEY_PATH=/opt/queen-of-bounty/keys/epay_merchant_private.pem
EPAY_PLATFORM_PUBLIC_KEY_PATH=/opt/queen-of-bounty/keys/epay_platform_public.pem
# 可选：
# EPAY_PAY_METHOD=scan
# EPAY_WECHAT_PAY_TYPE=wxpay
# EPAY_WECHAT_TRANSFER_TYPE=wechat
```

- 充值创建：`POST {EPAY_GATEWAY}/api.php?s=pay/create`
- 充值查询：`POST {EPAY_GATEWAY}/api.php?s=pay/query`
- 代付提现：`POST {EPAY_GATEWAY}/api.php?s=transfer/submit`
- 代付查询：`POST {EPAY_GATEWAY}/api.php?s=transfer/query`
- 异步通知：`POST {PUBLIC_BASE_URL}/api/pay/notify/epay`，使用平台公钥验签。
- `EPAY_PRIVATE_KEY` / `EPAY_PLATFORM_PUBLIC_KEY` 也可直接写 PEM 文本（或 `@文件路径`）。

**V1（MD5，充值自动到账；提现进入后台人工审核）**

```env
PAY_PROVIDER=epay
EPAY_VERSION=v1
EPAY_GATEWAY=https://pay.example.com
EPAY_PID=1001
EPAY_KEY=你的MD5密钥
```

- 充值创建：`POST {EPAY_GATEWAY}/mapi.php`
- 充值查询：`GET {EPAY_GATEWAY}/api.php?act=order&...`
- 异步通知：`POST {PUBLIC_BASE_URL}/api/pay/notify/epay`，MD5 验签。
- 提现申请会创建订单并由管理员在后台「确认已打款 / 驳回并退款」。

### 3.2 支付宝官方（当面付 + 单笔转账）

```env
PAY_PROVIDER=alipay
ALIPAY_APP_ID=2021xxxxxxxxxxxx
ALIPAY_PRIVATE_KEY_PATH=/opt/queen-of-bounty/keys/alipay_app_private.pem
ALIPAY_PUBLIC_KEY_PATH=/opt/queen-of-bounty/keys/alipay_public.pem
# 可选：
# ALIPAY_GATEWAY=https://openapi.alipay.com/gateway.do
# ALIPAY_PAYEE_IDENTITY_TYPE=ALIPAY_LOGON_ID
# ALIPAY_VERIFY_RESPONSE=1
```

- 充值：`alipay.trade.precreate`（扫码支付）
- 查询：`alipay.trade.query`
- 提现：`alipay.fund.trans.uni.transfer`（单笔转账到支付宝账户）
- 提现查询：`alipay.fund.trans.common.query`
- 回调：`POST {PUBLIC_BASE_URL}/api/pay/notify/alipay`（RSA2 验签）
- 需要商户已开通当面付与单笔转账权限；收款账号需与实名姓名一致。

### 3.3 微信支付官方 V3（Native + 商家转账）

```env
PAY_PROVIDER=wechat
WECHAT_APP_ID=wx1234567890abcdef
WECHAT_MCH_ID=1900000001
WECHAT_MCH_SERIAL_NO=商户证书序列号
WECHAT_MCH_PRIVATE_KEY_PATH=/opt/queen-of-bounty/keys/wechat_mch_private.pem
WECHAT_API_V3_KEY=32位APIv3密钥
# 强烈建议配置，用于校验回调签名：
WECHAT_PLATFORM_PUBLIC_KEY_PATH=/opt/queen-of-bounty/keys/wechat_platform_public.pem
```

- 充值：`POST /v3/pay/transactions/native`（返回 `code_url`，前端显示二维码）
- 查询：`GET /v3/pay/transactions/out-trade-no/{out_trade_no}`
- 提现：`POST /v3/transfer/batches`（商家转账到零钱，需用户 OpenID）
- 提现查询：`GET /v3/transfer/batches/out-batch-no/{out_batch_no}`
- 回调：`POST {PUBLIC_BASE_URL}/api/pay/notify/wechat`（AES-256-GCM 解密）
- 微信提现表单的「收款账号」需填写该用户在本应用下的微信 OpenID；需在商户平台开通「商家转账」权限。
- 若配置了平台公钥，会校验 `Wechatpay-Signature`；未配置时仍通过 APIv3 密钥做 AES-GCM 认证解密。

### 3.4 本地联调 Mock 通道

```env
PAY_PROVIDER=mock
```

- 充值会返回一个模拟收银台链接，点击「确认模拟支付」后自动回调入账。
- 提现立即成功。
- 仅用于测试；生产环境请改为 `epay` / `alipay` / `wechat`。

### 3.5 公共必填项

```env
PUBLIC_BASE_URL=https://game.example.com
ADMIN_PASS=请改成强密码
```

- `PUBLIC_BASE_URL` 用于生成支付回调地址；必须外网可达并配置 HTTPS。
- 易支付回调路径：`/api/pay/notify/epay`
- 支付宝回调路径：`/api/pay/notify/alipay`
- 微信支付回调路径：`/api/pay/notify/wechat`

---

## 4. 接口速查

### 玩家端

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `POST` | `/api/auth/register` | 注册，自动赠送 ¥5.00，返回 14 天 Token |
| `POST` | `/api/auth/login` | 登录 |
| `GET` | `/api/public/state` | 同步余额、累计充值、配置、待执行指令 |
| `POST` | `/api/public/sync` | 同步游戏状态 |
| `GET` | `/api/pay/config` | 获取可用支付方式、限额、提现门槛 |
| `POST` | `/api/pay/deposit` | 创建充值订单（支付宝/微信） |
| `GET` | `/api/pay/order/<id>` | 查询充值订单状态；等待中会向通道查单 |
| `POST` | `/api/pay/withdraw` | 发起提现（校验累计充值 ≥ ¥10） |
| `GET` | `/api/pay/history` | 最近充值/提现记录 |
| `POST` | `/api/pay/notify/<provider>` | 支付异步回调（易支付/支付宝/微信/Mock） |

### 管理端（Header：`X-Admin-Token`）

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `POST` | `/api/admin/login` | 管理员登录 |
| `GET` | `/api/admin/state` | 玩家账号、余额、流水、运营参数 |
| `GET` | `/api/admin/payments` | 充值/提现订单、资金统计、支付配置 |
| `POST` | `/api/admin/payment/review` | 充值补单/关闭、提现确认打款/驳回退款/刷新通道状态 |
| `POST` | `/api/admin/cfg` | 修改运营参数 |
| `POST` | `/api/admin/cmd` | 余额调整、远程指令、广播 |
| `GET` | `/api/admin/download?type=full\|source\|data&token=...` | 下载完整包/源码包/数据备份 |

---

## 5. 目录结构

```text
queen-of-bounty/
├── README.md
├── LICENSE
├── .env.example
├── requirements.txt
├── server.py                     # HTTP 服务、账户、支付订单、提现、后台接口
├── payments.py                   # 易支付 V1/V2、支付宝、微信支付、Mock 适配
├── queen-of-bounty-pro.html      # 玩家前台（充值/提现弹窗、游戏、登录）
├── queen-of-bounty-admin.html    # 运营后台（账号、订单审核、参数）
├── manifest-bounty.json
├── Dockerfile / .dockerignore / render.yaml
├── docs/                         # 仓库预览图与架构图
├── tests/regression_test.py      # 全量回归测试（支付签名、充值提现、后台、静态检查）
└── assets/bounty-ai/             # 美术、音频、PixiJS、二维码库
```

---

## 6. 回归测试

```bash
python3 tests/regression_test.py
```

测试覆盖：源码禁用词扫描、DOM 引用完整性、内联 JS 语法、注册赠送 ¥5、累计充值满 ¥10 提现门槛、Mock 充值/提现、回调金额校验与幂等、后台补单/驳回退款/确认打款、易支付 V1/V2、支付宝官方、微信支付 V3 的签名验签与回调解密。

---

## 7. 运维与安全

- 上线前修改 `ADMIN_PASS`，并使用 HTTPS 反向代理。
- 不要把 `.env`、私钥、`data/` 目录提交到公开仓库；`.gitignore` 已排除。
- 备份 `data/gm_accounts_v2.json` 与 `data/.token_secret`；丢失 `.token_secret` 会导致所有登录 Token 失效。
- 支付回调必须公网可达；如使用 CDN/WAF，请放行 `/api/pay/notify/*` 的 POST。
- 当前游戏开奖与余额变动由浏览器端计算并通过 `/api/public/sync` 上报，服务端负责账户、支付账本与提现校验；如需更高资金安全等级，建议将开奖结算迁移到服务端后再开放大额提现。
- 请按经营所在地法律、支付机构与平台规则办妥相关资质后再开展真实资金业务。

---

## 8. License

本项目采用 **GNU General Public License v3.0** 开源，详见 [LICENSE](LICENSE)。

如果这个项目对你有帮助，欢迎 Star、Fork 或提交 Issue。
