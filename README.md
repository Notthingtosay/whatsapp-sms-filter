# WhatsApp 防诈短信过滤规则（Simply Filter SMS）

面向 iPhone 开源短信过滤 App **[Simply Filter SMS](https://github.com/adibendahan/SimplyFilterSMS-iOS)**（v4.0+）的社区规则列表，专门拦截港台/繁简中文假冒 WhatsApp 账号验证、收回使用权等盗号钓鱼短信，同时自动放行官方验证码。

## 一键订阅（推荐）

在 iPhone 上打开 **Simply Filter SMS** → **社区列表** → **通过 URL 订阅**，粘贴下方链接：

```
https://raw.githubusercontent.com/Notthingtosay/whatsapp-sms-filter/main/whatsapp-anti-phishing.sfsfilters
```

> 请确保已在 iPhone **设置 → App → 信息 → 未知与过滤信息（短信过滤）** 中勾选启用 **Simply Filter SMS**。

## 规则说明（1 条白名单 + 7 条拦截）

* **官方验证码白名单**：放行不含可疑链接与威胁词的正规 WhatsApp / WhatsApp Business 6 位验证码。
* **威胁收回/停用话术**：繁简通吃 `收回使用權`、`工作日停用/註銷/凍結`、`12/24/48小時失效` 等。
* **本机号码验证/本人使用话术**：繁简通吃 `輸入本機號碼驗證`、`確保賬戶...本人使用` 等。
* **含 WhatsApp + 非官方链接**：发件人或正文含 `WhatsApp` 且链接非 `whatsapp.com` / `wa.me` 直接拦截（防伪造子域如 `whatsapp.com.evil.cc`）。
* **含 WhatsApp + 无协议头裸域名/短链**：拦截省略 `http://` 的仿冒域名与短链。
* **含 WhatsApp + 账号异常/解封诱导词**：无链接的封号恐吓类短信同样拦截。
* **典型仿冒 WhatsApp Web 域名直杀**：覆盖 `web.hk*-ws.*`、`hk*-wa.*`、`web-whatsapp*` 等模式。
* **账号/验证 + 明文 `http://`**：拦截明文非加密账号验证钓鱼链接。

## 本地验证

```bash
python3 test_rules.py
```
