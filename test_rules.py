#!/usr/bin/env python3
"""Validate whatsapp-anti-phishing.sfsfilters against Simply Filter SMS v4.0.2 rules."""

import json
import re
import sys
import unicodedata
from pathlib import Path

RULE_FILE = Path(__file__).parent / "whatsapp-anti-phishing.sfsfilters"


def display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def evaluate(filters: list[dict], body: str, sender: str) -> tuple[str, int | None]:
    """Mirror SimplyFilterSMS MessageEvaluationManager: allow rules first, then deny rules."""
    for rule_type in ("allow", "deny"):
        for idx, rule in enumerate(filters):
            if rule["type"] != rule_type:
                continue
            target = rule["target"]
            if target == "all":
                haystack = f"{body} {sender}"
            elif target == "body":
                haystack = body
            elif target == "sender":
                haystack = sender
            else:
                raise ValueError(f"Unknown target: {target}")

            if re.search(rule["text"], haystack):
                action = "allow" if rule_type == "allow" else rule["folder"]
                return action, idx
    return "allow", None


def validate_schema(payload: dict) -> None:
    assert payload["format"] == "simply-filter-sms-filters"
    assert payload["version"] in (1, 2)
    assert payload["name"].strip() and display_width(payload["name"]) <= 28
    assert payload["description"].strip()
    assert payload["author"].strip() and display_width(payload["author"]) <= 25
    assert payload["homepage"].startswith("https://")
    assert payload["locale"] == "zh-HK"

    seen = set()
    for idx, rec in enumerate(payload["filters"]):
        assert rec["type"] in ("allow", "deny")
        assert rec["target"] in ("all", "body", "sender")
        assert rec["matching"] == "regex"
        if rec["type"] == "deny":
            assert rec["folder"] in ("junk", "transaction", "promotion")
        if "case" in rec:
            assert rec["case"] in ("insensitive", "sensitive")
        re.compile(rec["text"])
        sig = (rec["text"], rec["target"], rec["matching"])
        assert sig not in seen, f"Duplicate rule at index {idx}"
        seen.add(sig)


def main() -> int:
    payload = json.loads(RULE_FILE.read_text(encoding="utf-8"))
    validate_schema(payload)
    filters = payload["filters"]

    cases = [
        # --- MUST BLOCK (junk) ---
        (
            "Exact HK WhatsApp hijack sample (WhatsApp sender)",
            "WhatsApp",
            "請確保賬戶:xxxx是本人使用，請點http://web.hk1-ws.com 輸入本機號碼驗證，否則將在1個工作日收回您賬戶的使用權。",
            "junk",
        ),
        (
            "Exact HK WhatsApp hijack sample (HK phone sender)",
            "+85291234567",
            "請確保賬戶:xxxx是本人使用，請點http://web.hk1-ws.com 輸入本機號碼驗證，否則將在1個工作日收回您賬戶的使用權。",
            "junk",
        ),
        (
            "Simplified Chinese variant with https",
            "+85261234567",
            "【WhatsApp】请确保您的账户是本人使用，点击 https://hk2-wa.top 输入本机号码验证，否则将在24小时内停用您的账号。",
            "junk",
        ),
        (
            "Bare domain without http:// and WhatsApp in sender only",
            "WhatsApp",
            "請點 web.hk1-ws.com 驗證您的資料",
            "junk",
        ),
        (
            "Spoofed subdomain whatsapp.com.evil.cc",
            "WhatsApp",
            "請點擊 https://whatsapp.com.evil.cc/login 確認登入",
            "junk",
        ),
        (
            "No WhatsApp keyword, spoofed web.hk8-ws.cc domain",
            "+447700900123",
            "您的資料待確認，請訪問 https://web.hk8-ws.cc/verify",
            "junk",
        ),
        (
            "No link, WhatsApp account suspension scare",
            "WhatsApp",
            "您的WhatsApp賬號異常即將停用，請回覆1解除限制",
            "junk",
        ),
        (
            "HTTP plaintext link with account verification",
            "+85255551234",
            "系統通知：您的賬戶存在安全風險，請點擊 http://verify-now.example.com/a 完成驗證",
            "junk",
        ),
        (
            "Adversarial: fake OTP + phishing URL (must NOT bypass allow rule)",
            "WhatsApp",
            "Your WhatsApp code: 123-456. Please verify at http://web.hk1-ws.com",
            "junk",
        ),
        (
            "Adversarial: fake Chinese OTP + bare phishing domain",
            "WhatsApp",
            "您的 WhatsApp 驗證碼是 123-456，請點 web.hk1-ws.com 登入確認",
            "junk",
        ),
        (
            "WhatsApp Web impersonation domain",
            "+85266667777",
            "WhatsApp Web 登錄通知，如非本人請點 https://web-whatsapp-hk.xyz",
            "junk",
        ),
        (
            "Multiline split scam message",
            "+85291234567",
            "請確保賬戶:xxxx\n是本人使用，請點\nhttp://web.hk1-ws.com\n輸入本機號碼驗證，否則將在1個工作日\n收回您賬戶的使用權。",
            "junk",
        ),
        (
            "Bare shortener domain with WhatsApp sender",
            "WhatsApp",
            "請盡快打開 bit.ly/wa-hk88 完成確認",
            "junk",
        ),
        (
            "Fake OTP + raw IP phishing URL",
            "WhatsApp",
            "Your WhatsApp code: 123-456\nVerify now: http://1.2.3.4/wa",
            "junk",
        ),
        (
            "Fake OTP + bare shortener",
            "WhatsApp",
            "Your WhatsApp code: 123-456\nCheck bit.ly/wa-check",
            "junk",
        ),
        # --- MUST ALLOW (zero false positives) ---
        (
            "Genuine WhatsApp English OTP with v.whatsapp.com",
            "WhatsApp",
            "<#> Your WhatsApp code: 123-456\nYou can also tap on this link to verify your phone: v.whatsapp.com/123456\nDon't share this code with others\n4sgLq1p5sV6",
            "allow",
        ),
        (
            "Genuine WhatsApp English OTP with https://v.whatsapp.com",
            "WhatsApp",
            "<#> Your WhatsApp code: 123-456\nhttps://v.whatsapp.com/123456\nDon't share this code with others",
            "allow",
        ),
        (
            "Genuine WhatsApp Traditional Chinese OTP",
            "WhatsApp",
            "您的 WhatsApp 驗證碼：123-456\n您也可以點按此連結以驗證電話：v.whatsapp.com/123456\n請勿與他人分享此代碼",
            "allow",
        ),
        (
            "Genuine WhatsApp Simplified Chinese OTP",
            "WhatsApp",
            "您的 WhatsApp 验证码：123-456，请勿向他人泄露。",
            "allow",
        ),
        (
            "Genuine WhatsApp Business OTP",
            "WhatsApp",
            "Your WhatsApp Business account is being registered on a new device\nDo not share this code with anyone\nYour WhatsApp Business code: 654-321",
            "allow",
        ),
        (
            "Genuine wa.me link from unknown number",
            "+85298887777",
            "Hi! Reach me on WhatsApp here: https://wa.me/85298887777",
            "allow",
        ),
        (
            "Normal chat with WhatsApp and email address",
            "+85298881111",
            "加我WhatsApp或者发我邮箱 test@gmail.com 都可以",
            "allow",
        ),
        (
            "Genuine HSBC HK bank alert (https)",
            "HSBC",
            "【滙豐銀行】您的賬戶於今日完成一筆轉賬，如有疑問請致電官方熱線或瀏覽 https://www.hsbc.com.hk",
            "allow",
        ),
        (
            "Genuine CMB China bank alert (https)",
            "95555",
            "【招商银行】您尾号1234的账户于12月03日转出100.00元，余额5000.00元，详询 https://cmbchina.com",
            "allow",
        ),
        (
            "Genuine SF Express courier pickup code",
            "95338",
            "【顺丰速运】您的包裹已到达丰巢快递柜，取件码884210。",
            "allow",
        ),
        (
            "Genuine China Mobile data alert",
            "10086",
            "【中国移动】您本月的流量已使用80%，点击 https://dx.10086.cn/abc 查询。",
            "allow",
        ),
        (
            "Genuine Alipay OTP",
            "95188",
            "【支付宝】验证码 839201，5分钟内有效，请勿泄露给他人。",
            "allow",
        ),
        (
            "Normal chat mentioning WhatsApp",
            "+85291112222",
            "你有没有装WhatsApp？我刚换了新号，晚点发你消息",
            "allow",
        ),
    ]

    failures = 0
    for desc, sender, body, expected in cases:
        actual, rule_idx = evaluate(filters, body, sender)
        status = "PASS" if actual == expected else "FAIL"
        if status == "FAIL":
            failures += 1
        print(f"[{status}] {desc} -> got={actual} (rule={rule_idx}), expected={expected}")

    print(f"\nTotal: {len(cases)}, Failures: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
