#!/usr/bin/env python3
r"""Build the fixture bodies for heleket-webhook-signature.

Signing scheme reproduced here: sign = md5(base64(compact_json_without_sign) + api_key),
with '/' escaped as '\/' inside string values, exactly as the wire body carries it.
"""

import base64
import hashlib
import json
import os

KEY = "b41d8f6c2a97e3501d4f8c6b3e09a752"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
os.makedirs(OUT, exist_ok=True)


def compact(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).replace("/", "\\/")


def sign(message):
    return hashlib.md5(base64.b64encode(message.encode("utf-8")) + KEY.encode("utf-8")).hexdigest()


def with_sign(fields, position="last"):
    msg = compact(fields)
    sig = sign(msg)
    if position == "first":
        return '{"sign":"%s",%s' % (sig, msg[1:])
    if position == "middle":
        half = len(msg) // 2
        cut = msg.index(",", half)
        return '%s,"sign":"%s"%s' % (msg[:cut], sig, msg[cut:])
    return '%s,"sign":"%s"}' % (msg[:-1], sig)


INV_A = "1f3a7c2e-8b4d-4e6f-9a01-2c3d4e5f6a70"
INV_B = "6b2e9d41-0c5f-4a17-8e3b-9d0f2a4c6e81"
INV_C = "9c4f1b72-3e60-4d28-95fa-4c7e1b8d20f3"
TX_B = "c81b7e4d2f6093a5178c4e6b0d2f9a7315c8e4b6d0f2719a3c5e80b2d6f4a917"


def base(order, invoice, status, final, amount, m_amount, txid, ts, event_id):
    return {
        "type": "payment",
        "event_id": event_id,
        "invoice_id": invoice,
        "order_id": order,
        "amount": amount,
        "merchant_amount": m_amount,
        "currency": "USDT",
        "network": "TRON",
        "payment_status": status,
        "is_final": final,
        "txid": txid,
        "updated_at": ts,
    }


files = {}

files["01-process.json"] = with_sign(base(
    "ORD-2411-0317", INV_A, "process", False, "15.00", "0.00", None,
    "2024-11-17T10:04:11Z", "whe-2411-0317-a1"))

paid_b = base("ORD/2412/0889", INV_B, "paid", True, "42.50", "41.13", TX_B,
              "2024-12-08T18:24:59Z", "whe-2412-0889-b2")
files["02-paid-escaped-slashes.json"] = with_sign(paid_b)

dup = base("ORD-2412-0201", INV_B, "paid", True, "42.50", "41.13", TX_B,
           "2024-12-09T11:02:12Z", "whe-2412-0201-c1")
dup_signed = with_sign(dup)
bogus = hashlib.md5(b"proxy-rewrite").hexdigest()
# the proxy prepends its own sign; the genuine one stays last
files["03-duplicate-sign-keys.json"] = '{"sign":"%s",%s' % (bogus, dup_signed[1:])

files["04-cyrillic-order.json"] = with_sign(base(
    "ORD-2412-ОПЛАТА", INV_A, "paid", True, "15.00", "14.55",
    "5a3f9c2e71b8d406fa915c3e2b7d08449f61c2ae3d7b50819c4e6f2a13b7d950",
    "2024-12-10T08:15:44Z", "whe-2412-1044-c1"))

files["05-fail-null-txid.json"] = with_sign(base(
    "ORD-2503-1204", INV_C, "fail", True, "128.00", "0.00", None,
    "2025-03-12T09:44:57Z", "whe-2503-1204-f9"), position="first")

# 06: the same payload as 02, re-serialised by a JSON parser (pretty, no escaped slashes)
files["06-reserialised.json"] = json.dumps(paid_b, indent=2, ensure_ascii=False) + "\n"
sig02 = json.loads(files["02-paid-escaped-slashes.json"])["sign"]
files["06-reserialised.json"] = files["06-reserialised.json"].replace(
    '"updated_at": "2024-12-08T18:24:59Z"',
    '"updated_at": "2024-12-08T18:24:59Z",\n  "sign": "%s"' % sig02)

for name, body in files.items():
    with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="") as fh:
        fh.write(body)
    print(name, len(body))
