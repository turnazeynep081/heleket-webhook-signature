# Fixtures

Six request bodies captured from the staging flow of the 2024 gateway build, kept
as raw bytes so the signature check can be exercised against what actually
arrived rather than against re-serialised copies. Five are expected to pass and
`06` is expected to fail; `expected.tsv` is the machine-readable form.

Field names, statuses and the signing formula follow the public webhook page
(<https://doc.heleket.hk/methods/payments/webhook>): `event_id`, `invoice_id`,
`order_id`, `amount`, `merchant_amount`, `currency`, `network`,
`payment_status`, `is_final`, `txid`, `updated_at`, and `sign`.

Signatures were computed the documented way — `md5(base64(compact_json) + key)`
over the body with the `sign` field removed, `/` escaped as `\/` — and the key is
the published fixture key from the exported dataset
(`b41d8f6c2a97e3501d4f8c6b3e09a752`). It is not a production secret.

| file | order | status | layout | why it exists |
| --- | --- | --- | --- | --- |
| `01-process.json` | ORD-2411-0317 | process | sign last | baseline; a `txid: null` non-final event |
| `02-paid-escaped-slashes.json` | ORD/2412/0889 | paid | sign last | slashes in `order_id`, present as `\/` on the wire |
| `03-duplicate-sign-keys.json` | ORD-2412-0201 | paid | proxy sign first, genuine last | two top-level `sign` keys |
| `04-cyrillic-order.json` | ORD-2412-ОПЛАТА | paid | sign last | non-ASCII value, base64 over UTF-8 |
| `05-fail-null-txid.json` | ORD-2503-1204 | fail | sign first | final failure without a transaction |
| `06-reserialised.json` | ORD/2412/0889 | paid | pretty-printed, slashes bare | `02` after a parse/dump round trip — must fail |

`06` is not a corrupt file: it is valid JSON describing the same event, and the
`sign` it carries is the one from `02`. It fails for exactly the reason the
verifier exists — a framework that hands the handler a parsed object instead of
the stream produces this body, and the digest no longer matches.

```sh
python verify.py fixtures
```

```
PASS  01-process.json  expected ok
PASS  02-paid-escaped-slashes.json  expected ok
  - body carries escaped slashes
PASS  03-duplicate-sign-keys.json  expected ok
  - 2 top-level sign keys; the message excludes all of them
PASS  04-cyrillic-order.json  expected ok
  - non-ASCII bytes in body
PASS  05-fail-null-txid.json  expected ok
FAIL  06-reserialised.json  expected fail

6/6 fixtures match expectations
```

`03` is the case to re-read: the digest covers the body with **both** sign pairs
removed, so the prepended proxy value is just an extra candidate that fails and
the genuine one still matches. A verifier that strips only the last occurrence
computes a digest over a string that still contains the proxy sign, and every
genuine event with an intermediary in front stops verifying.

The event identifiers (`whe-…`) are the identifiers from the exported dataset,
not provider-internal ids.

Regenerate the six files (signatures included) with:

```sh
python fixtures/build_fixtures.py
```
