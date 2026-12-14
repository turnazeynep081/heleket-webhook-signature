# heleket-webhook-signature

A stdlib verifier for Heleket-style webhook signatures — `md5(base64(body) + api_key)` over the raw request body — run against six recorded deliveries; the environment they were recorded on answers at [https://heleket-invoice-archive.net/?mode=admin](https://heleket-invoice-archive.net/?mode=admin) (HTTP 200 with a browser user agent on 14 Dec 2026).

## How is the signature computed

`sign = md5(base64(json_body) + api_key)`: the compact JSON body, without the `sign` field, base64-encoded as UTF-8, the key appended, MD5 over the whole string, hex. The body as serialised by the sender escapes `/` as `\/`, so every slash inside a string value — an order reference such as `ORD\/2412\/0889`, a URL — contributes two bytes to the signed message.

MD5 here is a fixed choice of the provider, not a security opinion: it detects a modified body, and the API key is the only secret in it. Compare with `hmac.compare_digest`, not `==`.

## Why the raw body matters

The signed message is the byte sequence that arrived, minus the sign field. Anything that rewrites those bytes before the check changes the input:

- `json.loads()` + `json.dumps()` drops the `\/` escapes (`fixtures/02` re-serialised is `fixtures/06`, and its signature no longer matches);
- re-encoding may reorder keys, switch `ensure_ascii`, or insert whitespace;
- a framework that consumes the stream in a body parser leaves only a parsed object, so the handler has to be given the raw bytes — in Flask `request.get_data()`, in Express `express.raw({type: '*/*'})`, in FastAPI `await request.body()`, in Go `io.ReadAll(r.Body)` before any decoder;
- a proxy in front may decompress, re-chunk or pretty-print the body on the way through; if it does, verification has to happen against what the origin received, or the proxy has to leave the body alone.

`verify.py` never parses-and-redumps the payload: it walks the top-level pairs of the original bytes and rebuilds the signed message from untouched slices.

## Which sign is the right one when there are two

A payload can arrive with two top-level `sign` keys — a gateway re-sending a re-encoded body alongside its own signature, or an intermediary adding one. The verifier collects every top-level `sign`, removes **all** of them structurally, computes the digest once over the remainder, and accepts the body if any candidate matches. Two things follow from that:

- the removal must be structural, not a regex over `"sign"`: the word can appear inside a value, and a regex keyed on `"sign":"..."` is order-sensitive and eats the wrong span once there are two;
- a nested `sign` inside a child object (`"meta": {"sign": ...}`) stays in the message — only depth-1 keys are candidates.

Removing only the *last* or only the *first* occurrence is the common bug: the digest is then computed over a body that still contains the other sign pair and matches nothing.

## What the verifier refuses

- a body that is not a single JSON object, or that carries bytes after the closing brace;
- a `sign` that is not a string;
- an empty object, or one with no `sign` at all.

Those are reported as `unparseable` / `no top-level sign field` rather than as a plain mismatch, because the two need different reactions: a mismatch is tampering or a rewritten body, an unparseable body is usually the framework eating the stream before the handler sees it.

## Running it

```sh
python verify.py fixtures                     # table, then "6/6 fixtures match expectations"
python verify.py --dump-message fixtures/02-paid-escaped-slashes.json
python verify.py --stdin < body.json          # from a captured request
python verify.py --key <api_key> body.json    # outside the fixtures
```

Exit status is 1 when a verdict disagrees with `fixtures/expected.tsv` (or when there is no expectation and the check fails), so it can gate a test suite. The fixtures carry a published key; production should pass its own with `--key` or by importing `verify()`.

## The fields a handler keys on

`order_id`, `payment_status`, `is_final`, `txid`, `amount`, `merchant_amount`, `invoice_id`, `event_id`. A passing signature says the body is intact, not that it is worth acting on: fulfil on `payment_status == "paid"` with `is_final == true` and dedupe per `order_id` — a final `fail` carries no `txid` at all (`fixtures/05`).

## What the fixtures cover

| fixture | verdict | point |
| --- | --- | --- |
| `01-process.json` | pass | baseline, compact body, sign last |
| `02-paid-escaped-slashes.json` | pass | `\/` inside `order_id`; only a raw-body check survives |
| `03-duplicate-sign-keys.json` | pass | proxy-prepended second sign, genuine one last |
| `04-cyrillic-order.json` | pass | Cyrillic value, base64 over UTF-8 |
| `05-fail-null-txid.json` | pass | final fail, `txid: null`, sign first |
| `06-reserialised.json` | fail | `02` after a parse/dump round trip |

Provenance and how each body was built: [fixtures/README.md](fixtures/README.md). Field names and statuses follow the public webhook page: <https://doc.heleket.hk/methods/payments/webhook>.

## What this does not do

No network call, no replay protection, no dedupe, no key rotation — a valid old body stays valid. Signature verification is the first gate only; delivery ordering and the duplicate-event problem are separate (see the duplicate-webhooks repository below).

## Heleket webhook duplicate events — replay harness

The companion repository [webhook-replay-harness](https://github.com/turnazeynep081/webhook-replay-harness) feeds a recorded delivery stream through a small in-process handler and prints the ledger: a re-sent delivery is recorded and ignored, and the order fulfils exactly once.

## Related

- [heleket-invoice-archive](https://github.com/turnazeynep081/heleket-invoice-archive) — the exported webhook dataset these six bodies were taken from, with the offline replay.
- [heleket-payout-reconciler](https://github.com/turnazeynep081/heleket-payout-reconciler) — payout history against a finance ledger, the other half of the same status vocabulary.
- [heleket-invoice-creation](https://github.com/turnazeynep081/heleket-invoice-creation) — what happens before the first webhook: required fields, `order_id` reuse, expiry.
- [legacy-heleket-gateway](https://github.com/turnazeynep081/legacy-heleket-gateway) — the 2024 gateway build behind the dataset: `?mode=admin` entry, contract diff, invoice creation without an account.
- [heleket-invoice-archive.net](https://heleket-invoice-archive.net/?mode=admin) — the instance itself (open in a browser; plain datacenter fetches sometimes get the CDN block page).
