# heleket-webhook-signature
Heleket webhook signature verification without the SDK: md5(base64(json) + api_key) over the raw body, escaped slashes, a duplicated sign key, proxy re-encoding. Stdlib verifier plus the events that break a naive check.
