# anubis-bypass

Python implementation of a challenge solver for the [Anubis](https://anubis.techaro.lol/) anti-bot WAF.

Anubis serves a JavaScript proof-of-work challenge before granting access. This tool solves it programmatically, returning a valid session cookie.

## How Anubis works

When a client is considered suspicious, Anubis returns a 200 page with obfuscated JS instead of the real content. The JS must run in a browser to generate and submit the correct answer.

The challenge has three moving parts:

**1. Array shuffle** — a 60-element string array is rotated (front element moved to back) until a weighted checksum of specific indexed values equals `0x78278` (492152). The shuffled array at position 28 (`h[0x18d-0x171]`) contributes a segment of the bypass token.

**2. Encoded integers X and v** — two per-request integers are embedded as obfuscated JS arithmetic: `+!+[]+!![]+!![]` encodes 3, `(+!+[]+!![])+[]` produces the string `"2"`. Parsing requires distinguishing numeric addition from string concatenation, which is determined by whether the parenthesized segment ends in `+[]`.

**3. Bypass submission** — the solver submits a GET request to a static path (`/z{sha1}`) with:
```
wsidchk = X + v
id      = "7fa3b767c4" + h[28] + "d49030b349c7"
ts      = value from the challenge form
pdata   = the original URL
```

A valid `wssplashchk` cookie is set on success, bypassing the challenge for roughly one hour.

## Usage

```
pip install curl-cffi
python anubis_bypass.py https://target.example.com
python anubis_bypass.py https://target.example.com --proxy socks5h://127.0.0.1:9050 -v
```

As a library:

```python
from anubis_bypass import bypass

result = bypass(
    "https://target.example.com",
    proxy="socks5h://127.0.0.1:9050",
    verbose=True,
)
if result:
    cookies = result["cookies"]   # dict with wssplashchk + others
    html = result["html"]         # real page HTML, past the challenge
```

`curl_cffi` with `impersonate="chrome124"` is mandatory. Python's default TLS stack produces a JA4 fingerprint that Anubis (and most CDN WAFs) flag immediately. `curl_cffi` replicates Chrome 124's TLS handshake, HTTP/2 SETTINGS frame, and pseudo-headers.

## Scope and notes

This was written for authorized security testing on sites I own or have permission to test. The bypass works because the challenge logic is fully client-side — the server cannot distinguish a JS engine from this solver if the arithmetic and timing are correct.

Tested on Anubis v1.15.x (2026). The shuffle target (`0x78278`) and checksum formula are hardcoded in the challenge JS; if a future version changes them, update `shuffle_array()`.

## Requirements

- Python 3.10+
- `curl_cffi >= 0.6`

```
pip install curl-cffi
```

## License

MIT
