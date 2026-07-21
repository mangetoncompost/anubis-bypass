"""
Anubis WAF Bypass - Python implementation
https://github.com/mangetoncompost/anubis-bypass

Anubis (https://anubis.techaro.lol/) is an anti-bot challenge used by various sites.
This script reverse-engineers and solves the JS challenge to obtain a valid session cookie.

How it works:
1. The challenge page serves obfuscated JS with two dynamic integers X and v
   encoded as +!+[]+!![] arithmetic (e.g. 3 = +!+[]+!![]+!![] in JavaScript)
2. An obfuscated array of 60 strings is shuffled N times until a checksum equals 0x78278
3. The shuffled array provides the `id` parameter value (h[28])
4. The bypass submits: GET /z{sha1_hash}?wsidchk=X+v&id=...&ts=...&pdata=...
5. On success, the server sets a `wssplashchk` cookie valid for ~1 hour

Usage:
    python anubis_bypass.py https://target.example.com [--proxy socks5h://127.0.0.1:9050]

Requirements:
    pip install curl-cffi
"""

import re
import sys
import time
import math
import random
import argparse


def js_int(s):
    """Parse JS parseInt behavior - extracts leading digits."""
    m = re.match(r'^(\d+)', str(s))
    return float(m.group(1)) if m else float('nan')


def shuffle_array(arr, target=0x78278):
    """
    Simulate the JS obfuscation shuffle.
    The array is rotated (shift front, push back) until a weighted checksum equals target.
    """
    h = list(arr)

    def u(K):
        idx = K - 0x171
        return h[idx] if 0 <= idx < len(h) else '0'

    def calc():
        a0d = {'M': 0x1a4, 'X': 0x181, 'H': 0x196, 'K': 0x179, 'R': 0x178, 'V': 0x1a1}
        try:
            return (
                -js_int(u(0x188)) / 1 +
                -js_int(u(a0d['M'])) / 2 * (-js_int(u(0x1a2)) / 3) +
                -js_int(u(a0d['X'])) / 4 +
                js_int(u(0x1aa)) / 5 * (js_int(u(a0d['H'])) / 6) +
                js_int(u(0x1a9)) / 7 * (-js_int(u(0x19a)) / 8) +
                js_int(u(a0d['K'])) / 9 * (-js_int(u(a0d['R'])) / 10) +
                js_int(u(a0d['V'])) / 11
            )
        except Exception:
            return float('nan')

    for i in range(2000):
        val = calc()
        if not math.isnan(val) and abs(val - target) < 0.001:
            return h, i
        h.append(h.pop(0))

    return h, -1


def extract_balanced(text, needle):
    """Extract a balanced +(...) expression following needle= in text."""
    idx = text.find(needle)
    if idx < 0:
        return None
    eq_pos = text.find('=', idx)
    if eq_pos < 0:
        return None
    start = eq_pos + 1
    while start < len(text) and text[start] != '+':
        start += 1
    if start >= len(text) or (start + 1 < len(text) and text[start + 1] != '('):
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return None


def parse_js_num(expr):
    """
    Parse obfuscated JS number from +!+[]+!![] style expression.
    
    In JS:
      +!+[] = 1 (unary plus of negated empty array = 1)
      +!![] = 1 (double negation of truthy array = 1)
      (n + []) = str(n)  (concatenation with array coerces to string)
    
    The obfuscation encodes each digit as a parenthesized group:
      (1) => one !+[] occurrence = 1 digit
      (n + []) => n units ending in +[] means it's a string digit
    """
    if not expr:
        return 0
    inner = expr.strip()
    if inner.startswith('+('):
        inner = inner[2:]
    if inner.endswith(')'):
        inner = inner[:-1]

    segments = []
    depth = 0
    start = 0
    for i, ch in enumerate(inner):
        if ch == '(':
            if depth == 0:
                start = i
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                segments.append(inner[start:i + 1])

    result = None
    for seg in segments:
        # Count 1-units: !+[] contributes 1, !![ contributes 1
        n = seg.count('!+[]') + seg.count('!![')
        is_str = seg.endswith('+[])')  # ends in +[] = string coercion

        if result is None:
            result = n
        else:
            val = str(n) if is_str else n
            if isinstance(result, str) or is_str:
                result = str(result) + str(val)
            else:
                result = result + val

    return int(result) if result is not None else 0


def solve_anubis_challenge(page_html):
    """
    Extract and solve the Anubis challenge from the HTML page.
    
    Returns: dict with keys: wsidchk, id, ts, zpath
    """
    # Extract timestamp
    m_ts = re.search(r"f\['value'\]='(\d+)'", page_html)
    if not m_ts:
        raise ValueError("Could not find timestamp in challenge page")
    ts = m_ts.group(1)

    # Extract challenge endpoint path
    m_z = re.search(r"z='(/[^']+)'", page_html)
    zpath = m_z.group(1) if m_z else '/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f'

    # Extract and shuffle the obfuscated array
    m_arr = re.search(r"var l=\[([^\]]+)\]", page_html)
    if not m_arr:
        raise ValueError("Could not find obfuscated array in challenge page")
    arr = re.findall(r"'([^']*?)'", m_arr.group(1))

    h, shuffles = shuffle_array(arr)

    # Build the id parameter from shuffled array
    id_val = '7fa3b767c4' + h[0x18d - 0x171] + 'd49030b349c7'

    # Extract dynamic X and v values (change per page load)
    idx_c = page_html.find("C='wsidchk'")
    if idx_c < 0:
        raise ValueError("Could not find wsidchk marker")
    before = page_html[max(0, idx_c - 800):idx_c]

    x_expr = extract_balanced(before, ',X=')
    v_expr = extract_balanced(before, ',v=')

    x_val = parse_js_num(x_expr) if x_expr else 0
    v_val = parse_js_num(v_expr) if v_expr else 0
    wsidchk = x_val + v_val

    return {
        'wsidchk': wsidchk,
        'id': id_val,
        'ts': ts,
        'zpath': zpath,
        'shuffles': shuffles,
    }


def bypass(url, proxy=None, verbose=False, max_retries=5):
    """
    Full Anubis WAF bypass for the given URL.
    
    Args:
        url: Target URL (e.g. 'https://example.com')
        proxy: Optional proxy string (e.g. 'socks5h://127.0.0.1:9050')
        verbose: Print debug info
        max_retries: Max attempts to find an unblocked exit node
    
    Returns:
        dict with 'cookies', 'html' (real page HTML) on success
        None on failure
    """
    try:
        from curl_cffi import requests as cffi_requests
    except ImportError:
        raise ImportError("curl_cffi is required: pip install curl-cffi")

    base_url = url.rstrip('/')
    proxies = {'https': proxy, 'http': proxy} if proxy else None
    headers = {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
                      '(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'fr-FR,fr;q=0.9,en-US;q=0.8',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
        'Upgrade-Insecure-Requests': '1',
    }

    for attempt in range(max_retries):
        try:
            if verbose:
                print(f"[*] Fetching challenge page (attempt {attempt + 1}/{max_retries})...")

            r = cffi_requests.get(
                base_url + '/',
                proxies=proxies,
                impersonate='chrome124',
                headers=headers,
                timeout=30,
            )

            if r.status_code != 200 or 'wsidchk' not in r.text:
                if verbose:
                    print(f"[-] HTTP {r.status_code}, not a challenge page. Retrying...")
                time.sleep(4)
                continue

            # Solve the challenge
            solution = solve_anubis_challenge(r.text)
            if verbose:
                print(f"[+] Challenge solved: wsidchk={solution['wsidchk']}, "
                      f"id={solution['id']}, ts={solution['ts']}")
                print(f"    Array shuffled {solution['shuffles']} times")

            # Submit the bypass
            time.sleep(random.uniform(0.5, 1.5))
            r2 = cffi_requests.get(
                base_url + solution['zpath'],
                params={
                    'wsidchk': str(solution['wsidchk']),
                    'id': solution['id'],
                    'ts': solution['ts'],
                    'pdata': base_url,
                },
                proxies=proxies,
                impersonate='chrome124',
                headers={
                    **headers,
                    'Referer': base_url + '/',
                    'Sec-Fetch-Site': 'same-origin',
                },
                cookies=r.cookies,
                timeout=30,
                allow_redirects=True,
            )

            if r2.status_code == 200 and 'wsidchk' not in r2.text:
                combined_cookies = {**dict(r.cookies), **dict(r2.cookies)}
                if verbose:
                    print(f"[+] Bypass successful! Cookies: {list(combined_cookies.keys())}")
                return {'cookies': combined_cookies, 'html': r2.text}

            if verbose:
                print(f"[-] Bypass failed: HTTP {r2.status_code}. Retrying...")
            time.sleep(4)

        except Exception as e:
            if verbose:
                print(f"[-] Error: {e}")
            time.sleep(4)

    return None


def main():
    parser = argparse.ArgumentParser(
        description='Anubis WAF bypass - solves the JS challenge to get a valid session cookie'
    )
    parser.add_argument('url', help='Target URL (e.g. https://example.com)')
    parser.add_argument('--proxy', default=None,
                        help='Proxy URL (e.g. socks5h://127.0.0.1:9050)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--retries', type=int, default=5, help='Max retry attempts')
    args = parser.parse_args()

    result = bypass(args.url, proxy=args.proxy, verbose=args.verbose, max_retries=args.retries)

    if result:
        print(f"[+] SUCCESS")
        print(f"    Cookies: {result['cookies']}")
        print(f"    Page title: {re.search(r'<title>([^<]+)</title>', result['html'], re.I) and re.search(r'<title>([^<]+)</title>', result['html'], re.I).group(1) or 'N/A'}")
        return 0
    else:
        print(f"[-] FAILED - could not bypass Anubis WAF")
        return 1


if __name__ == '__main__':
    sys.exit(main())
