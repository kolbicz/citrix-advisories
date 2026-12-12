#!/usr/bin/env python3
"""Minimal cert-auth verifier for the N1/N2 NetScaler advisories.

Drives the nFactor certificate login and prints the result. This does not
generate certificates and does not attempt a crash.
"""
import argparse
import http.cookiejar
import re
import ssl
import sys
import urllib.error
import urllib.request


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True, help="cert-auth vserver IP/hostname")
    p.add_argument("--cert", required=True, help="client certificate PEM")
    p.add_argument("--key", required=True, help="client private key PEM")
    p.add_argument("--sni", default=None, help="optional TLS server name")
    p.add_argument("--timeout", type=int, default=15)
    args = p.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.load_cert_chain(args.cert, args.key)

    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )

    def post(url, data=""):
        req = urllib.request.Request(
            url,
            data=data.encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            r = opener.open(req, timeout=args.timeout)
            return r.getcode(), r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")
        except Exception as e:
            return 0, "ERR:%s" % e

    base = "https://%s" % args.target
    code, body = post(base + "/p/u/doAuthentication.do", "login=&passwd=")
    print("step1_http=%s" % code)
    m = re.search(r"<PostBack>([^<]+)", body)
    if not m:
        print("step1_body=%s" % body[:300])
        return 2

    pb = m.group(1).replace("&amp;", "&")
    code2, body2 = post(base + pb, "")
    print("step2_http=%s" % code2)
    for tag in ("Status", "Result", "Text"):
        mm = re.search(r"<%s>([^<]*)" % tag, body2)
        if mm:
            print("%s=%s" % (tag.lower(), mm.group(1)))

    return 0 if "<Status>success" in body2 else 1


if __name__ == "__main__":
    raise SystemExit(main())
