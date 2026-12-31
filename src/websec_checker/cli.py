import argparse,json,sys
from .core import check
ICON={"pass":"✓","warn":"!","fail":"✗"}
def main(argv=None):
    ap=argparse.ArgumentParser(prog="web-security-checker",description="Check security headers, TLS, DNS email-auth and cookies on your own site.")
    ap.add_argument("url"); ap.add_argument("--json",action="store_true"); ap.add_argument("--no-dns",action="store_true")
    ap.add_argument("--min-grade",default="C",choices=list("ABCDF"),help="exit non-zero below this grade")
    a=ap.parse_args(argv); r=check(a.url,include_dns=not a.no_dns)
    if a.json: print(json.dumps(r,indent=2))
    else:
        print(f"\nWeb Security Checker — {r['final_url']} (HTTP {r['status']})")
        print(f"Header grade: {r['headers']['grade']} ({r['headers']['score']}/100)\n")
        for f in r["headers"]["findings"]: print(f"  {ICON[f['status']]} {f['check']}: {f['detail']}")
        for c in r["cookies"]: print(f"  {ICON[c['status']]} Cookie {c['cookie']}: {c['detail']}")
        t=r.get("tls",{}); print(f"  {ICON.get(t.get('status'),'!')} TLS: {t}")
        for f in r.get("dns",{}).get("findings",[]): print(f"  {ICON[f['status']]} {f['check']}: {f['detail']}")
    order="FDCBA"; return 0 if order.index(r["headers"]["grade"])>=order.index(a.min_grade) else 1
if __name__=="__main__": sys.exit(main())
