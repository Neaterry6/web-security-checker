import json,re,socket,ssl,urllib.request,urllib.error
from datetime import datetime,timezone
from urllib.parse import urlparse
UA="web-security-checker/0.1 (+authorized site check; https://github.com/Neaterry6/web-security-checker)"
HEADER_RULES=[
 ("strict-transport-security","HSTS",20,"Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
 ("content-security-policy","Content-Security-Policy",20,"Add a Content-Security-Policy that restricts script/style sources"),
 ("x-content-type-options","X-Content-Type-Options",10,"Add X-Content-Type-Options: nosniff"),
 ("x-frame-options","Clickjacking protection",10,"Add X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors"),
 ("referrer-policy","Referrer-Policy",10,"Add Referrer-Policy: strict-origin-when-cross-origin"),
 ("permissions-policy","Permissions-Policy",10,"Add a Permissions-Policy disabling unused browser features"),
 ("cross-origin-opener-policy","Cross-Origin-Opener-Policy",5,"Consider Cross-Origin-Opener-Policy: same-origin"),
 ("cross-origin-resource-policy","Cross-Origin-Resource-Policy",5,"Consider Cross-Origin-Resource-Policy: same-site"),
]
def normalize_url(url):
    return url if re.match(r"^https?://",url) else "https://"+url
def grade_headers(headers):
    h={k.lower():v for k,v in headers.items()}; findings=[]; score=0; total=sum(r[2] for r in HEADER_RULES)+10
    for key,label,pts,fix in HEADER_RULES:
        present=key in h or (key=="x-frame-options" and "frame-ancestors" in h.get("content-security-policy",""))
        if present: score+=pts; findings.append({"check":label,"status":"pass","detail":h.get(key,"via CSP frame-ancestors")})
        else: findings.append({"check":label,"status":"fail","detail":fix})
    # Information disclosure (10 pts)
    leaky=[k for k in ("server","x-powered-by","x-aspnet-version") if k in h]
    if leaky: findings.append({"check":"Version disclosure","status":"warn","detail":f"Headers reveal stack details: {', '.join(leaky)}"})
    else: score+=10; findings.append({"check":"Version disclosure","status":"pass","detail":"No Server/X-Powered-By version headers"})
    if "unsafe-inline" in h.get("content-security-policy","") and "script-src" in h.get("content-security-policy",""):
        findings.append({"check":"CSP strength","status":"warn","detail":"CSP allows unsafe-inline scripts; prefer nonces/hashes"})
    pct=round(100*score/total)
    grade="A" if pct>=90 else "B" if pct>=75 else "C" if pct>=60 else "D" if pct>=40 else "F"
    return {"score":pct,"grade":grade,"findings":findings}
def check_cookies(set_cookie_values,https=True):
    out=[]
    for raw in set_cookie_values or []:
        name=raw.split("=",1)[0].strip(); low=raw.lower(); issues=[]
        if https and "secure" not in low: issues.append("missing Secure")
        if "httponly" not in low: issues.append("missing HttpOnly")
        if "samesite" not in low: issues.append("missing SameSite")
        out.append({"cookie":name,"status":"pass" if not issues else "warn","detail":"; ".join(issues) or "Secure/HttpOnly/SameSite set"})
    return out
def fetch_headers(url,timeout=15):
    req=urllib.request.Request(url,headers={"User-Agent":UA})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            return r.status,r.geturl(),dict(r.headers),r.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        return e.code,e.geturl(),dict(e.headers or {}),(e.headers.get_all("Set-Cookie") if e.headers else []) or []
def tls_info(host,port=443,timeout=10):
    ctx=ssl.create_default_context()
    with socket.create_connection((host,port),timeout=timeout) as sock:
        with ctx.wrap_socket(sock,server_hostname=host) as ss:
            cert=ss.getpeercert(); cipher=ss.cipher()
    expires=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days=(expires-datetime.now(timezone.utc)).days
    issuer=dict(x[0] for x in cert.get("issuer",[]))
    return {"protocol":ss.version() if False else cipher[1],"cipher":cipher[0],"issuer":issuer.get("organizationName",issuer.get("commonName","")),
            "expires":expires.date().isoformat(),"days_left":days,
            "status":"pass" if days>30 else "warn" if days>=0 else "fail"}
def doh_query(name,record_type,timeout=10):
    url=f"https://cloudflare-dns.com/dns-query?name={name}&type={record_type}"
    req=urllib.request.Request(url,headers={"Accept":"application/dns-json","User-Agent":UA})
    with urllib.request.urlopen(req,timeout=timeout) as r: data=json.load(r)
    return [a.get("data","").strip('"') for a in data.get("Answer",[])]
def classify_txt(records):
    return {"spf":[r for r in records if r.lower().startswith("v=spf1")],
            "dmarc":[r for r in records if r.lower().startswith("v=dmarc1")]}
def dns_checks(domain,query=doh_query):
    out={}
    for label,name,rtype in [("A",domain,"A"),("AAAA",domain,"AAAA"),("MX",domain,"MX"),("CAA",domain,"CAA")]:
        try: out[label]=query(name,rtype)
        except Exception as e: out[label]=[f"error: {e}"]
    try: txt=classify_txt(query(domain,"TXT")); dmarc=classify_txt(query("_dmarc."+domain,"TXT"))
    except Exception: txt={"spf":[],"dmarc":[]}; dmarc={"spf":[],"dmarc":[]}
    out["SPF"]=txt["spf"]; out["DMARC"]=dmarc["dmarc"] or txt["dmarc"]
    findings=[]
    findings.append({"check":"SPF","status":"pass" if out["SPF"] else "warn","detail":out["SPF"][0] if out["SPF"] else "No SPF record; add one to reduce email spoofing"})
    dm=out["DMARC"][0] if out["DMARC"] else ""
    findings.append({"check":"DMARC","status":"pass" if "p=reject" in dm or "p=quarantine" in dm else "warn",
                     "detail":dm or "No DMARC record at _dmarc; start with p=none and monitor"})
    findings.append({"check":"CAA","status":"pass" if out["CAA"] else "warn","detail":"; ".join(out["CAA"]) or "No CAA record restricting certificate issuers"})
    return {"records":out,"findings":findings}
def check(url,timeout=15,include_dns=True):
    url=normalize_url(url); host=urlparse(url).hostname
    status,final,headers,cookies=fetch_headers(url,timeout)
    result={"url":url,"final_url":final,"status":status,"headers":grade_headers(headers),
            "cookies":check_cookies(cookies,final.startswith("https://"))}
    if final.startswith("https://"):
        try: result["tls"]=tls_info(host,timeout=timeout)
        except Exception as e: result["tls"]={"status":"fail","detail":str(e)}
    else:
        result["tls"]={"status":"fail","detail":"Site is not served over HTTPS"}
    if include_dns:
        try: result["dns"]=dns_checks(host)
        except Exception as e: result["dns"]={"records":{},"findings":[{"check":"DNS","status":"warn","detail":str(e)}]}
    return result
