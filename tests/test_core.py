import unittest
from websec_checker.core import grade_headers,check_cookies,classify_txt,dns_checks
class T(unittest.TestCase):
 def test_grade_a(self):
  h={k:"x" for k in ["Strict-Transport-Security","Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Permissions-Policy","Cross-Origin-Opener-Policy","Cross-Origin-Resource-Policy"]}
  self.assertEqual(grade_headers(h)["grade"],"A")
 def test_grade_f(self): self.assertEqual(grade_headers({"Server":"Apache/2.4"})["grade"],"F")
 def test_cookies(self):
  self.assertEqual(check_cookies(["sid=1; Secure; HttpOnly; SameSite=Lax"])[0]["status"],"pass")
  self.assertEqual(check_cookies(["sid=1"])[0]["status"],"warn")
 def test_txt(self):
  c=classify_txt(["v=spf1 -all","v=DMARC1; p=reject"]); self.assertTrue(c["spf"] and c["dmarc"])
 def test_dns_mock(self):
  def q(name,t): return {"TXT":["v=spf1 -all"] if not name.startswith("_dmarc") else ["v=DMARC1; p=reject"],"CAA":['0 issue "letsencrypt.org"']}.get(t,["1.2.3.4"])
  r=dns_checks("example.com",query=q); self.assertTrue(all(f["status"]=="pass" for f in r["findings"]))
if __name__=="__main__": unittest.main()
