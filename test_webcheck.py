"""python test_webcheck.py   Uses fake lookup answers, so no internet or API key is needed."""
import os
from datetime import datetime, timezone
from webcheck import check_email, check_url
os.environ["WEBRISK_API_KEY"] = "test"
NOW = datetime.now(timezone.utc).isoformat()

def fake(url):
    if "webrisk" in url:
        return {"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}} if "reported" in url else {}
    date = NOW if "newsite" in url else "2010-01-01T00:00:00Z"
    return {"events": [{"eventAction": "registration", "eventDate": date}]}

mx = lambda d: True
CASES = [
 ("high", check_url("https://reported.example/login", fake)),
 ("medium", check_url("https://newsite.example", fake)),
 ("high", check_url("http://easypaisa-rewards.newsite.example", fake)),
 ("low", check_url("https://oldcompany.example", fake)),
 ("medium", check_email("hr@forcompany.example", official_site="company.example", fetch=fake, mx=mx)),
 ("high", check_email("hr@company.example", reply_to="x@other.example", fetch=fake, mx=mx,
                      headers="Authentication-Results: mx.test; spf=fail; dmarc=fail")),
 ("low", check_email("hr@company.example", official_site="company.example", fetch=fake, mx=mx)),
]
for want, got in CASES:
    print("OK  " if got["level"] == want else "MISS", want, got["level"], got["reasons"])
print(f"{sum(w == g['level'] for w, g in CASES)}/{len(CASES)} as expected")
