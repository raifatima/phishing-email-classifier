"""Website and email sender checks. Never opens the suspicious site itself.
Set WEBRISK_API_KEY (Google Web Risk) on the server to check reported-dangerous links."""
import json, os, re, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from detector import check_links

FREE = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "protonmail.com"}

def get_json(url):
    with urllib.request.urlopen(url, timeout=6) as r:
        return json.load(r)

def root_domain(host):
    parts = host.lower().strip(".").split(".")
    n = 3 if len(parts) > 2 and parts[-2] in ("com", "org", "net", "edu", "gov", "co", "ac") else 2
    return ".".join(parts[-n:])

def domain_age_days(domain, fetch=get_json):
    for event in fetch("https://rdap.org/domain/" + urllib.parse.quote(domain)).get("events", []):
        if event["eventAction"] == "registration":
            made = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            return (datetime.now(timezone.utc) - made).days
    return None

def result(hits, not_checked):
    score = sum(w for w, _ in hits)
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"level": level, "reasons": [r for _, r in hits], "not_checked": not_checked}

def check_url(url, fetch=get_json):
    url = url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
    except ValueError:
        host = ""
    if "." not in host:
        return {"level": "unknown", "reasons": ["This is not a valid web address"], "not_checked": []}
    hits, skipped = check_links(url), []
    if parsed.username:
        hits.append((40, f"Address uses '@' to disguise the real site: {host}"))
    if parsed.scheme == "http":
        hits.append((10, "Link given without https"))
    key = os.getenv("WEBRISK_API_KEY")
    if key:
        query = urllib.parse.urlencode([("threatTypes", "SOCIAL_ENGINEERING"), ("threatTypes", "MALWARE"),
                                        ("uri", url), ("key", key)])
        try:
            if fetch("https://webrisk.googleapis.com/v1/uris:search?" + query).get("threat"):
                hits.append((100, "Google Web Risk lists this link as dangerous"))
        except Exception:
            skipped.append("Reported-dangerous list (lookup failed)")
    else:
        skipped.append("Reported-dangerous list (no API key set)")
    if not re.fullmatch(r"[\d.]+", host):
        try:
            age = domain_age_days(root_domain(host), fetch)
            if age is None:
                skipped.append("Domain age")
            elif age < 180:
                hits.append((35, f"Website domain was registered only {age} days ago"))
        except Exception:
            skipped.append("Domain age")
    return result(hits, skipped)

def has_mail_server(domain):
    import dns.resolver
    try:
        return bool(dns.resolver.resolve(domain, "MX", lifetime=6))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False

def check_email(sender, reply_to="", headers="", official_site="", fetch=get_json, mx=has_mail_server):
    match = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", sender)
    if not match:
        return {"level": "unknown", "reasons": ["No email address found"], "not_checked": []}
    domain, hits, skipped = match.group(1).lower(), [], []
    if domain in FREE:
        hits.append((15, f"Free email provider ({domain}), so it does not show which company this is"))
    else:
        try:
            if not mx(domain):
                hits.append((30, f"{domain} has no mail server record"))
        except Exception:
            skipped.append("Mail server record")
        try:
            age = domain_age_days(root_domain(domain), fetch)
            if age is None:
                skipped.append("Domain age")
            elif age < 180:
                hits.append((35, f"Sender domain was registered only {age} days ago"))
        except Exception:
            skipped.append("Domain age")
    if official_site:
        url = official_site if "//" in official_site else "https://" + official_site
        official = root_domain(urllib.parse.urlparse(url).hostname or "")
        if official and root_domain(domain) != official:
            hits.append((30, f"Sender domain {domain} is not the official website's domain {official}"))
    if reply_to and "@" in reply_to and root_domain(reply_to.split("@")[-1].strip("> ")) != root_domain(domain):
        hits.append((30, "Replies go to a different domain from the sender"))
    auth = re.search(r"^Authentication-Results:(.*(?:\n[ \t].*)*)", headers, re.I | re.M)
    if auth:
        for name in ("spf", "dkim", "dmarc"):
            if re.search(name + r"=(fail|softfail)", auth.group(1), re.I):
                hits.append((40 if name == "dmarc" else 20, f"{name.upper()} check failed"))
    else:
        skipped.append("Whether the sender was forged (paste the full email headers)")
    return result(hits, skipped)
