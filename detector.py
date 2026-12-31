"""Scam and phishing checker: multilingual rules plus your optional TF-IDF model.
Command line: python detector.py message.txt   (or pipe text in). No network calls."""
import json, re, sys, unicodedata
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).parent

def fold(s):
    s = re.sub(r"[\u064B-\u065F\u0670\u0640\u200B-\u200F]", "", s)
    return s.translate(str.maketrans("يىكأإآ", "ییکااا"))

def norm(s):
    return re.sub(r"\s+", " ", fold(unicodedata.normalize("NFKC", s)).lower())

PAY = r"(easypaisa|jazzcash|western union|gift card|usdt|bitcoin)"
RULES = [
 (60, "Asks you to pass on a code 'sent by mistake' (a common account theft trick): never share it, OTP or code", [
  r"(code|otp).{0,30}(by mistake|by accident|wrong number)", r"(by mistake|by accident|wrong number).{0,60}(code|otp)",
  r"(ghalti|galti) se.{0,60}(code|otp)", r"(code|otp).{0,40}(ghalti|galti) se", r"غلطی سے.{0,60}کوڈ", r"गलती से.{0,60}(कोड|ओटीपी)"]),
 (60, "Asks you to send an OTP, PIN or ID card number", [
  r"\b(share|shate|send|give|submit|provide|tell)\b.{0,25}\b(otp|pin|cnic|id card( number| no)?|identity card|aadhaar)\b",
  r"\b(otp|pin|cnic|shanakhti card|id card)\b.{0,30}\b(share|send|bhej\w*|bata\w*)\b",
  r"(شناختی کارڈ|او ٹی پی|پن کوڈ).{0,30}(بھیج|بتا|شیئر)", r"(आधार|पहचान पत्र|ओटीपी|पिन).{0,30}(भेज|बता|शेयर)"]),
 (60, "Asks for money before you can start a job", [
  r"(deposit|pay|send).{0,25}\d.{0,30}(uniform|training|id card|registration).{0,30}(before|to) (join|start)"]),
 (60, "Asks you to send money for a loan", [
  r"\bloan\b.{0,60}\d[\d,]{2,}.{0,20}(bhej|jama|send|transfer)"]),
 (60, "Urgent money request from someone who says not to call", [
  r"\d[\d,]{2,}.{0,40}(bhej|send).{0,60}(call (mat|na|nah)|(don't|do not) call)"]),
 (40, "Delivery or customs problem with a shortened link", [
  r"(parcel|package|delivery|shipment|customs|courier).{0,100}(bit\.ly|tinyurl\.com|cutt\.ly|is\.gd)"]),
 (40, "Asks you to pay first in order to get money, a prize or a parcel", [
  r"\b(pay|send|deposit|transfer) .{0,15}\d[\d,]{2,}.{0,30}\b(to|and) (get|claim|receive|release|collect|withdraw)\b"]),
 (30, "Unexpected CV contact asking you to click a link: verify the company first", [
  r"(cv|resume|profile).{0,80}(click|link|register)", r"(click|register).{0,40}link.{0,80}(cv|resume)",
  r"(سی وی|پروفائل).{0,80}(لنک|رجسٹر|کلک)", r"(सीवी|प्रोफ़ाइल|प्रोफाइल).{0,80}(लिंक|रजिस्टर|क्लिक)"]),
 (30, "Says you were selected, approved or won something: confirm it at the official source", [
  r"(visa|application) .{0,15}(approved|accepted)", r"(?<!if )(?<!whether )(you|u) (have been|are|were|got) (s\w?r?elected|selected|shortlisted|approved)",
  r"(visa|scholarship|certification|course|internship|job) .{0,30}(approve|select|manzoor|muntakhib)",
  r"(آپ|ویزا).{0,40}(منتخب|منظور)", r"(आप|वीज़ा|वीजा).{0,40}(चयन|चुने|मंज़ूर|मंजूर|स्वीकृत)"]),
 (40, "Asks for a deposit or payment", [
  r"(deposit|send|pay|transfer) .{0,25}(\bfee|(rs\.?|pkr|inr|₹|\$) ?\d)", r"(rs\.?|pkr|inr|₹|\$) ?[\d,]+ .{0,30}(jama|bhej|send|transfer|deposit)",
  r"(uniform|kit|laptop|file|verification) .{0,20}(fee|charges|deposit)", r"(फीस|शुल्क|रुपये|रुपए).{0,30}(जमा|भेज)", r"(روپے|رقم|فیس).{0,30}(جمع|بھیج)"]),
 (60, "Asks you to pass on a verification code", [
  r"\b(code|otp)\b.{0,40}(de ?dein|de do|dedo|bhej|bata)", r"(کوڈ).{0,30}(بھیج|بتا|دے دیں)", r"(कोड).{0,30}(भेज|बता|दे दी)"]),
 (40, "Asks you to pay money (real employers do not charge applicants)", [
  r"(registration|processing|security|training|verification|medical|visa|application) (fee|fees|charges?|deposit)",
  r"(fees?|charges|paisay|paise|raqam|amount) .{0,25}(jama|bhej|send|transfer|ada) ?(kar|karein|karen|karwa|do|dein)",
  PAY + r".{0,40}(send|bhej|jama|transfer|pay)", r"(send|bhej|jama|transfer|pay).{0,40}" + PAY,
  r"فیس.{0,30}(جمع|بھیج|ادا)", r"(पंजीकरण|रजिस्ट्रेशन) (शुल्क|फीस)", r"رسوم (التسجیل|التاشیرة|المعالجة)"]),
 (45, "Asks for an OTP, password, PIN or bank/card details", [
  r"(send|share|enter|confirm|verify|provide|bhej\w*|bata\w*).{0,30}\b(otp|password|pin|cvv|card number|verification code)\b",
  r"\b(otp|password|pin|cvv|code)\b.{0,30}(send|share|bhej|bata|batay)",
  r"(او ٹی پی|پاس ورڈ|پن کوڈ).{0,30}(بھیج|بتا|شیئر)", r"(ओटीपी|पासवर्ड).{0,30}(भेज|बता)",
  r"(ارسل|شارک).{0,30}(رمز التحقق|کلمة المرور)"]),
 (25, "Job offer with no real hiring process", [
  r"(no|without) (interview|experience)( is)?( required| needed)?", r"(directly|already) (selected|hired|shortlisted)",
  r"(bina|baghair) (interview|tajurba|experience)", r"(aap|ap) ?(ko)? .{0,20}(select|shortlist|muntakhib) (kar liya|ho ga?ye)",
  r"بغیر (انٹرویو|تجربہ)", r"बिना (इंटरव्यू|अनुभव)", r"بدون (مقابلة|خبرة)"]),
 (20, "Promises unusually easy money", [
  r"(earn|kamayen|kamaein|kamao|kamayein).{0,30}(daily|per day|rozana|roz|ghar (bethay|baithe))",
  r"(rozana|daily|per day).{0,20}(rs\.?|pkr|inr|\$|₹) ?\d", r"ghar (bethay|baithe|bethe).{0,30}(kama|job|kaam)",
  r"work from home.{0,40}(earn|\$|rs|pkr)", r"گھر بیٹھے.{0,30}(کمائ|کمائیں|نوکری)",
  r"घर बैठे.{0,30}(कमा|नौकरी)", r"(اربح|ربح).{0,30}(یومیا|من المنزل)"]),
 (30, "Looks like a paid like/review/task scam", [
  r"(like|subscribe|review|rate).{0,30}(videos?|products?|hotels?).{0,30}(earn|paid|rs|\$)",
  r"(prepaid|vip) task", r"(videos?) like (kar|karne).{0,30}(paisay|kama|rs)"]),
 (35, "Claims you won a prize or grant you did not ask for", [
  r"(you have|you've) won", r"lottery|lucky draw|qurandazi", r"(inaam|inam) .{0,20}(nikla|jeet)",
  r"(benazir|bisp|ehsaas).{0,40}(raqam|amount|call|rabta)", r"(انعام|لاٹری).{0,30}(نکل|جیت)",
  r"(लॉटरी|इनाम).{0,30}(जीत|निकल)", r"(ربحت|فزت).{0,20}(جائزة)?"]),
 (15, "Pressures you to act fast or threatens you", [
  r"urgent|immediately|within \d+ (hours?|minutes?)|last chance|limited (seats|slots)",
  r"(account|sim|atm card).{0,30}(block|suspend|band)", r"\b(fori|foran|jaldi)\b|aaj hi|akhri mauqa",
  r"فوری|آج ہی|بلاک", r"तुरंत|आज ही", r"عاجل|فورا"]),
 (15, "Moves hiring or support to a personal chat app", [
  r"(whatsapp|telegram).{0,30}(hr|manager|contact|message|msg|rabta)",
  r"(contact|message|msg|rabta|apply).{0,30}(whatsapp|telegram)", r"(واٹس ایپ|ٹیلی گرام).{0,20}(رابطہ|میسج)"]),
 (15, "Company uses a free email address", [
  r"\b(hr|recruit\w*|careers?|jobs?|hiring|support)[\w.+-]*@(gmail|yahoo|hotmail|outlook)\.com"]),
]
RULES = [(w, why, [re.compile(fold(p)) for p in ps]) for w, why, ps in RULES]

BRANDS = {"paypal": ["paypal.com"], "easypaisa": ["easypaisa.com.pk"], "jazzcash": ["jazzcash.com.pk"],
          "daraz": ["daraz.pk"], "amazon": ["amazon.com", "amazon.ae", "amazon.in", "amazon.sa", "amazon.co.uk"],
          "linkedin": ["linkedin.com"]}
SAFE_ADVICE = [r"(never|do not|don't) (share|send) (your |this )?(otp|pin|password|code|cnic|id card)( number)?((, or|,| or| and) ?(your )?(otp|pin|password|code|cnic|id card)( number)?)*( with anyone)?",
               r"(never|do not|don't) (share|send) (your |this )?(otp|pin|password|code)( with anyone)?",
               r"(او ٹی پی|کوڈ)[^۔.!]{0,30}(نہ|مت) (بتائیں|بھیجیں|شیئر کریں)",
               r"(ओटीपी|कोड)[^।.!]{0,30}(न|ना|मत) (बताएं|भेजें)",
               r"(otp|pin|password|code) (kisi (ko|ke sath|se) )?(share )?(na|nah|mat) (karein|karen|batayen|batain|bataen)"]

def check_links(text):
    hits = []
    for u in re.findall(r"(?:https?://|www\.|bit\.ly/|tinyurl\.com/|cutt\.ly/)[^\s<>\"]+", text, re.I):
        try:
            host = (urlparse(u if u.lower().startswith("http") else "http://" + u).hostname or "")
        except ValueError:
            continue
        host = host.removeprefix("www.")
        if host in ("bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.co"):
            hits.append((20, f"Shortened link hides the real site: {host}"))
        if re.fullmatch(r"\d+(\.\d+){3}", host):
            hits.append((30, f"Link goes to a bare number address: {host}"))
        if "xn--" in host:
            hits.append((30, f"Link uses look-alike characters: {host}"))
        for brand, real in BRANDS.items():
            if brand in host and not any(host == d or host.endswith("." + d) for d in real):
                hits.append((35, f'Link uses the name "{brand}" but is not its official site: {host}'))
    return hits

def check_sender(text):
    """Flag an email domain that resembles, but differs from, a linked website (forexample.com vs example.com)."""
    senders = re.findall(r"[\w.+-]+@([\w-]+)\.([a-z.]{2,})", text, re.I)
    sites = re.findall(r"https?://(?:www\.)?([\w-]+)\.([a-z.]{2,})", text, re.I)
    for name, end in senders:
        for site, site_end in sites:
            if len(site) >= 5 and site.lower() in name.lower() and (name + "." + end).lower() != (site + "." + site_end).lower():
                return [(30, f"Sender domain {name}.{end} differs from the website {site}.{site_end}: confirm through the official site")]
    return []

_models = {}
def load(name):
    import joblib
    if name not in _models:
        _models[name] = joblib.load(HERE / name)  # only load files you created
    return _models[name]

def model_probability(raw):
    """Highest phishing probability from the models, or None."""
    probs = []
    try:
        probs.append(float(load("multi_model.pkl").predict_proba([norm(raw)])[0][1]))
    except Exception as e:
        print(f"Multilingual model not used: {e}", file=sys.stderr)
    if sum(c.isascii() for c in raw) >= 0.9 * len(raw):  # original model: English script only
        try:
            x = load("vectorizer.pkl").transform([raw])
            probs.append(float(load("model.pkl").predict_proba(x)[0][1]))
        except Exception as e:
            print(f"Original model not used: {e}", file=sys.stderr)
    return max(probs, default=None)

def analyze(raw):
    text = norm(raw)
    secret_text = text
    for p in SAFE_ADVICE:
        secret_text = re.sub(p, "", secret_text)
    hits = [(w, why) for w, why, ps in RULES
            if any(p.search(secret_text if "OTP" in why or "code" in why else text) for p in ps)]
    hits += check_links(raw) + check_sender(raw)
    score = min(100, sum(w for w, _ in hits))
    prob = model_probability(raw)
    if prob is not None and prob >= 0.8 and score < 30:
        score = 30
        hits.append((0, "The trained model finds this similar to phishing emails"))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"level": level, "score": score, "reasons": list(dict.fromkeys(r for _, r in hits)),
            "model_probability": prob}

if __name__ == "__main__":
    raw = Path(sys.argv[1]).read_text(encoding="utf-8") if len(sys.argv) > 1 else sys.stdin.read()
    print(json.dumps(analyze(raw), ensure_ascii=False, indent=2))
