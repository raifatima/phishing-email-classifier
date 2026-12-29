"""python train.py  -> multi_model.pkl. Add real, anonymised messages to real_messages.csv (text,label; 1=scam)."""
import itertools, os, pickle
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from detector import norm

def fill(templates, items):
    return [t.format(x=x) for t, x in itertools.product(templates, items)]

scam = (
 fill(["You have won {x}! Pay a small fee to claim it.", "Your {x} is approved. Deposit the charges today.",
       "Congratulations, selected for {x}. Send payment to confirm your seat."], ["a prize", "your visa", "a job", "a certification", "a scholarship", "a free laptop"]) +
 fill(["Aap ka {x} nikla hai, pehle fees bhejein.", "Mubarak! {x} ke liye select ho gaye, paisay jama karwayein.", "{x} confirm karne ke liye Easypaisa karein."], ["inaam", "visa", "job", "course", "loan"]) +
 fill(["آپ کا {x} منظور ہو گیا ہے، فیس جمع کروائیں۔", "مبارک ہو! {x} حاصل کرنے کے لیے رقم بھیجیں۔"], ["ویزا", "انعام", "قرض", "وظیفہ"]) +
 fill(["आपका {x} मंज़ूर हो गया है, शुल्क जमा करें।", "बधाई हो! {x} पाने के लिए पैसे भेजें।"], ["वीज़ा", "इनाम", "लोन", "नौकरी"]) +
 fill(["Please tell me the {x} you just received.", "Woh {x} jo abhi aya hai mujhe bhej dein."], ["code", "OTP", "PIN"]))
genuine = (
 fill(["Your {x} interview is on Monday at our office.", "Your {x} status is available on the official portal. No payment is needed by message.",
       "Reminder: please bring documents for your {x}."], ["job", "visa", "certification", "scholarship", "internship", "course"]) +
 fill(["Aap ka {x} kal hai, documents saath layein.", "{x} ki details official website par check karein.", "Ammi {x} le aana ghar aate hue."], ["interview", "class", "result", "doodh", "sabzi"]) +
 fill(["آپ کا {x} کل ہے، دفتر تشریف لائیں۔", "{x} کی تفصیل سرکاری ویب سائٹ پر دیکھیں۔"], ["انٹرویو", "امتحان", "نتیجہ", "اجلاس"]) +
 fill(["आपका {x} कल है, दफ़्तर आइए।", "{x} की जानकारी आधिकारिक वेबसाइट पर देखें।"], ["इंटरव्यू", "परीक्षा", "परिणाम", "बैठक"]) +
 fill(["Your {x} is 4821. Never share it with anyone.", "Aap ka {x} 9912 hai. Kisi ko na batayen."], ["code", "OTP", "PIN"]))

texts, labels = scam + genuine, [1] * len(scam) + [0] * len(genuine)
if os.path.exists("real_messages.csv"):
    df = pd.read_csv("real_messages.csv").dropna()
    texts += list(df.text); labels += [int(v) for v in df.label]
model = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True),
                      LogisticRegression(C=5, class_weight="balanced", max_iter=2000))
model.fit([norm(t) for t in texts], labels)
with open("multi_model.pkl", "wb") as f:
    pickle.dump(model, f)
print(f"Trained on {len(texts)} messages ({sum(labels)} scam).")
