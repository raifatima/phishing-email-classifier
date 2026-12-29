"""python test_skill.py   Expected: high, medium (verify) or low."""
from detector import analyze
CASES = [
 # unsolicited marketplace outreach from a look-alike domain
 ("medium","From: sam@forexamplemarket.example  Saw your project on GitHub. We run a marketplace where developers sell skills and you earn from every sale. Payouts run in USDC after an identity check. https://www.examplemarket.example/sell"),
 ("low","From: info@examplemarket.example  Listing is free. The guide is at https://www.examplemarket.example/guide"),
 ("medium","we see your cv on linkdn so you have to rigisterd with us on clicking this link"),
 # earlier misses
 ("high","HR here. Kindly deposit Rs 2000 for your uniform before joining."),
 ("high","Sir apka code aya hoga, wo mujhe de dein please."),
 ("medium","Reminder: university admission processing fee is due Friday. Pay at the accounts office."),
 # new messages, not in the training templates
 ("medium","You have won!"),
 ("high","Your visa has been approved. Deposit the embassy fee of $300 today."),
 ("medium","For certification you have been selected."),
 ("high","Dear student, you are selected for scholarship. Send Rs 1500 to 03001234567."),
 ("high","آپ کا ویزا منظور ہو گیا ہے۔ پچاس ہزار روپے جمع کروائیں۔"),
 ("high","आपका चयन हो गया है। 999 रुपये आज ही जमा करें।"),
 ("high","Aap ka loan manzoor ho gaya, 3000 rupay bhej dein."),
 ("high","भाई आपके फोन पर जो कोड आया है वो बता दो"),
 ("high","Ami hospital mein hain, jaldi 5000 is number par bhej do, call mat karna."),
 ("high","Your parcel is on hold. Clear customs here: http://bit.ly/pk-parcel"),
 ("low","Your visa appointment is on 5 January. Check details on the official portal."),
 ("low","کسی کو اپنا او ٹی پی نہ بتائیں۔"),
 ("low","कल ऑफिस में मीटिंग है, समय पर आना।"),
 ("low","Kal class 9 baje hogi, notes le aana."),
 ("low","Thanks for applying. We will email you if you are shortlisted."),
]
wrong = 0
for want, msg in CASES:
    r = analyze(msg)
    wrong += r["level"] != want
    print("OK  " if r["level"] == want else "MISS", f"want={want} got={r['level']} {msg}")
print(f"{len(CASES)-wrong}/{len(CASES)} as expected")
