import streamlit as st
import pandas as pd
from detector import analyze
from webcheck import check_email, check_url

st.title("Phishing Email Classifier")
st.caption("Emails, messages and job offers in English, Roman Urdu, Urdu and Hindi. A low result does not prove safety.")

LABEL = {"high": "HIGH RISK", "medium": "VERIFY FIRST", "low": "NO STRONG WARNING SIGNS"}

VERIFY = ("Do not reply, pay, click links or share codes until you verify the source. "
          "Find the official website yourself and contact the organisation using the number or email listed there, "
          "not the details in the message.")

def alert(level):
    box = {"high": st.error, "medium": st.warning, "low": st.info}.get(level, st.warning)
    if level == "low":
        st.info("No common scam signs found. This does not confirm who sent it or whether it is true. "
                "If unsure, check with someone you trust.")
    else:
        box("ALERT: " + VERIFY)

def classify_email(email_text):
    r = analyze(str(email_text))
    return LABEL[r["level"]], r["score"], "; ".join(r["reasons"])

with st.expander("How to use this app"):
    st.markdown("""
**Got a message?** (email, SMS or WhatsApp) Paste it in the first box and click the button below it.

**Got only a link?** Do not open it. Paste it under *Website address* and click *Check website*.

**Checking an email sender?** Enter the sender's address and the company's official website, which you search for yourself. Then click *Check sender*. Other boxes are optional.

**Many messages?** Upload a CSV file with a column named `email_text`.

| Result | What to do |
|---|---|
| HIGH RISK | Do not reply, pay or click. Block and report. |
| VERIFY FIRST | Confirm through the official website before doing anything. |
| NO STRONG WARNING SIGNS | Still take care. This does not prove it is safe. |

**OTP codes:** enter a code yourself, only for a login you started. Never send or read it to another person. If you did not ask for a code, do not enter or share it.

Do not paste passwords, OTPs or ID card numbers here.
""")

# --- Single email classifier ---
email_text = st.text_area("Paste email text here:", placeholder="Example: You are selected for a job. Pay Rs 2,000 registration fee today.")
if st.button("Classify"):
    if email_text.strip() == "":
        st.warning("Please paste some email text first.")
    else:
        result, score, reasons = classify_email(email_text)
        st.write(f"**Result:** {result} (risk score {score}/100)")
        alert(next(k for k, v in LABEL.items() if v == result))
        if reasons:
            st.write(reasons)

st.divider()

# --- Batch analysis via CSV upload ---
st.subheader("Batch Analysis: Upload a CSV")
st.caption("CSV should have a column named 'email_text'")

uploaded_file = st.file_uploader("Upload a CSV of emails", type="csv")

if uploaded_file is not None:
    df = pd.read_csv(uploaded_file)
    st.write("Preview of your data:")
    st.dataframe(df)

   
    if "email_text" in df.columns:
        
        try:
            results = df["email_text"].fillna("").apply(classify_email)
            df["prediction"] = results.apply(lambda x: x[0])
            df["risk_score"] = results.apply(lambda x: x[1])
            df["reasons"] = results.apply(lambda x: x[2])

            st.warning("ALERT: " + VERIFY)
            st.write("Classified Results:")
            st.dataframe(df)

            st.write("Basic Stats:")
            st.write(f"Total emails: {len(df)}")
            for label in LABEL.values():
                st.write(f"{label}: {(df['prediction'] == label).sum()}")
            st.write(f"Average risk score: {df['risk_score'].mean():.1f}")
            st.write(f"Highest risk score: {df['risk_score'].max()}")
        except Exception as e:
            st.error(f"Something broke during classification: {e}")
    else:
        st.error("CSV must have a column named 'email_text'")

st.subheader("Check a website or email sender")
st.caption("Website addresses and domains are sent to lookup services. A low result does not prove they are safe.")

def show(r):
    st.write(f"**{LABEL.get(r['level'], 'Could not check')}**")
    alert(r['level'])
    for reason in r["reasons"]:
        st.write("- " + reason)
    if r["not_checked"]:
        st.caption("Not checked: " + ", ".join(r["not_checked"]))

url = st.text_input("Website address", placeholder="Example: https://company.example/careers")
if st.button("Check website") and url:
    show(check_url(url))
sender = st.text_input("Sender's email address", placeholder="Example: hr@company.example", help="The address in the From line.")
reply_to = st.text_input("Reply-to address (optional)", placeholder="Usually empty. Example: company.jobs@gmail.com", help="Fill only if Reply goes to a different address.")
official = st.text_input("Company's official website (required: search for it yourself, do not copy it from the email)", placeholder="Example: company.example")
headers = st.text_area("Full email headers (optional)", placeholder="Usually empty. Gmail: open the email, three dots, Show original, then paste here.")
if st.button("Check sender"):
    if "@" not in sender or "." not in official:
        st.error("Enter both the sender's email address and the company's official website.")
    else:
        show(check_email(sender, reply_to, headers, official))

st.divider()
st.caption(
    "**Disclaimer:** This tool detects common signs of scams and phishing and rates the risk. "
    "It is not final proof: it can miss scams or flag genuine messages. Verify through a source "
    "you trust before you pay, reply, click or share information. If you've already sent money "
    "or a code, contact your bank or wallet provider immediately."
)
