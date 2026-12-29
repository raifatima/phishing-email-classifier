"""Run: uvicorn api:app --host 0.0.0.0 --port 8000   Docs page: /docs"""
import os, secrets
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from detector import analyze
from webcheck import check_email, check_url

app = FastAPI(title="Scam checker API")
API_KEY = os.getenv("API_KEY")  # set on the server, never commit it to GitHub

class Message(BaseModel):
    text: str = Field(min_length=1, max_length=20000)

@app.post("/check")
def check(msg: Message, x_api_key: str = Header("")):
    if API_KEY and not secrets.compare_digest(x_api_key.encode(), API_KEY.encode()):
        raise HTTPException(401, "Wrong or missing API key")
    return analyze(msg.text)  # messages are not stored or logged by this code

class Link(BaseModel):
    url: str = Field(min_length=3, max_length=2000)

class Sender(BaseModel):
    sender: str = Field(max_length=320)
    reply_to: str = Field("", max_length=320)
    headers: str = Field("", max_length=20000)
    official_site: str = Field("", max_length=300)

def authorise(key):
    if API_KEY and not secrets.compare_digest(key.encode(), API_KEY.encode()):
        raise HTTPException(401, "Wrong or missing API key")

@app.post("/check-url")
def url_check(body: Link, x_api_key: str = Header("")):
    authorise(x_api_key)
    return check_url(body.url)

@app.post("/check-email")
def email_check(body: Sender, x_api_key: str = Header("")):
    authorise(x_api_key)
    return check_email(body.sender, body.reply_to, body.headers, body.official_site)
