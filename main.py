import os
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

# CORS allow (taaki frontend se request aa sake)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Google Safe Browsing API Key (Render me ENV variable set karo: API_KEY)
API_KEY = os.getenv("API_KEY")
API_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

class URLItem(BaseModel):
    url: str

@app.post("/check")
def check_url(item: URLItem):
    url = item.url.strip().lower()

    # Suspicious keywords & TLDs
    suspicious_keywords = ["login", "secure", "update", "bank", "paypal", "verify"]
    suspicious_tlds = [".ga", ".gq", ".ml", ".tk", ".cf", ".xyz"]

    # Prepare request for Google Safe Browsing
    body = {
        "client": {"clientId": "phishing-detector", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(API_URL, json=body)
        result = response.json()
    except Exception as e:
        return {"result": f"❌ API Error: {str(e)}"}

    # 1. Google Safe Browsing check
    if "matches" in result:
        return {"result": "🚨 Danger! This site is unsafe (Google Flagged)"}

    # 2. Custom keyword + TLD check
    if any(word in url for word in suspicious_keywords) or any(url.endswith(tld) for tld in suspicious_tlds):
        return {"result": "⚠️ Suspicious! This site looks risky"}

    # 3. Otherwise safe
    return {"result": "✅ Safe! No threats detected"}

