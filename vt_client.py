import os
import requests

API_KEY = os.getenv("VT_API_KEY")
if not API_KEY:
    raise EnvironmentError("VT_API_KEY not set")

HEADERS = {"x-apikey": API_KEY}

# -------- URL SCAN --------
def submit_url(url):
    endpoint = "https://www.virustotal.com/api/v3/urls"
    headers = {
        "x-apikey": API_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
    }
    response = requests.post(endpoint, headers=headers, data={"url": url})
    response.raise_for_status()
    return response.json()

# -------- FILE SCAN --------
def submit_file(filepath):
    endpoint = "https://www.virustotal.com/api/v3/files"
    with open(filepath, "rb") as f:
        response = requests.post(
            endpoint,
            headers=HEADERS,
            files={"file": f}
        )
    response.raise_for_status()
    return response.json()

# -------- DOMAIN LOOKUP --------
def lookup_domain(domain):
    endpoint = f"https://www.virustotal.com/api/v3/domains/{domain}"
    response = requests.get(endpoint, headers=HEADERS)
    response.raise_for_status()
    return response.json()

# -------- FETCH ANALYSIS RESULT --------
def fetch_analysis(analysis_id):
    endpoint = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    response = requests.get(endpoint, headers=HEADERS)
    response.raise_for_status()
    return response.json()
