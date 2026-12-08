import httpx

from app.config import ABUSEIPDB_API_KEY

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


async def check_ip(ip: str) -> dict:
    """Look up an IP on AbuseIPDB and return a short summary."""
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
    }

    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(ABUSEIPDB_URL, headers=headers, params=params)

    response.raise_for_status()
    data = response.json()["data"]

    # TODO 3: return a SMALL dict with just the fields you picked in Stage 1.
    #         Use your own clear key names, e.g. "abuse_score" instead of
    #         AbuseIPDB's "abuseConfidenceScore".
    return {
        "IP": ip,
        "Absue Confidences Score": data.get("abuseConfidenceScore"),
        "Domain": data.get("domain"),
        "Hostname" : data.get("hostnames"),
        "Country" : data.get("countryCode")    
        }