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

    return {
        "ip": ip,
        "abuse_score": data.get("abuseConfidenceScore"),
        "country": data.get("countryCode"),
        "domain": data.get("domain"),
        "hostnames": data.get("hostnames"),
    }