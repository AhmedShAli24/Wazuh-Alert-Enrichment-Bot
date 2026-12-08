import httpx

from app.config import VIRUSTOTAL_API_KEY

VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files"


async def check_hash(file_hash: str) -> dict:
    """Look up a file hash on VirusTotal and return a short summary."""
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(f"{VIRUSTOTAL_URL}/{file_hash}", headers=headers)


    if response.status_code == 404:
        return {"hash": file_hash, "found": False}

    response.raise_for_status()

    attributes = response.json()["data"]["attributes"]
    stats = attributes["last_analysis_stats"]

    return {
        "hash": file_hash,
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total_engines": sum(stats.values()),
        "name": attributes.get("meaningful_name"),
        "file_type": attributes.get("type_description"),
        "link": f"https://www.virustotal.com/gui/file/{file_hash}",
    }