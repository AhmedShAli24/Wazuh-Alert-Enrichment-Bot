import asyncio

import httpx

from app.enrich.abuseipdb import check_ip
from app.enrich.virustotal import check_hash


async def safe_lookup(lookup_func, value: str) -> dict:
    """Run one lookup. If it fails, return an error dict instead of crashing."""
    try:
        return await lookup_func(value)
    except httpx.TimeoutException:
        return {"value": value, "error": "timeout"}
    except httpx.HTTPStatusError as e:
        return {"value": value, "error": f"HTTP {e.response.status_code}"}
    except httpx.RequestError as e:
        return {"value": value, "error": f"network error: {type(e).__name__}"}


async def enrich_iocs(iocs: dict) -> dict:
    """Look up every IP and hash at the same time."""
    ip_tasks = [safe_lookup(check_ip, ip) for ip in iocs["ips"]]
    hash_tasks = [safe_lookup(check_hash, h) for h in iocs["hashes"]]

    results = await asyncio.gather(*ip_tasks, *hash_tasks)

    num_ips = len(ip_tasks)
    return {
        "ips": results[:num_ips],
        "hashes": results[num_ips:],
    }