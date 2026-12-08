import httpx

from app.config import DISCORD_WEBHOOK_URL

COLORS = {"high": 0xE74C3C, "medium": 0xF39C12, "low": 0x2ECC71}
EMOJI = {"high": "🔴", "medium": "🟠", "low": "🟢"}


def format_ip(r: dict) -> str:
    if "error" in r:
        return f"`{r['value']}`: lookup failed ({r['error']})"
    link = f"https://www.abuseipdb.com/check/{r['ip']}"
    return f"`{r['ip']}`: score {r.get('abuse_score')}/100 ({r.get('country') or 'N/A'}) · [AbuseIPDB]({link})"


def format_hash(r: dict) -> str:
    if "error" in r:
        return f"`{r['value'][:12]}...`: lookup failed ({r['error']})"
    if not r["found"]:
        return f"`{r['hash'][:12]}...`: unknown to VirusTotal"
    return (
        f"`{r['hash'][:12]}...`: {r['malicious']}/{r['total_engines']} engines · "
        f"[VirusTotal]({r['link']})"
    )


def build_embed(alert: dict, enrichment: dict, risk: dict) -> dict:
    """Turn a scored alert into a Discord embed (a formatted message card)."""
    severity = risk["severity"]
    rule = alert["rule"]

    title = f"{EMOJI[severity]} [{severity.upper()}] {risk['score']}/100: {rule['description']}"

    fields = [
        {"name": "Agent", "value": alert.get("agent", {}).get("name", "unknown"), "inline": True},
        {"name": "Rule", "value": f"{rule['id']} (level {rule['level']})", "inline": True},
        {"name": "Time", "value": alert.get("timestamp", "unknown"), "inline": True},
    ]
    if enrichment["ips"]:
        fields.append({"name": "IPs", "value": "\n".join(format_ip(r) for r in enrichment["ips"])})
    if enrichment["hashes"]:
        fields.append({"name": "Hashes", "value": "\n".join(format_hash(r) for r in enrichment["hashes"])})

    return {
        "title": title[:256],
        "description": "\n".join(f"• {reason}" for reason in risk["reasons"])[:4096],
        "color": COLORS[severity],
        "fields": fields,
        "footer": {"text": "Triagent"},
    }


async def send_discord(embed: dict) -> None:
    """Post one embed to the Discord channel."""
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(DISCORD_WEBHOOK_URL, json={"embeds": [embed]})
    response.raise_for_status()