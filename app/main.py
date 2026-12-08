import json

from fastapi import FastAPI

from app.enrichment import enrich_iocs
from app.extract import extract_iocs
from app.scoring import score_alert
from app.config import SETTINGS
from app.notify import build_embed, send_discord
import httpx

app = FastAPI()

@app.post("/webhook")
async def receive_alert(alert: dict):
    description = alert["rule"]["description"]
    iocs = extract_iocs(alert)
    enrichment = await enrich_iocs(iocs)
    risk = score_alert(alert, enrichment)

    print(f"\n[{risk['severity'].upper()} | {risk['score']}/100] {description}")

    if risk["score"] >= SETTINGS["notifications"]["min_score"]:
        try:
            await send_discord(build_embed(alert, enrichment, risk))
            print("  → sent to Discord")
        except httpx.HTTPError as e:
            print(f"  ✗ Discord notification failed: {e}")

    return {"status": "received", "score": risk["score"]}