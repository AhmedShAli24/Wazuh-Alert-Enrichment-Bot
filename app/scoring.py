from app.config import SETTINGS

S = SETTINGS["scoring"]


def score_alert(alert: dict, enrichment: dict) -> dict:
    """Combine Wazuh severity and threat intel into one 0-100 risk score."""
    reasons = []

    level = alert["rule"]["level"]
    wazuh_score = level / 15 * 100
    reasons.append(f"Wazuh rule level {level}/15")

    abuse_score = 0
    for r in enrichment["ips"]:
        if "error" in r:
            reasons.append(f"AbuseIPDB lookup failed for {r['value']}: {r['error']}")
        else:
            abuse_score = max(abuse_score, r["abuse_score"] or 0)
            reasons.append(f"IP {r['ip']} has AbuseIPDB score {r['abuse_score']}/100")

    vt_score = 0
    for r in enrichment["hashes"]:
        if "error" in r:
            reasons.append(f"VirusTotal lookup failed for {r['value']}: {r['error']}")
        elif not r["found"]:
            reasons.append(f"Hash {r['hash'][:12]}... is unknown to VirusTotal")
        else:
            points = min(100, r["malicious"] * S["vt_points_per_engine"])
            vt_score = max(vt_score, points)
            reasons.append(
                f"Hash {r['hash'][:12]}... flagged by {r['malicious']}/{r['total_engines']} engines"
            )

    intel_score = max(abuse_score, vt_score)
    final = round(S["wazuh_weight"] * wazuh_score + S["intel_weight"] * intel_score)

    if final >= S["thresholds"]["high"]:
        severity = "high"
    elif final >= S["thresholds"]["medium"]:
        severity = "medium"
    else:
        severity = "low"

    return {"score": final, "severity": severity, "reasons": reasons}