import ipaddress


def is_public_ip(ip: str) -> bool:
    """Return True if `ip` is a valid, public (internet-routable) IP address."""
    try:
       ip_obj = ipaddress.ip_address(ip) 
       return ip_obj.is_global
    except:
        return False

    
def extract_iocs(alert: dict) -> dict:
    """Pull IPs and file hashes out of a Wazuh alert."""
    ips = []
    hashes = []

    srcip = alert.get("data", {}).get("srcip")
    if srcip and is_public_ip(srcip):
        ips.append(srcip)
    
    sha_hashed = alert.get("syscheck", {}).get("sha256_after")
    if sha_hashed:
        hashes.append(sha_hashed)

    return {"ips": ips, "hashes": hashes}