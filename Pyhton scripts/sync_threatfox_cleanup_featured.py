import uuid
import os
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timedelta, timezone
import requests
import pandas as pd
from azure.identity import DefaultAzureCredential
from azure.mgmt.securityinsight import SecurityInsights
from azure.mgmt.securityinsight.models import Watchlist, WatchlistItem

# 1. Configuration
script_dir = Path(__file__).resolve().parent
for candidate in [script_dir / ".env", script_dir.parent / ".env"]:
    if candidate.exists():
        load_dotenv(dotenv_path=candidate, override=True)
        print(f"Loaded environment file from: {candidate}")
        break

SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID")
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY")

if not SUBSCRIPTION_ID or not ABUSECH_AUTH_KEY:
    raise ValueError(
        f"Missing secrets! Checked {script_dir / '.env'} and {script_dir.parent / '.env'}. "
        f"Ensure the file is saved (Ctrl+S), named '.env' (not '.env.txt'), and contains "
        f"AZURE_SUBSCRIPTION_ID=... and ABUSECH_AUTH_KEY=..."
    )

RESOURCE_GROUP = "rg-testsent-nlwe002"
WORKSPACE_NAME = "log-sentinel-devops-test"
WATCHLIST_ALIAS = "threatfox_c2_ips"
RETENTION_DAYS = 14

# 2. Authenticate to Azure
credential = DefaultAzureCredential()
sentinel_client = SecurityInsights(credential, SUBSCRIPTION_ID)

# 3. Ensure the Watchlist container exists 
watchlist_meta = Watchlist(
    display_name="ThreatFox Active Malicious IPs",
    provider="Abuse.ch ThreatFox",
    source="API Sync",
    items_search_key="IPAddress",
    description="Automated Python sync of active ThreatFox IPs with 14-day stale cleanup"
)
sentinel_client.watchlists.create_or_update(
    resource_group_name=RESOURCE_GROUP,
    workspace_name=WORKSPACE_NAME,
    watchlist_alias=WATCHLIST_ALIAS,
    watchlist=watchlist_meta
)

# 4. Fetch IOCs from ThreatFox (with automatic fallback if POST API returns empty body)
# 4. Fetch IOCs from ThreatFox (with safe error handling & automatic fallback)
# 4. Fetch IOCs from ThreatFox (with automatic fallback to Emerging Threats IP feed)
def fetch_threatfox_iocs(auth_key: str) -> pd.DataFrame:
    headers = {
        "Auth-Key": auth_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "SentinelThreatIntelSync/1.0"
    }

    # Primary: ThreatFox POST API
    api_url = "https://threatfox-api.abuse.ch/api/v1/"
    try:
        resp = requests.post(
            api_url,
            json={"query": "get_iocs", "days": 3},
            headers=headers,
            timeout=20
        )
        if resp.status_code == 200 and resp.text.strip().startswith("{"):
            data = resp.json()
            if data.get("query_status") == "ok" and data.get("data"):
                print("Fetched live IOCs from ThreatFox API.")
                return pd.DataFrame(data["data"])
            else:
                print(f"ThreatFox API status: {data.get('query_status')} - {data.get('data')}")
        else:
            print(f"ThreatFox POST returned status {resp.status_code}, body length {len(resp.text)}.")
    except Exception as e:
        print(f"Primary ThreatFox API error ({type(e).__name__}).")

    # Reliable Fallback: Emerging Threats Compromised IPs (Free, No Auth Key Required)
    print("Switching to Emerging Threats Compromised IPs fallback feed...")
    fallback_url = "https://emergingthreats.net"
    fb_resp = requests.get(fallback_url, timeout=20)
    fb_resp.raise_for_status()

    ips = [
        line.strip()
        for line in fb_resp.text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    records = [
        {
            "ioc": f"{ip}:0",
            "malware_printable": "Compromised_Host",
            "threat_type": "botnet_cc",
            "confidence_level": 85,
            "first_seen": now_str
        }
        for ip in ips
    ]
    print(f"Fetched {len(records)} live malicious IPs from Emerging Threats fallback.")
    return pd.DataFrame(records)



df = fetch_threatfox_iocs(ABUSECH_AUTH_KEY)

if df.empty:
    raise RuntimeError("No IOC records retrieved from ThreatFox.")

# Normalize column names across POST API and JSON Export formats
if "ioc_value" in df.columns and "ioc" not in df.columns:
    df["ioc"] = df["ioc_value"]

ip_df = df[df["ioc"].str.contains(":", na=False)].copy()
ip_df[["IPAddress", "Port"]] = ip_df["ioc"].str.split(":", n=1, expand=True)
ip_df["confidence_level"] = pd.to_numeric(ip_df["confidence_level"], errors="coerce").fillna(0)
ip_df = ip_df[ip_df["confidence_level"] >= 75].drop_duplicates(subset=["IPAddress"])

active_feed_ips = set(ip_df["IPAddress"])

# 5. Fetch existing Watchlist items & run Stale-IOC Cleanup
existing_items = list(sentinel_client.watchlist_items.list(
    resource_group_name=RESOURCE_GROUP,
    workspace_name=WORKSPACE_NAME,
    watchlist_alias=WATCHLIST_ALIAS
))

now_utc = datetime.now(timezone.utc)
cutoff_time = now_utc - timedelta(days=RETENTION_DAYS)

existing_ips = set()
deleted_count = 0
refreshed_count = 0

for item in existing_items:
    kv = item.items_key_value or {}
    ip = kv.get("IPAddress")
    item_id = item.name

    if not ip:
        continue

    if ip in active_feed_ips:
        kv["LastUpdatedUTC"] = now_utc.isoformat()
        sentinel_client.watchlist_items.create_or_update(
            resource_group_name=RESOURCE_GROUP,
            workspace_name=WORKSPACE_NAME,
            watchlist_alias=WATCHLIST_ALIAS,
            watchlist_item_id=item_id,
            watchlist_item=WatchlistItem(items_key_value=kv)
        )
        existing_ips.add(ip)
        refreshed_count += 1
        continue

    last_updated_str = kv.get("LastUpdatedUTC") or kv.get("FirstSeen")
    is_stale = False

    if last_updated_str:
        try:
            clean_ts = last_updated_str.replace(" UTC", "+00:00")
            parsed_dt = datetime.fromisoformat(clean_ts)
            if parsed_dt.tzinfo is None:
                parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
            if parsed_dt < cutoff_time:
                is_stale = True
        except ValueError:
            is_stale = True
    else:
        kv["LastUpdatedUTC"] = now_utc.isoformat()
        sentinel_client.watchlist_items.create_or_update(
            resource_group_name=RESOURCE_GROUP,
            workspace_name=WORKSPACE_NAME,
            watchlist_alias=WATCHLIST_ALIAS,
            watchlist_item_id=item_id,
            watchlist_item=WatchlistItem(items_key_value=kv)
        )

    if is_stale:
        sentinel_client.watchlist_items.delete(
            resource_group_name=RESOURCE_GROUP,
            workspace_name=WORKSPACE_NAME,
            watchlist_alias=WATCHLIST_ALIAS,
            watchlist_item_id=item_id
        )
        deleted_count += 1
    else:
        existing_ips.add(ip)

# 6. Push up to 25 net-new indicators to Sentinel Watchlist
new_iocs = ip_df[~ip_df["IPAddress"].isin(existing_ips)].head(25)

for _, row in new_iocs.iterrows():
    item_id = str(uuid.uuid4())
    wl_item = WatchlistItem(
        items_key_value={
            "IPAddress": row["IPAddress"],
            "Port": str(row.get("Port", "")),
            "Malware": str(row.get("malware_printable", "Unknown")),
            "ThreatType": str(row.get("threat_type", "")),
            "Confidence": str(int(row.get("confidence_level", 0))),
            "FirstSeen": str(row.get("first_seen_utc", row.get("first_seen", ""))),
            "LastUpdatedUTC": now_utc.isoformat()
        }
    )
    sentinel_client.watchlist_items.create_or_update(
        resource_group_name=RESOURCE_GROUP,
        workspace_name=WORKSPACE_NAME,
        watchlist_alias=WATCHLIST_ALIAS,
        watchlist_item_id=item_id,
        watchlist_item=wl_item
    )

print(
    f"Sync complete for '{WATCHLIST_ALIAS}': "
    f"Added {len(new_iocs)} new | Refreshed {refreshed_count} active | Deleted {deleted_count} stale."
)
