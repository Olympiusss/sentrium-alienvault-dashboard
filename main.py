import os
import io
import time
import datetime
import asyncio
from datetime import timezone as tz
from urllib.parse import urljoin, urlparse

import httpx
import pandas as pd
import pyotp
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

# ── CONFIG ───────────────────────────────────────────────────────────────
ALIENVAULT_URL = os.getenv("ALIENVAULT_URL", "").strip()
CLIENT_ID = os.getenv("ALIENVAULT_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("ALIENVAULT_CLIENT_SECRET", "").strip()
TOTP_SECRET = os.getenv("TOTP_SECRET", "47SNEP3E7NZX2W6J").strip()

# Startup diagnostics
print(f"[STARTUP] ALIENVAULT_URL: {ALIENVAULT_URL or '(NOT SET!)'}")
print(f"[STARTUP] CLIENT_ID: {CLIENT_ID[:4]}{'*' * (len(CLIENT_ID)-4) if len(CLIENT_ID) > 4 else '(NOT SET!)'}")
print(f"[STARTUP] CLIENT_SECRET: {'SET (' + str(len(CLIENT_SECRET)) + ' chars)' if CLIENT_SECRET else '(NOT SET!)'}")
print(f"[STARTUP] TOTP_SECRET: {'SET' if TOTP_SECRET else '(NOT SET!)'}")

# ── In‑memory cache ─────────────────────────────────────────────────────
_cache = {
    "token": None,
    "token_expiry": 0,
    "base_api_path": None,
    "deployments": [],
}

app = FastAPI(title="Sentrium AlienVault Dashboard")

# Serve static files (HTML/CSS/JS frontend)
app.mount("/static", StaticFiles(directory="static"), name="static")

# ── Pydantic Models ──────────────────────────────────────────────────────
class TOTPRequest(BaseModel):
    code: str

class AlarmRequest(BaseModel):
    start_ms: int
    end_ms: int
    statuses: list[str] = ["open", "in_review"]
    suppressed: str = "Not Suppressed"
    deployment_index: int = -1  # -1 = All

class EventRequest(BaseModel):
    start_ms: int
    end_ms: int
    time_field: str = "timestamp_occured"
    suppressed: str = "Not Suppressed"
    deployment_index: int = -1
    page: int = 0


# ── Helper: resolve deployment URL ──────────────────────────────────────
def _resolve_deployment_url(dep: dict) -> str | None:
    for key in ("url", "fqdn", "hostname", "base_url"):
        val = dep.get(key, "")
        if val:
            if not val.startswith("http"):
                val = f"https://{val}"
            return val.rstrip("/")
    self_link = dep.get("_links", {}).get("self", {}).get("href", "")
    if self_link and "alienvault.cloud" in self_link:
        parsed = urlparse(self_link)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    dep_id = dep.get("id", "")
    if dep_id and "://" in dep_id:
        hostname = dep_id.split("://", 1)[1].split("/")[0]
        return f"https://{hostname}"
    name = dep.get("name", "")
    if name and ".alienvault.cloud" in name:
        if not name.startswith("http"):
            name = f"https://{name}"
        return name.rstrip("/")
    return None


# ── Auth helpers (async) ─────────────────────────────────────────────────
async def _get_token(client: httpx.AsyncClient) -> tuple[str | None, str | None, str | None]:
    """Get OAuth2 token, trying multiple endpoints."""
    endpoints = [
        "/api/1.1/oauth/token",
        "/api/1.0/oauth/token",
        "/api/2.0/oauth/token",
        "/oauth/token",
        "/oauth2/token",
    ]
    base = ALIENVAULT_URL.rstrip("/")
    for ep in endpoints:
        url = base + ep
        try:
            print(f"[AUTH] Trying: {url}")
            r = await client.post(url, auth=(CLIENT_ID, CLIENT_SECRET),
                                  data={"grant_type": "client_credentials"}, timeout=10)
            print(f"[AUTH] {ep} -> {r.status_code}")
            if r.status_code == 200:
                token_data = r.json()
                access_token = token_data.get("access_token")
                print(f"[AUTH] Token obtained: {'YES' if access_token else 'NO (empty!)'} from {ep}")
                print(f"[AUTH] Token keys: {list(token_data.keys())}")
                path = "/api/1.1" if "1.1" in ep else ("/api/2.0" if "2.0" in ep else "/api/1.1")
                return access_token, path, None
        except Exception as e:
            print(f"[AUTH] {ep} -> Exception: {e}")
            continue
    return None, None, "Authentication failed on all endpoints."


async def _get_deployment_token(client: httpx.AsyncClient, dep_url: str) -> str | None:
    """Authenticate against a specific deployment."""
    dep_base = dep_url.rstrip("/")
    for ep in ("/api/2.0/oauth/token", "/api/1.1/oauth/token", "/api/1.0/oauth/token"):
        try:
            r = await client.post(dep_base + ep,
                                  auth=(CLIENT_ID, CLIENT_SECRET),
                                  data={"grant_type": "client_credentials"}, timeout=10)
            if r.status_code == 200:
                return r.json().get("access_token")
        except Exception:
            continue
    return None


async def ensure_token(client: httpx.AsyncClient):
    """Return a valid token, refreshing if expired."""
    now = time.time()
    if _cache["token"] and now < _cache["token_expiry"]:
        return _cache["token"], _cache["base_api_path"]
    token, path, err = await _get_token(client)
    if err:
        raise HTTPException(status_code=401, detail=err)
    _cache["token"] = token
    _cache["base_api_path"] = path
    _cache["token_expiry"] = now + 3500  # ~58 min
    return token, path


# ── Fetch deployments (async) ───────────────────────────────────────────
async def _fetch_deployments(client: httpx.AsyncClient, token: str, base_path: str):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    paths = list(dict.fromkeys([
        f"{base_path.rstrip('/')}/deployments",
        "/api/2.0/deployments",
        "/api/1.1/deployments",
    ]))
    base = ALIENVAULT_URL.rstrip("/")
    for p in paths:
        try:
            full_url = base + p
            print(f"[DEPLOY] Trying: {full_url}")
            r = await client.get(full_url, headers=headers, timeout=15)
            print(f"[DEPLOY] Status: {r.status_code}")
            if r.status_code == 200:
                data = r.json()
                deps = []
                if "_embedded" in data and "deployments" in data["_embedded"]:
                    deps = data["_embedded"]["deployments"]
                elif isinstance(data, list):
                    deps = data
                else:
                    deps = data.get("deployments", [])
                print(f"[DEPLOY] Parsed {len(deps)} deployments")
                if deps:
                    for d in deps:
                        d["_resolved_url"] = _resolve_deployment_url(d)
                    return deps
            else:
                print(f"[DEPLOY] Failed at {p}: HTTP {r.status_code}")
        except Exception as e:
            print(f"[DEPLOY] Exception at {p}: {e}")
            continue
    print("[DEPLOY] All attempts failed.")
    return []

async def _get_deployment_token(client: httpx.AsyncClient, dep_url: str) -> str | None:
    """Authenticate against a specific deployment and cache the token."""
    dep_base = dep_url.rstrip("/")
    cache_key = f"dep_token_{dep_base}"
    
    # Check cache first
    cached = _cache.get(cache_key)
    if cached and time.time() < cached["expiry"]:
        return cached["token"]

    for ep in ("/api/2.0/oauth/token", "/api/1.1/oauth/token", "/api/1.0/oauth/token"):
        try:
            r = await client.post(dep_base + ep,
                                  auth=(CLIENT_ID, CLIENT_SECRET),
                                  data={"grant_type": "client_credentials"}, timeout=10)
            if r.status_code == 200:
                token_data = r.json()
                token = token_data.get("access_token")
                expires_in = int(token_data.get("expires_in", 3600))
                _cache[cache_key] = {"token": token, "expiry": time.time() + expires_in - 300}
                return token
        except Exception:
            continue
    return None

# ── Fetch alarms from ONE deployment (async) ────────────────────────────
async def _fetch_alarms_one(client: httpx.AsyncClient, dep_url: str, token: str,
                            start_ms: int, end_ms: int, dep_name: str) -> list[dict]:
    """Fetch all alarm pages from a single deployment."""
    dep_token = await _get_deployment_token(client, dep_url)
    auth_token = dep_token or token
    headers = {"Authorization": f"Bearer {auth_token}", "Content-Type": "application/json"}

    params = {
        "timestamp_occured_gte": start_ms,
        "timestamp_occured_lte": end_ms,
        "sort": "timestamp_occured,desc",
        "size": 100,
    }
    url = dep_url.rstrip("/") + "/api/2.0/alarms"
    all_alarms: list[dict] = []

    try:
        page_url: str | None = url
        first = True
        while page_url:
            r = await client.get(page_url, headers=headers,
                                 params=params if first else None, timeout=30)
            first = False
            if r.status_code == 404:
                break
            if r.status_code == 503:
                await asyncio.sleep(1)
                r = await client.get(page_url, headers=headers, timeout=30)
            if r.status_code != 200:
                break
            data = r.json()
            alarms = data.get("_embedded", {}).get("alarms", [])
            for a in alarms:
                a["_deployment_name"] = dep_name
            all_alarms.extend(alarms)

            next_link = data.get("_links", {}).get("next", {}).get("href")
            if next_link:
                page_url = next_link if next_link.startswith("http") else dep_url.rstrip("/") + next_link
            else:
                page_url = None
    except Exception:
        pass
    return all_alarms


# ── Alarm processing / filtering ────────────────────────────────────────
def filter_alarms(alarms: list[dict], statuses: list[str], suppressed: str,
                  start_ms: int, end_ms: int) -> list[dict]:
    allowed = set(s.lower().replace(" ", "_") for s in statuses)
    filtered = []
    for a in alarms:
        status = str(a.get("status", "open")).lower().replace(" ", "_")
        if status not in allowed:
            continue
        is_sup = a.get("suppressed", False)
        if suppressed == "Not Suppressed" and is_sup:
            continue
        if suppressed == "Suppressed" and not is_sup:
            continue
        received = a.get("timestamp_received")
        if isinstance(received, (int, float)) and received > 0:
            if received < start_ms or received > end_ms:
                continue
        filtered.append(a)
    return filtered


def process_alarms(alarms: list[dict]) -> list[dict]:
    """Convert raw alarms to flat records."""
    uuid_map: dict[str, str] = {}
    for a in alarms:
        if a.get("source_canonical") and a.get("source_name"):
            uuid_map[str(a["source_canonical"])] = str(a["source_name"])

    records = []
    for a in alarms:
        rule = a.get("rule", {})
        # Sources
        sources = []
        for raw in a.get("alarm_sources", []):
            raw = str(raw)
            sources.append(uuid_map.get(raw, raw))
        if not sources and a.get("source_name"):
            sources.append(str(a["source_name"]))
        sources = list(dict.fromkeys(sources))

        # Destinations
        dests = []
        for raw in a.get("alarm_destination_names", []):
            dests.append(str(raw))
        if not dests and a.get("destination_name"):
            dests.append(str(a["destination_name"]))
        dests = list(dict.fromkeys(dests))

        # Priority
        priority = a.get("priority_label", "")
        if not priority:
            p = a.get("priority", 0)
            priority = "High" if p >= 70 else ("Medium" if p >= 30 else "Low")
        else:
            priority = str(priority).title()

        # Timestamp → WAT
        ts = a.get("timestamp_occured", a.get("timestamp_occurred", a.get("timestamp_received")))
        time_str = ""
        if ts and isinstance(ts, (int, float)):
            utc_dt = datetime.datetime.fromtimestamp(ts / 1000, tz=tz.utc)
            wat_dt = utc_dt + datetime.timedelta(hours=1)
            time_str = wat_dt.strftime("%Y-%m-%d %H:%M:%S")

        records.append({
            "Alarm Summary": a.get("rule_method", a.get("method", rule.get("method", ""))),
            "Intent": a.get("rule_intent", a.get("intent", rule.get("intent", "Unknown"))),
            "Strategy": a.get("rule_strategy", a.get("strategy", rule.get("strategy", "Unknown"))),
            "Method": a.get("rule_method", a.get("method", rule.get("method", "Unknown"))),
            "Priority": priority.capitalize() if priority else "Unknown",
            "Status": a.get("status", "Unknown"),
            "Sources": ", ".join(sources),
            "Destinations": ", ".join(dests),
            "Destination Username": a.get("destination_username", ""),
            "Labels": ", ".join(a.get("alarm_labels", a.get("labels", []))) if isinstance(a.get("alarm_labels", a.get("labels", [])), list) else "",
            "Deployment": a.get("_deployment_name", "Unknown"),
            "Time": time_str,
            "ID": a.get("uuid", ""),
        })
    return records

# ISO country code to full name mapping
_COUNTRY_MAP = {
    "US": "United States", "GB": "United Kingdom", "NG": "Nigeria",
    "DE": "Germany", "FR": "France", "IE": "Ireland", "ZA": "South Africa",
    "CA": "Canada", "AU": "Australia", "IN": "India", "JP": "Japan",
    "BR": "Brazil", "NL": "Netherlands", "SG": "Singapore", "SE": "Sweden",
    "IT": "Italy", "ES": "Spain", "KR": "South Korea", "MX": "Mexico",
    "CN": "China", "RU": "Russia", "PL": "Poland", "CH": "Switzerland",
    "BE": "Belgium", "AT": "Austria", "NO": "Norway", "DK": "Denmark",
    "FI": "Finland", "PT": "Portugal", "CZ": "Czech Republic", "RO": "Romania",
    "HU": "Hungary", "IL": "Israel", "TW": "Taiwan", "HK": "Hong Kong",
    "NZ": "New Zealand", "AR": "Argentina", "CL": "Chile", "CO": "Colombia",
    "PH": "Philippines", "TH": "Thailand", "MY": "Malaysia", "ID": "Indonesia",
    "AE": "UAE", "SA": "Saudi Arabia", "EG": "Egypt", "KE": "Kenya",
    "GH": "Ghana", "PK": "Pakistan", "BD": "Bangladesh", "VN": "Vietnam",
    "UA": "Ukraine", "TR": "Turkey", "GR": "Greece", "BG": "Bulgaria",
    "HR": "Croatia", "RS": "Serbia", "SK": "Slovakia", "LT": "Lithuania",
    "LV": "Latvia", "EE": "Estonia", "SI": "Slovenia", "LU": "Luxembourg",
}

def _country_name(code: str) -> str:
    if not code:
        return ""
    return _COUNTRY_MAP.get(code.upper(), code)


def process_events(events: list[dict]) -> list[dict]:
    records = []
    for e in events:
        ts_created = e.get("timestamp_occured", 0)
        ts_received = e.get("timestamp_received", 0)
        tc = ""
        tr = ""
        if ts_created:
            try:
                tc = datetime.datetime.fromtimestamp(ts_created / 1000, tz=tz.utc).strftime("%b %d, %Y %I:%M %p")
            except Exception:
                tc = str(ts_created)
        if ts_received:
            try:
                tr = datetime.datetime.fromtimestamp(ts_received / 1000, tz=tz.utc).strftime("%b %d, %Y %I:%M %p")
            except Exception:
                tr = str(ts_received)

        # Sensor: prefer human-readable name over UUID
        sensor = str(e.get("sensor_name") or e.get("source_asset_name") or e.get("sensor") or e.get("sensor_uuid") or "Unknown")

        # Data source: try multiple fields
        data_source = str(e.get("data_source_name") or e.get("plugin_name") or e.get("plugin") or e.get("data_source") or "")

        records.append({
            "Event Name": str(e.get("event_name", "Unknown")),
            "Sensor": sensor,
            "Data Source": data_source,
            "Source User": str(e.get("source_username") or e.get("source_user") or ""),
            "Destination Port": str(e.get("destination_port") or ""),
            "Source Country": _country_name(str(e.get("source_country") or "")),
            "Destination Country": _country_name(str(e.get("destination_country") or "")),
            "Time Created": tc,
            "Time Received": tr,
            "Suppressed": str(e.get("suppressed", False)),
            "Deployment": e.get("_deployment_name", "Global"),
        })
    return records


# ══════════════════════════════════════════════════════════════════════════
# API ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════

@app.get("/", response_class=HTMLResponse)
async def root():
    with open("static/index.html", "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.post("/api/verify-totp")
async def verify_totp(req: TOTPRequest):
    totp = pyotp.TOTP(TOTP_SECRET)
    if totp.verify(req.code, valid_window=1):
        return {"ok": True}
    raise HTTPException(status_code=403, detail="Invalid code.")


@app.get("/api/auth")
async def authenticate():
    """Authenticate & fetch deployments in one call."""
    async with httpx.AsyncClient(verify=False, timeout=120) as client:
        token, path = await ensure_token(client)
        deps = await _fetch_deployments(client, token, path)
        _cache["deployments"] = deps
        return {
            "ok": True,
            "deployments": [
                {"name": d.get("name", "Unknown"),
                 "url": d.get("_resolved_url", ""),
                 "has_url": bool(d.get("_resolved_url"))}
                for d in deps
            ],
        }


@app.post("/api/alarms")
async def get_alarms(req: AlarmRequest):
    """Fetch alarms from ALL deployments IN PARALLEL."""
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        token, _ = await ensure_token(client)
        deps = _cache.get("deployments", [])
        if not deps:
            raise HTTPException(400, "No deployments. Call /api/auth first.")

        # Widen time range: 7-day pre-buffer + 1-day post-buffer + 1h TZ
        tz_offset_ms = 3600_000  # 1 hour in ms
        pre_buffer_ms = 7 * 86400_000
        post_buffer_ms = 1 * 86400_000
        adj_start = req.start_ms - pre_buffer_ms - tz_offset_ms
        adj_end = req.end_ms + post_buffer_ms - tz_offset_ms + 59_000

        targets = []
        if req.deployment_index == -1:
            targets = [(d, d.get("name", "Unknown")) for d in deps if d.get("_resolved_url")]
        else:
            d = deps[req.deployment_index]
            if d.get("_resolved_url"):
                targets = [(d, d.get("name", "Unknown"))]

        if not targets:
            return {"records": [], "summary": [], "total": 0}

        # PARALLEL fetch across all deployments
        tasks = [
            _fetch_alarms_one(client, dep["_resolved_url"], token, adj_start, adj_end, name)
            for dep, name in targets
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_alarms: list[dict] = []
        for r in results:
            if isinstance(r, list):
                all_alarms.extend(r)

        # Filter
        filtered = filter_alarms(all_alarms, req.statuses, req.suppressed,
                                 req.start_ms, req.end_ms)

        # Process
        records = process_alarms(filtered)

        # Summary by deployment
        summary: list[dict] = []
        priority_counts: list[dict] = []
        intent_counts: list[dict] = []
        strategy_counts: list[dict] = []
        method_counts: list[dict] = []
        top_sources: list[dict] = []
        top_dests: list[dict] = []
        failed_logons: list[dict] = []
        user_activities: list[dict] = []

        if records:
            df = pd.DataFrame(records)

            # Priority breakdown
            if "Priority" in df.columns:
                prio = df["Priority"].value_counts().reset_index()
                prio.columns = ["Priority", "Count"]
                priority_counts = prio.to_dict(orient="records")

            # Intent breakdown
            if "Intent" in df.columns and not df["Intent"].empty:
                ic = df["Intent"].value_counts().reset_index()
                ic.columns = ["Intent", "Count"]
                intent_counts = ic.to_dict(orient="records")

            # Strategy breakdown
            if "Strategy" in df.columns and not df["Strategy"].empty:
                sc = df["Strategy"].value_counts().reset_index()
                sc.columns = ["Strategy", "Count"]
                strategy_counts = sc.to_dict(orient="records")

            # Method breakdown (top 10)
            if "Method" in df.columns and not df["Method"].empty:
                mc = df["Method"].value_counts().head(10).reset_index()
                mc.columns = ["Method", "Count"]
                method_counts = mc.to_dict(orient="records")

            # Top Sources (explode comma-separated)
            if "Sources" in df.columns:
                src_series = df["Sources"].replace("", pd.NA).dropna()
                if not src_series.empty:
                    exploded = src_series.astype(str).str.split(",").explode().str.strip()
                    exploded = exploded[exploded != ""]
                    if not exploded.empty:
                        src_counts = exploded.value_counts().head(10).reset_index()
                        src_counts.columns = ["Source", "Count"]
                        top_sources = src_counts.to_dict(orient="records")

            # Top Destinations (explode comma-separated)
            if "Destinations" in df.columns:
                dst_series = df["Destinations"].replace("", pd.NA).dropna()
                if not dst_series.empty:
                    exploded = dst_series.astype(str).str.split(",").explode().str.strip()
                    exploded = exploded[exploded != ""]
                    if not exploded.empty:
                        dst_counts = exploded.value_counts().head(10).reset_index()
                        dst_counts.columns = ["Destination", "Count"]
                        top_dests = dst_counts.to_dict(orient="records")

            # Failed Logons (Method contains 'Failed' or 'Logon')
            if "Method" in df.columns:
                df_failed = df[df["Method"].str.contains("Failed|Logon", case=False, na=False)].copy()
                if not df_failed.empty:
                    fl_counts = df_failed.groupby(["Method", "Destination Username"]).size().reset_index(name="Count")
                    fl_counts = fl_counts.rename(columns={"Method": "Failed Logon Type"})
                    fl_counts = fl_counts[["Failed Logon Type", "Count", "Destination Username"]]
                    fl_counts = fl_counts.sort_values(by="Count", ascending=False)
                    failed_logons = fl_counts.to_dict(orient="records")

            # User Activities (Method contains 'User')
            if "Method" in df.columns:
                df_user = df[df["Method"].str.contains("User", case=False, na=False)].copy()
                if not df_user.empty:
                    ua_counts = df_user.groupby(["Method", "Destination Username"]).size().reset_index(name="Count")
                    ua_counts = ua_counts.rename(columns={"Method": "User Activity Type"})
                    ua_counts = ua_counts[["User Activity Type", "Count", "Destination Username"]]
                    ua_counts = ua_counts.sort_values(by="Count", ascending=False)
                    user_activities = ua_counts.to_dict(orient="records")

            for dep_name in df["Deployment"].unique():
                dep_df = df[df["Deployment"] == dep_name]
                summary.append({
                    "Client": dep_name,
                    "Alarms": len(dep_df),
                    "Top Strategy": dep_df["Strategy"].value_counts().idxmax() if not dep_df["Strategy"].empty else "N/A",
                    "Top Intent": dep_df["Intent"].value_counts().idxmax() if not dep_df["Intent"].empty else "N/A",
                    "Top Method": dep_df["Method"].value_counts().idxmax() if not dep_df["Method"].empty else "N/A",
                })
            summary.sort(key=lambda x: x["Alarms"], reverse=True)

        return {
            "records": records, "summary": summary, "total": len(records),
            "priority_counts": priority_counts,
            "intent_counts": intent_counts,
            "strategy_counts": strategy_counts,
            "method_counts": method_counts,
            "top_sources": top_sources,
            "top_destinations": top_dests,
            "failed_logons": failed_logons,
            "user_activities": user_activities,
        }


@app.post("/api/events")
async def get_events(req: EventRequest):
    """Fetch events with server-side filtering and categorization."""
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        token, _ = await ensure_token(client)
        deps = _cache.get("deployments", [])
        if not deps:
            raise HTTPException(400, "No deployments. Call /api/auth first.")

        tz_offset_ms = 3600_000
        adj_start = req.start_ms - tz_offset_ms
        adj_end = req.end_ms - tz_offset_ms + 59_000

        # Pick deployment
        if req.deployment_index == -1:
            dep = next((d for d in deps if d.get("_resolved_url")), None)
        else:
            dep = deps[req.deployment_index]
        if not dep or not dep.get("_resolved_url"):
            return {"records": [], "total": 0, "page": 0, "total_pages": 0,
                    "data_sources": [], "event_names": [], "source_users": [],
                    "sensors": [], "dest_ports": [], "source_countries": [],
                    "dest_countries": []}

        dep_url = dep["_resolved_url"]
        dep_name = dep.get("name", "Global")

        # Get deployment-specific token
        dep_token = await _get_deployment_token(client, dep_url)
        headers = {"Authorization": f"Bearer {dep_token or token}", "Content-Type": "application/json"}

        params = {
            f"{req.time_field}_gte": adj_start,
            f"{req.time_field}_lte": adj_end,
            "sort": f"{req.time_field},desc",
            "size": 2500,
            "page": req.page,
        }
        if req.suppressed == "Suppressed":
            params["suppressed"] = "true"
        elif req.suppressed == "Not Suppressed":
            params["suppressed"] = "false"

        url = urljoin(dep_url.rstrip("/") + "/", "/api/2.0/events")
        print(f"[EVENTS] dep_url={dep_url}, final_url={url}")
        try:
            r = await client.get(url, headers=headers, params=params, timeout=30)
            r.raise_for_status()
            raw_text = r.text
            data = r.json()
            page_meta = data.get("page", {})

            # Parse events with fallbacks
            events = []
            if "_embedded" in data:
                embedded = data["_embedded"]
                # Try every key inside _embedded
                for key in ("events", "eventResourceList", "eventResources"):
                    if key in embedded and isinstance(embedded[key], list):
                        events = embedded[key]
                        break
                if not events:
                    # Take the first list found in _embedded
                    for key, val in embedded.items():
                        if isinstance(val, list) and len(val) > 0:
                            events = val
                            print(f"[EVENTS] Found events under _embedded.{key} ({len(val)} items)")
                            break
            elif "events" in data:
                events = data["events"]
            elif isinstance(data, list):
                events = data

            print(f"[EVENTS] Response keys: {list(data.keys()) if isinstance(data, dict) else 'list'}")
            if "_embedded" in data:
                print(f"[EVENTS] _embedded keys: {list(data['_embedded'].keys())}")
                for k, v in data["_embedded"].items():
                    print(f"[EVENTS]   _embedded.{k}: type={type(v).__name__}, len={len(v) if isinstance(v, (list, dict)) else 'N/A'}")
            print(f"[EVENTS] Parsed {len(events)} events, total={page_meta.get('totalElements', 0)}")
            if events:
                e0 = events[0]
                print(f"[EVENTS] First event keys: {sorted(e0.keys())}")
                # Dump sensor/data_source related fields
                for fld in ("sensor_uuid", "sensor_name", "sensor", "source_asset_name",
                            "plugin", "plugin_name", "data_source", "data_source_name",
                            "source_country", "destination_country", "destination_port"):
                    if fld in e0:
                        print(f"[EVENTS]   {fld} = {e0[fld]}")
            if len(events) == 0:
                print(f"[EVENTS] EMPTY! First 500 chars of response: {raw_text[:500]}")

            for e in events:
                e["_deployment_name"] = dep_name
            records = process_events(events)

            # Build categorization breakdowns
            data_sources: list[dict] = []
            event_names: list[dict] = []
            source_users: list[dict] = []
            sensors: list[dict] = []
            dest_ports: list[dict] = []
            source_countries: list[dict] = []
            dest_countries: list[dict] = []

            if records:
                df = pd.DataFrame(records)

                def _top_counts(col: str, label: str, n: int = 10) -> list[dict]:
                    if col not in df.columns:
                        return []
                    series = df[col].replace("", pd.NA).dropna()
                    if series.empty:
                        return []
                    counts = series.value_counts().head(n).reset_index()
                    counts.columns = [label, "Count"]
                    return counts.to_dict(orient="records")

                data_sources = _top_counts("Data Source", "Data Source", 10)
                event_names = _top_counts("Event Name", "Event Name", 10)
                source_users = _top_counts("Source User", "Source User", 10)
                sensors = _top_counts("Sensor", "Sensor", 10)
                dest_ports = _top_counts("Destination Port", "Destination Port", 10)
                source_countries = _top_counts("Source Country", "Source Country", 10)
                dest_countries = _top_counts("Destination Country", "Destination Country", 10)

            return {
                "records": records,
                "total": page_meta.get("totalElements", 0),
                "page": page_meta.get("number", 0),
                "total_pages": page_meta.get("totalPages", 0),
                "data_sources": data_sources,
                "event_names": event_names,
                "source_users": source_users,
                "sensors": sensors,
                "dest_ports": dest_ports,
                "source_countries": source_countries,
                "dest_countries": dest_countries,
            }
        except Exception as e:
            raise HTTPException(500, f"Event fetch failed: {e}")


@app.post("/api/export-excel")
async def export_excel(req: AlarmRequest):
    """Re-fetch alarms and return as Excel."""
    # Re-use the alarms endpoint logic
    result = await get_alarms(req)
    records = result["records"]
    summary = result["summary"]

    if not records:
        raise HTTPException(404, "No alarms to export.")

    df_raw = pd.DataFrame(records)
    df_summary = pd.DataFrame(summary) if summary else pd.DataFrame()

    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="xlsxwriter") as writer:
        if not df_summary.empty:
            df_summary.to_excel(writer, sheet_name="Summary", index=False)
        df_raw.to_excel(writer, sheet_name="Raw Alarms", index=False)

        workbook = writer.book
        h_fmt = workbook.add_format({"bold": True, "bg_color": "#1E3A8A", "font_color": "white", "border": 1})
        for sheet_name in writer.sheets:
            ws = writer.sheets[sheet_name]
            df_ref = df_summary if sheet_name == "Summary" else df_raw
            for col_num, value in enumerate(df_ref.columns.values):
                ws.write(0, col_num, value, h_fmt)
                ws.set_column(col_num, col_num, 25 if sheet_name == "Raw Alarms" else 20)

    output.seek(0)
    filename = f"AlienVault_Alarms_{datetime.date.today().isoformat()}.xlsx"
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
