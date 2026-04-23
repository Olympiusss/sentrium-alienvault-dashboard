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
    "known_users": set(),  # Autocomplete cache for user activity search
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
class UserActivityRequest(BaseModel):
    username: str
    start_ms: int
    end_ms: int
    granularity: str = "daily"  # minutes, hourly, daily, monthly, quarterly
    deployment_index: int = -1  # -1 = All, else specific client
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
    except Exception as exc:
        print(f"[ALARM-FETCH] {dep_name}: ERROR - {exc}")
    print(f"[ALARM-FETCH] {dep_name}: fetched {len(all_alarms)} alarms (pages exhausted)")
    return all_alarms
# ── Alarm processing / filtering ────────────────────────────────────────
def filter_alarms(alarms: list[dict], statuses: list[str], suppressed: str,
                  start_ms: int, end_ms: int) -> list[dict]:
    allowed = set(s.lower().replace(" ", "_") for s in statuses)
    print(f"[FILTER] Input: {len(alarms)} alarms, statuses={statuses}, suppressed={suppressed}")
    print(f"[FILTER] Time range ms: {start_ms} to {end_ms}")
    dropped_status = 0
    dropped_suppressed = 0
    dropped_time = 0
    filtered = []
    for a in alarms:
        status = str(a.get("status", "open")).lower().replace(" ", "_")
        if status not in allowed:
            dropped_status += 1
            continue
        is_sup = a.get("suppressed", False)
        if suppressed == "Not Suppressed" and is_sup:
            dropped_suppressed += 1
            continue
        if suppressed == "Suppressed" and not is_sup:
            dropped_suppressed += 1
            continue
        # Filter by timestamp_received — browser sends UTC epoch, alarms are UTC epoch
        ts_received = a.get("timestamp_received")
        # Handle ISO string timestamps
        if isinstance(ts_received, str):
            try:
                parsed = datetime.datetime.fromisoformat(ts_received.replace('Z', '+00:00'))
                ts_received = int(parsed.timestamp() * 1000)
            except Exception:
                ts_received = 0
        if isinstance(ts_received, (int, float)) and ts_received > 0:
            if ts_received < start_ms or ts_received > end_ms:
                dropped_time += 1
                continue
        # If no valid timestamp_received, include the alarm (don't drop unknowns)
        filtered.append(a)
    print(f"[FILTER] Dropped: status={dropped_status}, suppressed={dropped_suppressed}, time={dropped_time}")
    print(f"[FILTER] Output: {len(filtered)} alarms")
    return filtered
def process_alarms(alarms: list[dict]) -> list[dict]:
    """Convert raw alarms to flat records."""
    uuid_map: dict[str, str] = {}
    for a in alarms:
        if a.get("source_canonical") and a.get("source_name"):
            uuid_map[str(a["source_canonical"])] = str(a["source_name"])
    # Diagnostic: dump source fields from first alarm
    if alarms:
        sample = alarms[0]
        print(f"[PROCESS] Sample alarm source fields:")
        print(f"  alarm_sources = {sample.get('alarm_sources', 'MISSING')}")
        print(f"  alarm_source_names = {sample.get('alarm_source_names', 'MISSING')}")
        print(f"  source_name = {sample.get('source_name', 'MISSING')}")
        print(f"  source_canonical = {sample.get('source_canonical', 'MISSING')}")
        print(f"  alarm_destination_names = {sample.get('alarm_destination_names', 'MISSING')}")
    records = []
    for a in alarms:
        rule = a.get("rule", {})
        # Sources — use alarm_source_names (human-readable, matches AV UI)
        # Do NOT use alarm_sources (UUIDs) + resolution — causes NUIX and other sources to be missed
        sources = []
        if a.get("alarm_source_names") and isinstance(a["alarm_source_names"], list):
            for name in a["alarm_source_names"]:
                if name:
                    sources.append(str(name))
        elif a.get("alarm_sources"):
            # Fallback: try UUID resolution if alarm_source_names not available
            for raw in a["alarm_sources"]:
                raw = str(raw)
                sources.append(uuid_map.get(raw, raw))
        elif a.get("source_name"):
            sources.append(str(a["source_name"]))
        sources = list(dict.fromkeys(sources))
        # Destinations — AV UI "Destination" filter does NOT use alarm_destination_names.
        # It uses internal asset resolution. alarm_destination_names contains stale data
        # that doesn't match the UI. Leave empty to match AV UI behavior.
        dests = []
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
        # Widen time range: 30-day pre-buffer + 1-day post-buffer + 1h TZ
        # AV UI filters by "Time Received" but API only queries "timestamp_occured".
        # Alarms (e.g. NUIX) can be RECEIVED weeks after they OCCURRED.
        # 30-day pre-buffer ensures we capture late-arriving alarms; post-filter narrows back.
        tz_offset_ms = 3600_000  # 1 hour in ms
        pre_buffer_ms = 30 * 86400_000  # 30 days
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
            # Method breakdown (ALL methods, not capped)
            if "Method" in df.columns and not df["Method"].empty:
                mc = df["Method"].value_counts().reset_index()
                mc.columns = ["Method", "Count"]
                method_counts = mc.to_dict(orient="records")
            # Top Sources (explode comma-separated)
            if "Sources" in df.columns:
                src_series = df["Sources"].replace("", pd.NA).dropna()
                if not src_series.empty:
                    exploded = src_series.astype(str).str.split(",").explode().str.strip()
                    exploded = exploded[exploded != ""]
                    if not exploded.empty:
                        src_counts = exploded.value_counts().reset_index()
                        src_counts.columns = ["Source", "Count"]
                        top_sources = src_counts.to_dict(orient="records")
            # Top Destinations (explode comma-separated)
            if "Destinations" in df.columns:
                dst_series = df["Destinations"].replace("", pd.NA).dropna()
                if not dst_series.empty:
                    exploded = dst_series.astype(str).str.split(",").explode().str.strip()
                    exploded = exploded[exploded != ""]
                    if not exploded.empty:
                        dst_counts = exploded.value_counts().reset_index()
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
            # Cache destination usernames for autocomplete
            if "Destination Username" in df.columns:
                dest_users = df["Destination Username"].replace("", pd.NA).dropna().unique()
                _cache["known_users"].update(str(u) for u in dest_users if u)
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
    """Fetch ALL event pages in parallel, aggregate counts server-side."""
    async with httpx.AsyncClient(verify=False, timeout=120) as client:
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
            return {"records": [], "total": 0,
                    "data_sources": [], "event_names": [], "source_users": [],
                    "sensors": [], "dest_ports": [], "source_countries": [],
                    "dest_countries": []}
        dep_url = dep["_resolved_url"]
        dep_name = dep.get("name", "Global")
        dep_token = await _get_deployment_token(client, dep_url)
        headers = {"Authorization": f"Bearer {dep_token or token}", "Content-Type": "application/json"}
        url = urljoin(dep_url.rstrip("/") + "/", "/api/2.0/events")
        base_params = {
            f"{req.time_field}_gte": adj_start,
            f"{req.time_field}_lte": adj_end,
            "sort": f"{req.time_field},desc",
            "size": 2500,
        }
        if req.suppressed == "Suppressed":
            base_params["suppressed"] = "true"
        elif req.suppressed == "Not Suppressed":
            base_params["suppressed"] = "false"
        def _parse_events(data):
            """Extract event list from API response."""
            events = []
            if "_embedded" in data:
                embedded = data["_embedded"]
                for key in ("events", "eventResourceList", "eventResources"):
                    if key in embedded and isinstance(embedded[key], list):
                        events = embedded[key]
                        break
                if not events:
                    for key, val in embedded.items():
                        if isinstance(val, list) and len(val) > 0:
                            events = val
                            break
            elif "events" in data:
                events = data["events"]
            elif isinstance(data, list):
                events = data
            return events
        def _aggregate_events(events, counters):
            """Aggregate category counts from a batch of events (memory-efficient)."""
            for e in events:
                ds = e.get("data_source_name") or e.get("plugin_name") or e.get("data_source") or ""
                if ds:
                    counters["data_source"][ds] = counters["data_source"].get(ds, 0) + 1
                en = e.get("event_name") or e.get("name") or ""
                if en:
                    counters["event_name"][en] = counters["event_name"].get(en, 0) + 1
                su = e.get("source_username") or e.get("source_user") or ""
                if su:
                    counters["source_user"][su] = counters["source_user"].get(su, 0) + 1
                sn = e.get("sensor_name") or e.get("sensor_uuid") or ""
                if sn:
                    counters["sensor"][sn] = counters["sensor"].get(sn, 0) + 1
                dp = str(e.get("destination_port") or "")
                if dp:
                    counters["dest_port"][dp] = counters["dest_port"].get(dp, 0) + 1
                sc = _country_name(str(e.get("source_country") or ""))
                if sc:
                    counters["source_country"][sc] = counters["source_country"].get(sc, 0) + 1
                dc = _country_name(str(e.get("destination_country") or ""))
                if dc:
                    counters["dest_country"][dc] = counters["dest_country"].get(dc, 0) + 1
        try:
            # ── Step 1: Fetch page 0 to get total pages + first batch ──
            params_p0 = {**base_params, "page": 0}
            r0 = await client.get(url, headers=headers, params=params_p0, timeout=30)
            r0.raise_for_status()
            data0 = r0.json()
            page_meta = data0.get("page", {})
            total_elements = page_meta.get("totalElements", 0)
            total_pages = page_meta.get("totalPages", 0)
            events_p0 = _parse_events(data0)
            print(f"[EVENTS] Page 0: {len(events_p0)} events, total={total_elements}, pages={total_pages}")
            # Initialize counters
            counters = {
                "data_source": {}, "event_name": {}, "source_user": {},
                "sensor": {}, "dest_port": {}, "source_country": {}, "dest_country": {}
            }
            _aggregate_events(events_p0, counters)
            # Keep page 0 events for the detail table
            for e in events_p0:
                e["_deployment_name"] = dep_name
            sample_records = process_events(events_p0)
            # Cache known users
            for e in events_p0:
                su = e.get("source_username") or e.get("source_user") or ""
                if su:
                    _cache["known_users"].add(str(su))
            # ── Step 2: Fetch remaining pages in parallel ──
            if total_pages > 1:
                sem = asyncio.Semaphore(10)  # Max 10 concurrent requests
                async def _fetch_page(pg):
                    async with sem:
                        try:
                            params = {**base_params, "page": pg}
                            r = await client.get(url, headers=headers, params=params, timeout=30)
                            r.raise_for_status()
                            return _parse_events(r.json())
                        except Exception as ex:
                            print(f"[EVENTS] Page {pg} failed: {ex}")
                            return []
                remaining_pages = list(range(1, total_pages))
                print(f"[EVENTS] Fetching {len(remaining_pages)} remaining pages in parallel...")
                results = await asyncio.gather(*[_fetch_page(p) for p in remaining_pages])
                for page_events in results:
                    _aggregate_events(page_events, counters)
                    # Also cache users from all pages
                    for e in page_events:
                        su = e.get("source_username") or e.get("source_user") or ""
                        if su:
                            _cache["known_users"].add(str(su))
                print(f"[EVENTS] All pages aggregated. Counters: "
                      f"ds={len(counters['data_source'])}, en={len(counters['event_name'])}, "
                      f"su={len(counters['source_user'])}")
            # ── Step 3: Build sorted category tables ──
            def _sorted_counts(counter, label, n=10):
                items = sorted(counter.items(), key=lambda x: x[1], reverse=True)[:n]
                return [{label: k, "Count": v} for k, v in items]
            # Also update per-deployment user cache
            dep_key = f"known_users_{req.deployment_index}"
            if dep_key not in _cache:
                _cache[dep_key] = set()
            _cache[dep_key].update(_cache["known_users"])
            return {
                "records": sample_records,
                "total": total_elements,
                "data_sources": _sorted_counts(counters["data_source"], "Data Source", 10),
                "event_names": _sorted_counts(counters["event_name"], "Event Name", 10),
                "source_users": _sorted_counts(counters["source_user"], "Source User", 10),
                "sensors": _sorted_counts(counters["sensor"], "Sensor", 10),
                "dest_ports": _sorted_counts(counters["dest_port"], "Destination Port", 10),
                "source_countries": _sorted_counts(counters["source_country"], "Source Country", 10),
                "dest_countries": _sorted_counts(counters["dest_country"], "Destination Country", 10),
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
# ══════════════════════════════════════════════════════════════════════════
# KNOWN USERS — Autocomplete Cache (per deployment)
# ══════════════════════════════════════════════════════════════════════════
@app.get("/api/known-users")
async def get_known_users(q: str = "", deployment_index: int = -1):
    """Return cached usernames for autocomplete, optionally scoped to a deployment."""
    # Collect users from the right scope
    if deployment_index >= 0:
        dep_key = f"known_users_{deployment_index}"
        users = sorted(_cache.get(dep_key, set()))
    else:
        # Merge all per-deployment caches + global
        all_users = set(_cache.get("known_users", set()))
        for k, v in _cache.items():
            if k.startswith("known_users_") and isinstance(v, set):
                all_users.update(v)
        users = sorted(all_users)
    if q:
        q_lower = q.lower()
        users = [u for u in users if q_lower in u.lower()]
    return {"users": users[:50]}
# ══════════════════════════════════════════════════════════════════════════
# USER ACTIVITY LOG — Cross-Client Search
# ══════════════════════════════════════════════════════════════════════════
async def _search_user_events(client: httpx.AsyncClient, dep: dict, username: str,
                               adj_start: int, adj_end: int, central_token: str) -> list[dict]:
    """Fetch events for a specific user from a single deployment."""
    dep_url = dep.get("_resolved_url")
    if not dep_url:
        return []
    dep_name = dep.get("name", "Unknown")
    dep_token = await _get_deployment_token(client, dep_url)
    headers = {"Authorization": f"Bearer {dep_token or central_token}", "Content-Type": "application/json"}
    params = {
        "timestamp_occured_gte": adj_start,
        "timestamp_occured_lte": adj_end,
        "sort": "timestamp_occured,desc",
        "size": 2500,
        "source_username": username,
    }
    url = urljoin(dep_url.rstrip("/") + "/", "/api/2.0/events")
    try:
        r = await client.get(url, headers=headers, params=params, timeout=30)
        if r.status_code != 200:
            print(f"[USER-ACT] {dep_name}: HTTP {r.status_code}")
            return []
        data = r.json()
        events = []
        if "_embedded" in data:
            embedded = data["_embedded"]
            for key in ("events", "eventResourceList", "eventResources"):
                if key in embedded and isinstance(embedded[key], list):
                    events = embedded[key]
                    break
            if not events:
                for key, val in embedded.items():
                    if isinstance(val, list) and len(val) > 0:
                        events = val
                        break
        elif "events" in data:
            events = data["events"]
        for e in events:
            e["_deployment_name"] = dep_name
        print(f"[USER-ACT] {dep_name}: found {len(events)} events for '{username}'")
        return events
    except Exception as e:
        print(f"[USER-ACT] {dep_name}: error - {e}")
        return []
def _group_timeline(records: list[dict], granularity: str) -> list[dict]:
    """Group event records into timeline buckets by granularity."""
    if not records:
        return []
    df = pd.DataFrame(records)
    if "Time Created" not in df.columns:
        return []
    df["_ts"] = pd.to_datetime(df["Time Created"], format="%b %d, %Y %I:%M %p", errors="coerce")
    df = df.dropna(subset=["_ts"])
    if df.empty:
        return []
    fmt_map = {
        "minutes": "%Y-%m-%d %H:%M",
        "hourly": "%Y-%m-%d %H:00",
        "daily": "%Y-%m-%d",
        "monthly": "%Y-%m",
        "quarterly": None,  # handled separately
    }
    if granularity == "quarterly":
        df["_bucket"] = df["_ts"].dt.to_period("Q").astype(str)
    else:
        fmt = fmt_map.get(granularity, "%Y-%m-%d")
        df["_bucket"] = df["_ts"].dt.strftime(fmt)
    counts = df.groupby("_bucket").size().reset_index(name="Count")
    counts.columns = ["Period", "Count"]
    counts = counts.sort_values("Period")
    return counts.to_dict(orient="records")
@app.post("/api/user-activity")
async def get_user_activity(req: UserActivityRequest):
    """Search for a user's activity log on the selected deployment."""
    async with httpx.AsyncClient(verify=False, timeout=90) as client:
        token, _ = await ensure_token(client)
        deps = _cache.get("deployments", [])
        if not deps:
            raise HTTPException(400, "No deployments. Call /api/auth first.")
        tz_offset_ms = 3600_000
        adj_start = req.start_ms - tz_offset_ms
        adj_end = req.end_ms - tz_offset_ms + 59_000
        username = req.username.strip()
        if not username:
            raise HTTPException(400, "Username is required.")
        # Scope to selected deployment or search all
        if req.deployment_index >= 0 and req.deployment_index < len(deps):
            target_deps = [deps[req.deployment_index]]
            print(f"[USER-ACT] Searching '{username}' on client: {target_deps[0].get('name', 'Unknown')}")
        else:
            target_deps = [d for d in deps if d.get("_resolved_url")]
            print(f"[USER-ACT] Searching '{username}' across ALL {len(target_deps)} deployments...")
        # Search target deployment(s) in parallel
        tasks = [
            _search_user_events(client, dep, username, adj_start, adj_end, token)
            for dep in target_deps if dep.get("_resolved_url")
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        # Merge all events
        all_events = []
        for r in results:
            if isinstance(r, list):
                all_events.extend(r)
        records = process_events(all_events)
        print(f"[USER-ACT] Total: {len(records)} events found for '{username}'")
        # Timeline grouping
        timeline = _group_timeline(records, req.granularity)
        # Breakdowns
        activity_by_client = []
        event_types = []
        data_sources = []
        source_countries = []
        if records:
            df = pd.DataFrame(records)
            def _top(col, label, n=15):
                if col not in df.columns:
                    return []
                s = df[col].replace("", pd.NA).dropna()
                if s.empty:
                    return []
                c = s.value_counts().head(n).reset_index()
                c.columns = [label, "Count"]
                return c.to_dict(orient="records")
            activity_by_client = _top("Deployment", "Client", 20)
            event_types = _top("Event Name", "Event Name", 15)
            data_sources = _top("Data Source", "Data Source", 10)
            source_countries = _top("Source Country", "Source Country", 10)
        return {
            "username": username,
            "total": len(records),
            "clients_active": len(set(r.get("Deployment", "") for r in records)),
            "records": records,
            "timeline": timeline,
            "activity_by_client": activity_by_client,
            "event_types": event_types,
            "data_sources": data_sources,
            "source_countries": source_countries,
        }
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
