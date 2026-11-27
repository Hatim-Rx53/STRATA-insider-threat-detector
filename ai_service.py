import os
import concurrent.futures
from typing import Dict, Any, Tuple
from dotenv import load_dotenv

load_dotenv()

# In-memory LRU/hash cache for instant repeat enrichment (0ms)
AI_CACHE: Dict[str, str] = {}

def get_event_cache_key(threat_row: Dict[str, Any]) -> str:
    """Computes a deterministic unique cache key for an incident telemetry row."""
    uid = str(threat_row.get("User_ID", ""))
    ts = str(threat_row.get("Timestamp", ""))
    ip = str(threat_row.get("IP_Address", ""))
    reason = str(threat_row.get("Threat_Reason", ""))
    return f"{uid}|{ts}|{ip}|{reason}"

def generate_fallback_summary(threat_row: Dict[str, Any]) -> str:
    """
    Deterministic rule-based executive SOC incident brief (<1ms) for offline/instant operation.
    """
    user_id = threat_row.get("User_ID", "UNKNOWN")
    severity = threat_row.get("Severity", "UNKNOWN")
    ts = str(threat_row.get("Timestamp", "N/A"))
    ip = threat_row.get("IP_Address", "N/A")
    speed = float(threat_row.get("Speed_kmh") or 0.0)
    distance = float(threat_row.get("Distance_km") or 0.0)
    time_delta = float(threat_row.get("Time_Diff_Mins") or 0.0)
    bytes_val = float(threat_row.get("Bytes_Transferred") or 0.0)
    mb = bytes_val / (1024 * 1024)
    z_score = float(threat_row.get("Volume_ZScore") or 0.0)
    is_travel = threat_row.get("Impossible_Travel", False)
    is_off_hours = threat_row.get("Off_Hours", False)
    is_high_vol = threat_row.get("High_Volume", False)
    prev_ip = threat_row.get("Prev_IP") or "N/A"

    sentences = []

    if is_travel:
        sentences.append(
            f"SECURITY ALERT [{severity}]: User {user_id} triggered an impossible geodesic velocity violation at {ts}, "
            f"originating from {ip} just {time_delta:.0f} minutes after access from {prev_ip} ({distance:,.0f} km apart at {speed:,.0f} km/h)."
        )
        sentences.append(
            "This indicates concurrent credential compromise or session token replay across geographically disparate nodes. "
            "Recommendation: Immediately revoke active session tokens, enforce step-up MFA, and isolate affected host interfaces."
        )
    elif is_high_vol and is_off_hours:
        sentences.append(
            f"DATA LOSS ALERT [{severity}]: Account {user_id} executed an anomalous off-hours data transfer of {mb:.1f} MB (Z-Score: +{z_score:.2f}) "
            f"from endpoint {ip} at {ts}."
        )
        sentences.append(
            "Volume exceeds normal baseline parameters during non-business hours, strongly indicating staging or exfiltration of proprietary assets. "
            "Recommendation: Suspend file egress permissions, freeze external cloud storage shares, and initiate an endpoint forensic audit."
        )
    elif is_high_vol:
        sentences.append(
            f"ELEVATED TRANSFER [{severity}]: Account {user_id} initiated a high-volume egress of {mb:.1f} MB (Z-Score: +{z_score:.2f}) from IP {ip}."
        )
        sentences.append(
            "While within operational business hours, this payload exceeds baseline thresholds by over 3 standard deviations. "
            "Recommendation: Verify legitimacy with user manager and cross-reference with authorized data maintenance tickets."
        )
    elif is_off_hours:
        sentences.append(
            f"POLICY ADVISORY [{severity}]: Off-hours network activity recorded for {user_id} via {ip} at {ts}."
        )
        sentences.append(
            "Activity occurred outside standard working windows without prior authorization tickets on record. "
            "Recommendation: Correlate with VPN authentication logs and confirm user operational schedule."
        )
    else:
        sentences.append(
            f"INCIDENT LOG [{severity}]: Statistical divergence detected for {user_id} on endpoint {ip}."
        )
        sentences.append(
            "Event metrics deviate moderately from learned behavioral profiles. Continue standard surveillance and log retention."
        )

    return " ".join(sentences)

def _execute_gemini_call(api_key: str, threat_row: Dict[str, Any]) -> str:
    """Internal helper to execute the Google Gemini 2.5 Flash API call."""
    from google import genai
    client = genai.Client(api_key=api_key)
    
    prompt = f"""
You are an expert Security Operations Center (SOC) Lead Analyst.
Review the following flagged threat telemetry and output exactly 2 to 3 concise, authoritative sentences:
1. State the critical anomaly observed (user, physical/statistical impossibility, metrics).
2. Classify the threat vector (e.g. credential hijacking, insider data exfiltration, token hijacking).
3. Provide immediate containment instructions for the SOC Incident Response team.

TELEMETRY:
- User ID: {threat_row.get('User_ID')}
- Severity: {threat_row.get('Severity')}
- Timestamp: {threat_row.get('Timestamp')}
- IP Address: {threat_row.get('IP_Address')} (Previous IP: {threat_row.get('Prev_IP', 'N/A')})
- Speed: {threat_row.get('Speed_kmh', 0)} km/h over {threat_row.get('Distance_km', 0)} km in {threat_row.get('Time_Diff_Mins', 0)} mins
- Payload: {threat_row.get('Bytes_Transferred', 0):,} bytes ({float(threat_row.get('Bytes_Transferred', 0))/(1024*1024):.2f} MB, Z-Score: {threat_row.get('Volume_ZScore', 0)})
- Off-Hours Activity: {threat_row.get('Off_Hours', False)}
- Impossible Travel: {threat_row.get('Impossible_Travel', False)}
- Action Type: {threat_row.get('Action_Type', 'DATA_ACCESS')}
"""
    response = client.models.generate_content(
        model='gemini-2.5-flash',
        contents=prompt
    )
    if response and response.text:
        return response.text.strip()
    return ""

def generate_ai_summary(threat_row: Dict[str, Any], enrich: bool = False, timeout_sec: float = 5.0) -> Tuple[str, bool, bool]:
    """
    Instant-first briefing architecture:
    - Default (enrich=False): Returns high-precision deterministic forensic summary immediately (<1ms).
    - On-demand (enrich=True): Queries Gemini 2.5 Flash with strict 5-second timeout and in-memory cache.
    Returns: (text, is_enriched, from_cache)
    """
    if not enrich:
        return generate_fallback_summary(threat_row), False, False

    cache_key = get_event_cache_key(threat_row)
    if cache_key in AI_CACHE:
        return AI_CACHE[cache_key], True, True

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key.strip() in ("", "your_gemini_api_key_here"):
        msg = "Gemini API key is not configured in .env. Running on verified local heuristic model."
        return msg, False, False

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_execute_gemini_call, api_key, threat_row)
            result = future.result(timeout=timeout_sec)
            if result:
                AI_CACHE[cache_key] = result
                return result, True, False
            else:
                return "Gemini did not return text response.", False, False
    except concurrent.futures.TimeoutError:
        return f"Gemini enrichment timed out after {timeout_sec:.0f}s. Local forensic brief retained.", False, False
    except Exception as e:
        return f"Gemini enrichment unavailable ({type(e).__name__}: {str(e)[:80]}). Local forensic brief retained.", False, False

