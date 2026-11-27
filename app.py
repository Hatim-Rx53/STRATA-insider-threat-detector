import os
import io
import pandas as pd
from flask import Flask, render_template, request, jsonify, send_file, Response
from dotenv import load_dotenv

from analytics import detect_threats, df_to_serializable, validate_log_schema
from data_generator import generate_synthetic_logs
from ai_service import generate_ai_summary

load_dotenv()

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024 # 32 MB max file size

# Global cache for current in-memory working logs to support live slider threshold updates
GLOBAL_CACHE = {
    "raw_df": None,
    "analyzed_df": None,
    "last_source": "none"
}

def extract_arcs(df: pd.DataFrame) -> list:
    """Extracts origin-destination coordinate pairs for impossible travel incidents."""
    arcs = []
    travel_rows = df[df['Impossible_Travel'] == True]
    for _, row in travel_rows.iterrows():
        if pd.notna(row.get('Prev_Lat')) and pd.notna(row.get('Prev_Lon')) and pd.notna(row.get('Latitude')) and pd.notna(row.get('Longitude')):
            arcs.append({
                "user_id": row['User_ID'],
                "origin": {
                    "lat": float(row['Prev_Lat']),
                    "lon": float(row['Prev_Lon']),
                    "ip": str(row['Prev_IP']),
                    "timestamp": str(row['Prev_Timestamp'])
                },
                "destination": {
                    "lat": float(row['Latitude']),
                    "lon": float(row['Longitude']),
                    "ip": str(row['IP_Address']),
                    "timestamp": str(row['Timestamp'])
                },
                "speed_kmh": float(row['Speed_kmh']),
                "distance_km": float(row['Distance_km']),
                "time_mins": float(row['Time_Diff_Mins']),
                "severity": str(row['Severity'])
            })
    return arcs

def build_response_payload(df: pd.DataFrame) -> dict:
    """Constructs comprehensive dashboard JSON payload."""
    threats_df = df[df['Is_Threat'] == True]
    
    # Severity breakdown
    sev_counts = df['Severity'].value_counts().to_dict()
    
    # Per-user activity & threat count
    user_stats = []
    for user, u_df in df.groupby('User_ID'):
        user_stats.append({
            "user_id": user,
            "total_events": int(len(u_df)),
            "threat_count": int(u_df['Is_Threat'].sum()),
            "critical_count": int((u_df['Severity'] == 'CRITICAL').sum()),
            "max_zscore": float(u_df['Volume_ZScore'].max()) if not u_df.empty else 0.0,
            "total_bytes": int(u_df['Bytes_Transferred'].sum())
        })
    user_stats.sort(key=lambda x: x['threat_count'], reverse=True)

    # Hourly distribution
    hourly_distribution = []
    for hour in range(24):
        h_df = df[df['Hour'] == hour]
        hourly_distribution.append({
            "hour": hour,
            "total_events": int(len(h_df)),
            "threats": int(h_df['Is_Threat'].sum()),
            "total_mb": round(float(h_df['Bytes_Transferred'].sum()) / (1024 * 1024), 2)
        })

    # Summary metrics
    summary = {
        "total_events": int(len(df)),
        "threats_count": int(len(threats_df)),
        "critical_count": int(sev_counts.get('CRITICAL', 0)),
        "high_count": int(sev_counts.get('HIGH', 0)),
        "medium_count": int(sev_counts.get('MEDIUM', 0)),
        "benign_count": int(sev_counts.get('BENIGN', 0)),
        "impossible_travel_count": int(df['Impossible_Travel'].sum()),
        "max_payload_bytes": int(df['Bytes_Transferred'].max()) if not df.empty else 0,
        "max_payload_mb": round(float(df['Bytes_Transferred'].max() if not df.empty else 0) / (1024 * 1024), 2)
    }

    return {
        "success": True,
        "summary": summary,
        "threats": df_to_serializable(threats_df),
        "events": df_to_serializable(df),
        "impossible_travel_arcs": extract_arcs(df),
        "user_stats": user_stats,
        "hourly_distribution": hourly_distribution
    }

@app.route("/")
def landing():
    return render_template("landing.html")

@app.route("/soc")
@app.route("/workspace")
def console():
    return render_template("index.html")

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "ThreatDetector SOC Platform", "version": "1.0.0"})

@app.route("/api/generate-sample", methods=["POST"])
def generate_sample():
    try:
        raw_df = generate_synthetic_logs()
        analyzed_df = detect_threats(raw_df)
        
        GLOBAL_CACHE["raw_df"] = raw_df
        GLOBAL_CACHE["analyzed_df"] = analyzed_df
        GLOBAL_CACHE["last_source"] = "synthetic"
        
        return jsonify(build_response_payload(analyzed_df))
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/analyze", methods=["POST"])
def analyze_upload():
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "No file part in request"}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({"success": False, "error": "No file selected"}), 400

        # Read CSV into DataFrame
        stream = io.StringIO(file.stream.read().decode("utf-8", errors="replace"), newline=None)
        raw_df = pd.read_csv(stream)
        
        # Validate schema
        validate_log_schema(raw_df)

        # Detect threats
        analyzed_df = detect_threats(raw_df)

        GLOBAL_CACHE["raw_df"] = raw_df
        GLOBAL_CACHE["analyzed_df"] = analyzed_df
        GLOBAL_CACHE["last_source"] = file.filename

        return jsonify(build_response_payload(analyzed_df))
    except ValueError as ve:
        return jsonify({"success": False, "error": f"Schema Validation Error: {str(ve)}"}), 422
    except Exception as e:
        return jsonify({"success": False, "error": f"Analysis failed: {str(e)}"}), 500

@app.route("/api/analyze-custom", methods=["POST"])
def analyze_custom():
    try:
        raw_df = GLOBAL_CACHE.get("raw_df")
        if raw_df is None:
            # Generate default synthetic if cache is empty
            raw_df = generate_synthetic_logs()
            GLOBAL_CACHE["raw_df"] = raw_df

        data = request.get_json(silent=True) or {}
        zscore_threshold = float(data.get("zscore_threshold", 2.0))
        speed_threshold_kmh = float(data.get("speed_threshold_kmh", 800.0))

        analyzed_df = detect_threats(raw_df, zscore_threshold=zscore_threshold, speed_threshold_kmh=speed_threshold_kmh)
        GLOBAL_CACHE["analyzed_df"] = analyzed_df

        return jsonify(build_response_payload(analyzed_df))
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/ai-summary", methods=["POST"])
def ai_summary():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({"success": False, "error": "Missing threat telemetry row"}), 400

        enrich = bool(data.get("enrich", False))
        briefing, is_enriched, from_cache = generate_ai_summary(data, enrich=enrich, timeout_sec=5.0)
        return jsonify({
            "success": True,
            "briefing": briefing,
            "is_enriched": is_enriched,
            "from_cache": from_cache
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/export", methods=["GET"])
def export_csv():
    try:
        analyzed_df = GLOBAL_CACHE.get("analyzed_df")
        if analyzed_df is None:
            raw_df = generate_synthetic_logs()
            analyzed_df = detect_threats(raw_df)
            GLOBAL_CACHE["raw_df"] = raw_df
            GLOBAL_CACHE["analyzed_df"] = analyzed_df

        threats_df = analyzed_df[analyzed_df['Is_Threat'] == True]
        
        # Prepare export columns
        export_cols = [
            'Timestamp', 'User_ID', 'Severity', 'Threat_Reason', 'IP_Address',
            'Bytes_Transferred', 'Volume_ZScore', 'Impossible_Travel', 'Speed_kmh',
            'Distance_km', 'Off_Hours', 'Action_Type'
        ]
        available_cols = [c for c in export_cols if c in threats_df.columns]
        
        csv_buffer = io.StringIO()
        threats_df[available_cols].to_csv(csv_buffer, index=False)
        csv_buffer.seek(0)

        return Response(
            csv_buffer.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=threat_report.csv"}
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("DEBUG", "True").lower() in ("true", "1")
    print(f"[STRATA] Threat Detector Server running on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=debug)
