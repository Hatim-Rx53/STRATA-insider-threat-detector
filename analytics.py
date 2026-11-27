import numpy as np
import pandas as pd

MANDATORY_COLUMNS = ['Timestamp', 'User_ID', 'IP_Address', 'Latitude', 'Longitude', 'Bytes_Transferred']

def validate_log_schema(df: pd.DataFrame) -> pd.DataFrame:
    """
    Validates mandatory schema and normalizes types.
    """
    missing = [col for col in MANDATORY_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Missing mandatory column(s): {', '.join(missing)}")
    
    # Optional columns with sensible defaults
    df = df.copy()
    if 'Action_Type' not in df.columns:
        df['Action_Type'] = 'DATA_ACCESS'
        
    return df

def haversine_np(lat1, lon1, lat2, lon2):
    """
    Vectorized spherical distance calculation in kilometers.
    """
    r_earth = 6371.0 # km
    lat1_rad, lon1_rad = np.radians(lat1), np.radians(lon1)
    lat2_rad, lon2_rad = np.radians(lat2), np.radians(lon2)

    dlat = lat2_rad - lat1_rad
    dlon = lon2_rad - lon1_rad

    a = np.sin(dlat / 2.0)**2 + np.cos(lat1_rad) * np.cos(lat2_rad) * np.sin(dlon / 2.0)**2
    c = 2.0 * np.arcsin(np.sqrt(np.clip(a, 0.0, 1.0)))
    return r_earth * c

def detect_threats(df: pd.DataFrame, zscore_threshold: float = 2.0, speed_threshold_kmh: float = 800.0) -> pd.DataFrame:
    """
    Executes multi-rule heuristic threat analysis:
    1. Geodesic Impossible Travel (Haversine velocity)
    2. Statistical Payload Exfiltration (Z-Score with zero-variance protection)
    3. Off-Hours Temporal Anomaly Detection
    4. 4-Tier Severity Grading (CRITICAL, HIGH, MEDIUM, BENIGN)
    """
    df = validate_log_schema(df)
    df['Timestamp'] = pd.to_datetime(df['Timestamp'], errors='coerce')
    df = df.dropna(subset=['Timestamp']).sort_values(by=['User_ID', 'Timestamp']).reset_index(drop=True)

    # 1. Temporal feature extraction
    df['Hour'] = df['Timestamp'].dt.hour
    df['Time_Diff_Mins'] = df.groupby('User_ID')['Timestamp'].diff().dt.total_seconds() / 60.0

    # 2. Sequential geolocation tracking per user
    df['Prev_IP'] = df.groupby('User_ID')['IP_Address'].shift(1)
    df['Prev_Lat'] = df.groupby('User_ID')['Latitude'].shift(1)
    df['Prev_Lon'] = df.groupby('User_ID')['Longitude'].shift(1)
    df['Prev_Timestamp'] = df.groupby('User_ID')['Timestamp'].shift(1)

    # Calculate spherical displacement & velocity
    df['Distance_km'] = haversine_np(df['Prev_Lat'], df['Prev_Lon'], df['Latitude'], df['Longitude'])
    
    # Safe speed computation
    valid_time = (df['Time_Diff_Mins'] > 0) & df['Time_Diff_Mins'].notna()
    df['Speed_kmh'] = np.where(valid_time, (df['Distance_km'] / (df['Time_Diff_Mins'] / 60.0)), 0.0)
    df['Speed_kmh'] = df['Speed_kmh'].fillna(0.0).round(1)
    df['Distance_km'] = df['Distance_km'].fillna(0.0).round(1)

    # Rule 1: Impossible Travel (realistic supersonic/flight bounds: speed > threshold, distance > 50km, delta <= 180min)
    df['Impossible_Travel'] = (
        (df['Speed_kmh'] > speed_threshold_kmh) &
        (df['Distance_km'] > 50.0) &
        (df['Time_Diff_Mins'] <= 180.0) &
        df['Prev_IP'].notna() &
        (df['IP_Address'] != df['Prev_IP'])
    )

    # Rule 2: Statistical Payload Exfiltration with zero-variance guard
    payload_mean = df['Bytes_Transferred'].mean()
    payload_std = df['Bytes_Transferred'].std()
    if pd.isna(payload_std) or payload_std < 1e-9:
        df['Volume_ZScore'] = 0.0
    else:
        df['Volume_ZScore'] = ((df['Bytes_Transferred'] - payload_mean) / payload_std).round(2)
        
    df['High_Volume'] = df['Volume_ZScore'] > zscore_threshold

    # Rule 3: Off-Hours Activity (Standard enterprise workday: 06:00 - 22:00)
    df['Off_Hours'] = (df['Hour'] < 6) | (df['Hour'] > 22)

    # 4-Tier Severity Grading Engine
    def assign_severity(row):
        is_travel = bool(row['Impossible_Travel'])
        is_volume = bool(row['High_Volume'])
        is_off_hours = bool(row['Off_Hours'])
        z_score = float(row['Volume_ZScore'])
        speed = float(row['Speed_kmh'])
        bytes_tx = float(row['Bytes_Transferred'])

        # CRITICAL: Severe multi-vector or extreme velocity/volume anomalies
        if (is_travel and is_volume) or (is_travel and speed > 2000.0) or (is_volume and is_off_hours and bytes_tx > 50_000_000):
            return 'CRITICAL'
        
        # HIGH: Strong single vector compromise
        if is_travel or (is_volume and is_off_hours) or z_score >= 4.0:
            return 'HIGH'
            
        # MEDIUM: Elevated volume or off-hours anomalous traffic
        if is_volume or (is_off_hours and z_score >= 1.0):
            return 'MEDIUM'

        return 'BENIGN'

    df['Severity'] = df.apply(assign_severity, axis=1)
    df['Is_Threat'] = df['Severity'].isin(['CRITICAL', 'HIGH', 'MEDIUM'])

    # Threat Reason Summary Generator
    def build_threat_reasons(row):
        reasons = []
        if row['Impossible_Travel']:
            reasons.append(f"Impossible Travel: {row['Speed_kmh']:,.0f} km/h across {row['Distance_km']:,.0f} km in {row['Time_Diff_Mins']:.0f} mins")
        if row['High_Volume']:
            reasons.append(f"Payload Spike: {row['Bytes_Transferred'] / (1024*1024):.1f} MB (Z-Score: +{row['Volume_ZScore']:.2f})")
        if row['Off_Hours']:
            reasons.append(f"Off-Hours Access ({row['Hour']:02d}:00)")
        return " | ".join(reasons) if reasons else "Normal Baseline Activity"

    df['Threat_Reason'] = df.apply(build_threat_reasons, axis=1)
    return df

def df_to_serializable(df: pd.DataFrame) -> list:
    """
    Converts DataFrame to JSON-safe dictionary records with ISO timestamps.
    """
    records = []
    for record in df.to_dict(orient='records'):
        clean = {}
        for k, v in record.items():
            if pd.isna(v):
                clean[k] = None
            elif isinstance(v, (pd.Timestamp, np.datetime64)):
                clean[k] = str(v)
            elif isinstance(v, (np.floating, float)):
                clean[k] = float(v)
            elif isinstance(v, (np.integer, int)):
                clean[k] = int(v)
            elif isinstance(v, (np.bool_, bool)):
                clean[k] = bool(v)
            else:
                clean[k] = v
        records.append(clean)
    return records
