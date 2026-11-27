import numpy as np
import pandas as pd
from datetime import datetime, timedelta

def generate_synthetic_logs(num_records: int = 350) -> pd.DataFrame:
    """
    Generates realistic corporate access logs with anchored user locations
    and injected insider threat scenarios.
    """
    np.random.seed(42)
    users = [f"USR_{100 + i}" for i in range(1, 11)] # USR_101 through USR_110
    
    # Established enterprise branch offices
    offices = [
        {"city": "San Francisco", "lat": 37.7749, "lon": -122.4194, "ip_prefix": "192.168.10"}, # 0
        {"city": "New York", "lat": 40.7128, "lon": -74.0060, "ip_prefix": "192.168.20"},     # 1
        {"city": "London", "lat": 51.5074, "lon": -0.1278, "ip_prefix": "10.10.100"},        # 2
        {"city": "Frankfurt", "lat": 50.1109, "lon": 8.6821, "ip_prefix": "10.10.200"},      # 3
        {"city": "Tokyo", "lat": 35.6762, "lon": 139.6503, "ip_prefix": "172.16.50"},        # 4
    ]

    # Assign persistent primary base office per corporate user
    user_home_office = {
        "USR_101": offices[0], # SF
        "USR_102": offices[1], # NY
        "USR_103": offices[1], # NY
        "USR_104": offices[2], # London
        "USR_105": offices[0], # SF
        "USR_106": offices[3], # Frankfurt
        "USR_107": offices[4], # Tokyo
        "USR_108": offices[2], # London
        "USR_109": offices[0], # SF
        "USR_110": offices[3], # Frankfurt
    }

    action_types = ["FILE_READ", "FILE_DOWNLOAD", "DATABASE_QUERY", "API_REQUEST", "LOGIN", "SESSION_REFRESH"]

    base_time = datetime(2026, 10, 20, 8, 0, 0)
    data = []

    # 1. Generate realistic baseline enterprise traffic anchored to each user's primary office
    for _ in range(num_records):
        user = np.random.choice(users)
        office = user_home_office[user]
        
        # Normal business hour skew (mostly 08:00 to 18:00 across a 5-day window)
        day_offset = int(np.random.randint(0, 5))
        hour_offset = int(np.random.normal(13, 3)) % 24
        minute_offset = int(np.random.randint(0, 60))
        sec_offset = int(np.random.randint(0, 60))

        ts = base_time + timedelta(days=day_offset, hours=hour_offset, minutes=minute_offset, seconds=sec_offset)
        ip = f"{office['ip_prefix']}.{np.random.randint(2, 250)}"
        lat = round(office['lat'] + np.random.uniform(-0.01, 0.01), 4)
        lon = round(office['lon'] + np.random.uniform(-0.01, 0.01), 4)
        
        # Exponential payload distribution with typical transfer sizes: 10KB - 800KB
        bytes_transferred = int(np.random.exponential(scale=180000)) + 4096
        action = np.random.choice(action_types)

        data.append([ts, user, ip, lat, lon, bytes_transferred, action])

    # 2. Inject Anomaly 1: USR_101 - Supersonic Impossible Travel (San Francisco -> London in 18 minutes)
    anom1_time = base_time + timedelta(days=1, hours=9, minutes=15)
    data.append([anom1_time, "USR_101", "192.168.10.45", 37.7749, -122.4194, 45000, "LOGIN"])
    data.append([anom1_time + timedelta(minutes=18), "USR_101", "185.220.101.5", 51.5074, -0.1278, 62000, "FILE_DOWNLOAD"])

    # 3. Inject Anomaly 2: USR_107 - Impossible Travel (Tokyo -> New York in 22 minutes)
    anom2_time = base_time + timedelta(days=2, hours=14, minutes=0)
    data.append([anom2_time, "USR_107", "172.16.50.88", 35.6762, 139.6503, 98000, "DATABASE_QUERY"])
    data.append([anom2_time + timedelta(minutes=22), "USR_107", "45.33.32.156", 40.7128, -74.0060, 115000, "LOGIN"])

    # 4. Inject Anomaly 3: USR_105 - Massive Off-Hours Exfiltration (850 MB at 03:15 AM)
    anom3_time = base_time + timedelta(days=3, hours=3, minutes=15)
    data.append([anom3_time, "USR_105", "192.168.10.99", 37.7749, -122.4194, 850000000, "BULK_EXPORT"])

    # 5. Inject Anomaly 4: USR_103 - Off-Hours Database Dump (145 MB at 02:00 AM)
    anom4_time = base_time + timedelta(days=4, hours=2, minutes=0)
    data.append([anom4_time, "USR_103", "192.168.20.12", 40.7128, -74.0060, 145000000, "DATABASE_DUMP"])

    # 6. Inject Anomaly 5: USR_108 - Off-Hours Document Stash (72 MB at 23:45)
    anom5_time = base_time + timedelta(days=2, hours=23, minutes=45)
    data.append([anom5_time, "USR_108", "10.10.100.33", 51.5074, -0.1278, 72000000, "FILE_DOWNLOAD"])

    df = pd.DataFrame(data, columns=[
        'Timestamp', 'User_ID', 'IP_Address', 'Latitude', 'Longitude', 'Bytes_Transferred', 'Action_Type'
    ])
    df = df.sort_values(by=['Timestamp']).reset_index(drop=True)
    return df
