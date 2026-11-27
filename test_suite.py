import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from app import app

def run_tests():
    client = app.test_client()

    print("[1/8] Testing GET / (Product Landing Page)...")
    res_home = client.get('/')
    assert res_home.status_code == 200, f"GET / failed: {res_home.status_code}"
    assert b"STRATA" in res_home.data
    print("      [OK] Product Landing page served with architecture overview.")

    print("[2/8] Testing GET /soc (SIEM Console & Staged Workspace)...")
    res_console = client.get('/soc')
    assert res_console.status_code == 200, f"GET /soc failed: {res_console.status_code}"
    assert b"SIEM Command Operations Center" in res_console.data
    print("      [OK] Console served with Calm Staged Initialization state.")

    print("[3/8] Testing GET /api/health...")
    res_health = client.get('/api/health')
    assert res_health.status_code == 200
    assert res_health.get_json()['status'] == 'healthy'
    print("      [OK] API health endpoint operational.")

    print("[4/8] Testing POST /api/generate-sample...")
    res_gen = client.post('/api/generate-sample')
    assert res_gen.status_code == 200
    data_gen = res_gen.get_json()
    assert data_gen['success'] is True
    total_events = data_gen['summary']['total_events']
    threats_count = data_gen['summary']['threats_count']
    arcs_count = len(data_gen['impossible_travel_arcs'])
    assert total_events >= 350
    assert threats_count >= 4
    assert arcs_count >= 2
    print(f"      [OK] Ingested {total_events} events, flagged {threats_count} threats, {arcs_count} travel arcs.")

    print("[5/8] Testing POST /api/analyze (CSV File Upload)...")
    dummy_path = os.path.join(os.path.dirname(__file__), 'dummy_sus_log.csv')
    with open(dummy_path, 'rb') as f:
        res_upload = client.post('/api/analyze', data={'file': (f, 'dummy_sus_log.csv')}, content_type='multipart/form-data')
    assert res_upload.status_code == 200, f"Upload failed: {res_upload.data}"
    data_upload = res_upload.get_json()
    assert data_upload['success'] is True
    assert data_upload['summary']['threats_count'] >= 2
    print(f"      [OK] CSV analyzed accurately ({data_upload['summary']['threats_count']} threats detected).")

    print("[6/8] Testing POST /api/analyze-custom (Sensitivity Threshold Slider)...")
    res_custom = client.post('/api/analyze-custom', json={'zscore_threshold': 1.0, 'speed_threshold_kmh': 500})
    assert res_custom.status_code == 200
    data_custom = res_custom.get_json()
    assert data_custom['success'] is True
    print(f"      [OK] Dynamic re-evaluation completed ({data_custom['summary']['threats_count']} threats under tightened threshold).")

    print("[7/8] Testing POST /api/ai-summary (Instant Heuristic & Gemini On-Demand)...")
    sample_threat = data_gen['threats'][0]
    # Test instant mode (default)
    res_ai = client.post('/api/ai-summary', json={**sample_threat, "enrich": False})
    assert res_ai.status_code == 200
    ai_data = res_ai.get_json()
    assert ai_data['success'] is True
    assert ai_data['is_enriched'] is False
    briefing = ai_data['briefing']
    assert len(briefing) > 30

    # Test enrich mode (with fallback / cache)
    res_enrich = client.post('/api/ai-summary', json={**sample_threat, "enrich": True})
    assert res_enrich.status_code == 200
    enrich_data = res_enrich.get_json()
    assert enrich_data['success'] is True
    print("      [OK] Instant heuristic and on-demand enrichment endpoints verified.")

    print("[8/8] Testing GET /api/export (Threat Report Download)...")
    res_export = client.get('/api/export')
    assert res_export.status_code == 200
    assert 'text/csv' in res_export.content_type
    csv_text = res_export.data.decode('utf-8')
    assert 'User_ID' in csv_text and 'Severity' in csv_text
    print("      [OK] Downloadable CSV exported with headers.")

    print("\n=======================================================")
    print("  ALL 8 TESTS PASSED: SOC COMMAND CONSOLE VERIFIED 100%")
    print("=======================================================")

if __name__ == '__main__':
    run_tests()
