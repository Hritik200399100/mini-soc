import app as soc

def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(soc,'DB_PATH',tmp_path/'test.db')
    soc.init_db()
    return soc.app.test_client()

def test_health(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).get('/health').json['status']=='ok'

def test_dashboard_renders(tmp_path,monkeypatch):
    c=setup_db(tmp_path,monkeypatch); r=c.get('/')
    assert r.status_code==200 and b'MINI' in r.data

def test_ingest_requires_fields(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).post('/ingest',json={'source':'x'}).status_code==400

def test_ingest_creates_event(tmp_path,monkeypatch):
    c=setup_db(tmp_path,monkeypatch); r=c.post('/ingest',json={'source':'unit-test','event_type':'custom_event','details':'hello'})
    assert r.status_code==201 and r.json['event_id']>0

def test_invalid_event_type_rejected(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).post('/ingest',json={'source':'x','event_type':'bad type!','details':'x'}).status_code==400

def test_detection_alerts_seeded(tmp_path,monkeypatch):
    r=setup_db(tmp_path,monkeypatch).get('/')
    assert b'Multiple failed logins' in r.data and b'Suspicious command execution' in r.data

def test_alert_status_validation(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).post('/alerts/1/status',json={'status':'unknown'}).status_code==400

def test_alert_status_update(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).post('/alerts/1/status',json={'status':'investigating'}).status_code==200

def test_incident_requires_fields(tmp_path,monkeypatch):
    assert setup_db(tmp_path,monkeypatch).post('/alerts/1/incident',json={'summary':'test'}).status_code==400

def test_incident_created_and_alert_resolved(tmp_path,monkeypatch):
    c=setup_db(tmp_path,monkeypatch); r=c.post('/alerts/1/incident',json={'summary':'Confirmed test case','actions':'Isolated host and reviewed logs'})
    assert r.status_code==201 and c.get('/incidents').status_code==200
