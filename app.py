"""Local CyberSentry demonstration server. Not intended for untrusted networks."""
import json
import os
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from libs.sentry_domain.models import Detection
from libs.sentry_domain.correlation import Correlator

ROOT = Path(__file__).resolve().parent
DB = os.environ.get('CYBERSENTRY_DB', str(ROOT / 'cybersentry.db'))
RULES = {
    'failed_login': ('AUTH_FAILURE', 'Authentication failure', 'T1110', 'medium'),
    'encoded_powershell': ('ENCODED_POWERSHELL', 'Encoded PowerShell execution', 'T1059.001', 'high'),
    'lsass_access': ('LSASS_ACCESS', 'Sensitive process access', 'T1003.001', 'critical'),
    'large_egress': ('LARGE_EGRESS', 'Large outbound transfer', 'T1041', 'high'),
}
STATUSES = {'open', 'investigating', 'closed'}


def connect():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, kind TEXT NOT NULL,
            host TEXT, username TEXT, source_ip TEXT, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS incident_status (id TEXT PRIMARY KEY, status TEXT NOT NULL);''')


def add_event(event):
    if not isinstance(event, dict):
        raise ValueError('Event must be an object')
    kind = event.get('kind')
    if not isinstance(kind, str) or kind not in RULES:
        raise ValueError('Unknown event kind')
    def text(key, max_length=200):
        value = event.get(key, '')
        if not isinstance(value, str) or len(value) > max_length:
            raise ValueError(f'{key} must be text of at most {max_length} characters')
        return value.strip()
    host, username, source_ip, detail = (text('host'), text('username'), text('source_ip'), text('detail', 1000))
    if not any((host, username, source_ip)):
        raise ValueError('Provide a host, username, or source IP')
    timestamp = event.get('timestamp') or datetime.now(timezone.utc).isoformat()
    if not isinstance(timestamp, str):
        raise ValueError('timestamp must be an ISO 8601 string with timezone')
    try:
        parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError()
        timestamp = parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        raise ValueError('timestamp must be an ISO 8601 string with timezone')
    with connect() as db:
        db.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)',
                   (uuid4().hex, timestamp, kind, host, username, source_ip, detail))


def snapshot():
    with connect() as db:
        events = [dict(row) for row in db.execute('SELECT * FROM events ORDER BY timestamp DESC, id')]
        statuses = dict(db.execute('SELECT id, status FROM incident_status').fetchall())
    detections = []
    by_id = {}
    for e in events:
        code, title, technique, severity = RULES[e['kind']]
        det = Detection(e['id'], code, datetime.fromisoformat(e['timestamp']), severity,
                        host_id=e['host'], user_name=e['username'], source_ip=e['source_ip'])
        detections.append(det)
        by_id[e['id']] = {**e, 'rule': code, 'title': title, 'technique': technique, 'severity': severity}
    incidents = []
    for inc in Correlator().correlate(detections):
        incident_id = min(d.detection_id for d in inc.detections)
        incidents.append({'id': incident_id, 'entity': inc.primary_entity, 'entity_type': inc.entity_type,
                          'severity': inc.severity, 'risk': inc.risk_score,
                          'start': inc.window_start.isoformat(), 'end': inc.window_end.isoformat(),
                          'status': statuses.get(incident_id, 'open'),
                          'detections': [by_id[d.detection_id] for d in inc.detections]})
    return {'events': events, 'incidents': incidents, 'rules': [
        {'kind': k, 'code': v[0], 'title': v[1], 'technique': v[2], 'severity': v[3]} for k, v in RULES.items()]}


def seed():
    samples = [
        {'kind': 'failed_login', 'host': 'ws-finance-04', 'username': 'a.morgan', 'source_ip': '203.0.113.42', 'detail': 'Failed sign-in reported by identity provider'},
        {'kind': 'encoded_powershell', 'host': 'ws-finance-04', 'username': 'a.morgan', 'detail': 'Encoded command flag observed in process telemetry'},
        {'kind': 'lsass_access', 'host': 'srv-auth-01', 'username': 'svc-backup', 'detail': 'Unexpected process access to LSASS'},
        {'kind': 'large_egress', 'host': 'db-prod-02', 'source_ip': '198.51.100.24', 'detail': 'Unusual outbound transfer volume reported by sensor'},
    ]
    for event in samples:
        add_event(event)


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.send_header('Cache-Control', 'no-store'); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == '/api/snapshot':
            return self.send_json(200, snapshot())
        files = {'/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'text/javascript; charset=utf-8'), '/style.css': ('style.css', 'text/css; charset=utf-8')}
        if path not in files:
            return self.send_json(404, {'error': 'Not found'})
        name, content_type = files[path]; body = (ROOT / 'static' / name).read_bytes()
        self.send_response(200); self.send_header('Content-Type', content_type); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if length < 1 or length > 16384:
                raise ValueError('Request body must be between 1 and 16384 bytes')
            data = json.loads(self.rfile.read(length))
            if self.path == '/api/events':
                add_event(data)
            elif self.path == '/api/incidents/status':
                if not isinstance(data, dict) or data.get('status') not in STATUSES or not isinstance(data.get('id'), str):
                    raise ValueError('Invalid incident status')
                if data['id'] not in {i['id'] for i in snapshot()['incidents']}:
                    return self.send_json(404, {'error': 'Incident not found'})
                with connect() as db:
                    db.execute('INSERT INTO incident_status VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET status=excluded.status', (data['id'], data['status']))
            elif self.path == '/api/demo':
                if not isinstance(data, dict):
                    raise ValueError('Expected object')
                seed()
            else:
                return self.send_json(404, {'error': 'Not found'})
            self.send_json(200, snapshot())
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(400, {'error': str(exc)})


if __name__ == '__main__':
    init_db()
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '8000'))
    print(f'CyberSentry listening on http://{host}:{port}', flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
