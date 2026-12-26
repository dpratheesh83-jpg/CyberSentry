import os
import tempfile
import unittest
from unittest.mock import patch

import app


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = patch.object(app, 'DB', os.path.join(self.temp.name, 'test.db'))
        self.db.start()
        app.init_db()

    def tearDown(self):
        self.db.stop()
        self.temp.cleanup()

    def test_correlates_and_persists_status(self):
        app.add_event({'kind': 'failed_login', 'host': 'host1', 'timestamp': '2026-01-01T00:00:00Z'})
        app.add_event({'kind': 'encoded_powershell', 'host': 'host1', 'timestamp': '2026-01-01T00:10:00Z'})
        snap = app.snapshot()
        self.assertEqual(len(snap['incidents']), 1)
        inc = snap['incidents'][0]
        self.assertEqual(len(inc['detections']), 2)
        self.assertEqual(inc['risk'], 75)
        with app.connect() as db:
            db.execute('INSERT INTO incident_status VALUES (?, ?)', (inc['id'], 'investigating'))
        self.assertEqual(app.snapshot()['incidents'][0]['status'], 'investigating')

    def test_windows_and_validation(self):
        for timestamp in ['2026-01-01T00:00:00Z', '2026-01-01T02:00:00Z']:
            app.add_event({'kind': 'lsass_access', 'username': 'alice', 'timestamp': timestamp})
        self.assertEqual(len(app.snapshot()['incidents']), 2)
        for event in ({'kind': 'unknown', 'host': 'x'}, {'kind': 'failed_login'},
                      {'kind': 'failed_login', 'host': 'x', 'timestamp': '2026-01-01T00:00:00'},
                      {'kind': [], 'host': 'x'}):
            with self.assertRaises(ValueError):
                app.add_event(event)

    def test_seed_is_usable(self):
        app.seed()
        snap = app.snapshot()
        self.assertEqual(len(snap['events']), 4)
        self.assertEqual(len(snap['incidents']), 3)


if __name__ == '__main__':
    unittest.main()
