"""Regression tests using a temporary database; production data is untouched."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import server


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for key, value in [('DATA_DIR', self.tmp.name),
                           ('DATA_FILE', os.path.join(self.tmp.name, 'db.json'))]:
            patcher = patch.object(server, key, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = server.app.test_client()
        self.data = server._default_data()
        server._save_db(self.data)

    def login(self):
        response = self.client.post('/api/login', json={
            'username': 'admin', 'password': 'admin123'})
        self.assertEqual(response.status_code, 200)

    def test_private_files_are_not_served(self):
        for path in ['/data/db.json', '/data/db.json.bak', '/server.py']:
            self.assertEqual(self.client.get(path).status_code, 404)
        for path in ['/', '/vendor/lucide.min.js']:
            with self.client.get(path) as response:
                self.assertEqual(response.status_code, 200)

    def test_invalid_json_shapes(self):
        self.login()
        for value in [[], ['bad'], 'bad', 42, None]:
            for path in ['/api/login', '/api/contacts']:
                response = self.client.post(path, data=json.dumps(value),
                                            content_type='application/json')
                self.assertEqual(response.status_code, 400)

    def test_revoked_role_cannot_write(self):
        self.login()
        self.data['users'][0]['role'] = 'viewer'
        self.data['users'].append({'username': 'other', 'role': 'admin',
                                  'pass': self.data['users'][0]['pass']})
        server._save_db(self.data)
        self.assertEqual(self.client.post('/api/contacts', json={
            'contacts': []}).status_code, 403)
        self.assertFalse(self.client.get('/api/verify').json['authenticated'])

    def test_duplicate_ids_and_recent_history(self):
        self.login()
        history = [{'action': str(i)} for i in range(250)]
        response = self.client.post('/api/contacts', json={
            'contacts': [{'id': 1}, {'id': 1}, {'id': 2}, {'id': -1}],
            'history': history})
        self.assertEqual(response.status_code, 200)
        data = self.client.get('/api/data').json
        ids = [c['id'] for c in data['contacts']]
        self.assertEqual(len(set(ids)), 4)
        self.assertTrue(all(i > 0 for i in ids))
        self.assertEqual(len(data['history']), 200)
        self.assertEqual(data['history'][0]['action'], '0')
        self.assertEqual(data['history'][-1]['action'], '199')


if __name__ == '__main__':
    unittest.main()
