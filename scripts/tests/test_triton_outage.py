import http.client
import importlib.util
import json
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[2] / 'ark-api/deploy/e2e/triton_outage.py'
spec = importlib.util.spec_from_file_location('triton_outage', MODULE)
outage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outage)

FAILED = {'status': 'failed', 'decision': 'review',
          'completion': {'state': 'failed', 'failures': [{'stage': 'worker', 'level': 'L3'}]},
          'categories': {'dlp': {'level': 'L1'}, 'injection': {'level': 'L2'}}}


class StubTests(unittest.TestCase):
    MODEL = 'wolf_small_fp32_2048'
    BODY = json.dumps({'inputs': [{'name': 'input_ids', 'shape': [2, 3], 'datatype': 'INT64',
                                   'data': [0] * 6}]})

    def request(self, server, method, path):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        try:
            connection.request(method, path, body=self.BODY)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_ready_answers_the_probe_then_every_inference_fails_as_its_mode_says(self):
        infer = f'/v2/models/{self.MODEL}/versions/1/infer'
        for mode in ('close', '503'):
            server = outage.stub(mode)
            try:
                for path in ('/v2/health/ready', f'/v2/models/{self.MODEL}/versions/1/ready'):
                    self.assertEqual(self.request(server, 'GET', path)[0], 200)
                status, body = self.request(server, 'POST', infer)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)['model_name'], self.MODEL)
                self.assertEqual(json.loads(body)['outputs'][0]['shape'], [2, 2])
                server.broken = True
                if mode == '503':
                    self.assertEqual(self.request(server, 'POST', infer)[0], 503)
                else:
                    with self.assertRaises((http.client.RemoteDisconnected, ConnectionError)):
                        self.request(server, 'POST', infer)
                self.assertEqual(server.inferences, 1)
            finally:
                server.shutdown()


class CheckJobTests(unittest.TestCase):
    def test_accepts_failed_or_review_with_an_l3_failure_and_l1_l2_results(self):
        outage.check_job('failed', FAILED)
        outage.check_job('degraded', {**FAILED, 'status': 'completed'})

    def test_rejects_allow_a_missing_l3_failure_or_missing_l1_l2_results(self):
        for job in ({**FAILED, 'decision': 'allow'},
                    {**FAILED, 'status': 'completed', 'decision': 'block'},
                    {**FAILED, 'completion': {'state': 'failed', 'failures': [{'level': 'L2'}]}},
                    {**FAILED, 'categories': {'dlp': {'level': 'L1'}}},
                    {**FAILED, 'categories': {'injection': {'level': 'L2'}}}):
            with self.assertRaises(RuntimeError):
                outage.check_job('job', job)


if __name__ == '__main__':
    unittest.main()
