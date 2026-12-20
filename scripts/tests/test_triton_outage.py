import http.client
import importlib.util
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
    def request(self, server, method, path):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        try:
            connection.request(method, path, body=b'{}')
            return connection.getresponse().status
        finally:
            connection.close()

    def test_ready_then_every_inference_fails_as_its_mode_says(self):
        for mode in ('close', '503'):
            server = outage.stub(mode)
            try:
                for path in ('/v2/health/ready', '/v2/models/wolf_small_fp32_2048/versions/1/ready'):
                    self.assertEqual(self.request(server, 'GET', path), 200)
                infer = '/v2/models/wolf_small_fp32_2048/versions/1/infer'
                if mode == '503':
                    self.assertEqual(self.request(server, 'POST', infer), 503)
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
