"""Deterministic malformed-input regression tests for the plaintext parser."""
import importlib.util
import pathlib
import random
import unittest

spec = importlib.util.spec_from_file_location(
    'plain', pathlib.Path(__file__).resolve().parents[1] / 'wmbus-plain.py')
plain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plain)


class PlainRobustnessTests(unittest.TestCase):
    def test_truncated_frame_never_yields_measurements(self):
        payload = bytes.fromhex('04132A000000')
        header = bytearray(23)
        header[0] = len(header) + len(payload) - 1
        header[10] = 0x72
        frame = bytes(header) + payload
        self.assertEqual(plain.decode(frame.hex())[1], 'ok')
        for length in range(len(frame)):
            with self.subTest(length=length):
                rows, status = plain.decode(frame[:length].hex())
                self.assertEqual(rows, [])
                self.assertEqual(status, 'invalid_length')

    def test_truncated_records_report_error(self):
        for record in ('04132A000000', '84D101132A000000', '0DFF5F03010203'):
            data = bytes.fromhex(record)
            self.assertEqual(plain.records(data)[1], 'ok')
            for length in range(1, len(data)):
                with self.subTest(record=record, length=length):
                    rows, status = plain.records(data[:length])
                    self.assertEqual(rows, [])
                    self.assertEqual(status, 'truncated_record')

    def test_random_plain_payloads_do_not_crash(self):
        rng = random.Random(13757)
        for _ in range(10000):
            payload = bytes(rng.randrange(256) for _ in range(rng.randrange(65)))
            rows, status = plain.records(payload)
            self.assertIsInstance(status, str)
            offsets = [row['offset'] for row in rows]
            self.assertEqual(offsets, sorted(set(offsets)))
            for row in rows:
                self.assertGreaterEqual(row['offset'], 0)
                self.assertLess(row['offset'], len(payload))
                self.assertLessEqual(row['offset'] + row['data_bytes'], len(payload))


if __name__ == '__main__':
    unittest.main()
