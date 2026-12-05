import importlib.util
import pathlib
import unittest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

spec = importlib.util.spec_from_file_location('plain', pathlib.Path(__file__).resolve().parents[1] / 'wmbus-plain.py')
plain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plain)


def frame(payload, mode=0):
    header = bytearray(15)
    header[0] = len(header) + len(payload) - 1
    header[10] = 0x7A
    header[13:15] = (mode << 8).to_bytes(2, 'little')
    return (header + payload).hex()


class PlainTests(unittest.TestCase):
    def test_records_and_registers(self):
        rows, status = plain.records(bytes.fromhex('04132A0000002F8451132B000000'))
        self.assertEqual(status, 'ok')
        self.assertEqual(rows[0]['value'], '0.042')
        self.assertEqual((rows[1]['storage'], rows[1]['tariff'], rows[1]['subunit']), (2,1,1))

    def test_extensions_not_guessed(self):
        rows, status = plain.records(bytes.fromhex('04ED390000000001FD0C110DFF5F03010203'))
        self.assertEqual(status, 'ok')
        self.assertEqual([r['quantity'] for r in rows], [None, 'model_version', None])
        self.assertEqual(rows[-1]['data_bytes'], 3)

    def test_datetime_flags(self):
        summer = plain.records(bytes.fromhex('046D1E8C654C'))[0][0]
        invalid = plain.records(bytes.fromhex('046D9E0C654C'))[0][0]
        self.assertEqual(summer['value'], '2035-12-05T12:30:00')
        self.assertIsNone(invalid['value'])

    def test_errors(self):
        self.assertEqual(plain.records(bytes.fromhex('0413AA'))[1], 'truncated_record')
        self.assertEqual(plain.records(bytes.fromhex('0DFF5FC0'))[1], 'unsupported_lvar')
        self.assertEqual(plain.decode(frame(b'', 5)), ([], 'encrypted'))

    def test_synthetic_plain_vs_aes(self):
        # Only a synthetic payload and an explicit test key. This checks the
        # record decoder boundary, not the production telegram crypto path.
        payload = bytes.fromhex('04132A000000041306000000')
        expected = plain.decode(frame(payload))
        block = b'\x2f\x2f' + payload + b'\x2f\x2f'
        cipher = Cipher(algorithms.AES(bytes(range(16))), modes.CBC(bytes(16)))
        encryptor = cipher.encryptor()
        encrypted = encryptor.update(block) + encryptor.finalize()
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(encrypted) + decryptor.finalize()
        self.assertEqual(plain.records(decrypted[2:]), expected)


if __name__ == '__main__':
    unittest.main()
