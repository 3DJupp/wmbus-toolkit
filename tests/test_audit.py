import csv
import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "audit", pathlib.Path(__file__).resolve().parents[1] / "wmbus-audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def frame(mode, blocks, size, ci=0x72):
    end = 23 if ci == 0x72 else 15
    raw = bytearray(end + size)
    raw[0] = len(raw) - 1
    raw[10] = ci
    raw[end-2:end] = ((mode << 8) | (blocks << 4)).to_bytes(2, "little")
    return raw.hex()


class AuditTests(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(audit.inspect_frame(frame(0, 0, 38)),
                         ("plain", "ok", 38, 0, 38))

    def test_partial(self):
        self.assertEqual(audit.inspect_frame(frame(5, 3, 58)),
                         ("aes5", "ok", 58, 48, 10))
        self.assertEqual(audit.inspect_frame(frame(5, 2, 47, 0x7A)),
                         ("aes5", "ok", 47, 32, 15))

    def test_all_encrypted(self):
        self.assertEqual(audit.inspect_frame(frame(5, 15, 32)),
                         ("aes5", "ok", 32, 32, 0))
        self.assertEqual(audit.inspect_frame(frame(5, 15, 33))[1],
                         "invalid_block_count")

    def test_invalid(self):
        self.assertEqual(audit.inspect_frame("X")[1], "invalid_hex")
        self.assertEqual(audit.inspect_frame(frame(5, 3, 16))[1],
                         "invalid_block_count")
        self.assertEqual(audit.inspect_frame(frame(0, 0, 38)[:-2])[1],
                         "invalid_length")
        self.assertEqual(audit.inspect_frame(frame(17, 0, 16))[0], "aes17")

    def test_authorized_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "sample.csv"
            with path.open("w", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=["mine", "id", "telegram"])
                writer.writeheader()
                for mine in ("1", "0", ""):
                    writer.writerow(dict(mine=mine, id="demo",
                                         telegram=frame(0, 0, 38)))
            result = audit.audit(path)
            self.assertEqual(result["included"], 1)
            self.assertEqual(result["excluded"], 2)


if __name__ == "__main__":
    unittest.main()
