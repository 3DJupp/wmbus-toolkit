#!/usr/bin/env python3
"""Read-only, keyless audit of explicitly selected wmbusmeters CSV records."""
import argparse
import csv
import json
from collections import Counter, defaultdict


def inspect_frame(raw):
    """Inspect CRC-stripped frames; never decrypt or output payload contents."""
    try:
        frame = bytes.fromhex(raw.replace("_", "").replace("|", ""))
    except (ValueError, AttributeError):
        return ("unknown", "invalid_hex", None, None, None)
    if len(frame) < 11 or frame[0] + 1 != len(frame):
        return ("unknown", "invalid_length", None, None, None)
    ci = frame[10]
    if ci == 0x78:
        return ("wrap", "vendor_layout", None, None, None)
    if ci not in (0x72, 0x7A):
        return ("other", "unsupported_ci", None, None, None)
    end = 23 if ci == 0x72 else 15
    if len(frame) < end:
        return ("unknown", "truncated_tpl", None, None, None)
    cfg = int.from_bytes(frame[end-2:end], "little")
    mode = (cfg >> 8) & 31
    blocks = (cfg >> 4) & 15
    payload = len(frame) - end
    if mode == 0:
        return ("plain", "ok" if blocks == 0 else "invalid_config",
                payload, 0, payload)
    if mode != 5:
        return ("aes" + str(mode), "unsupported_mode", payload, None, None)
    # OMS 5.0.1 Vol 2, section 7.2.4.3: N=15 means all data encrypted.
    encrypted = payload if blocks == 15 else 16 * blocks
    if encrypted > payload or encrypted % 16:
        return ("aes5", "invalid_block_count", payload, None, None)
    return ("aes5", "ok", payload, encrypted, payload - encrypted)


def audit(path):
    groups = defaultdict(Counter)
    skipped = 0
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        required = {"mine", "id", "telegram"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("CSV needs mine, id and telegram columns")
        for row in reader:
            if row["mine"] != "1":
                skipped += 1
                continue
            result = inspect_frame(row["telegram"])
            # Retain separate link-layer identities even for identical meter IDs.
            try:
                raw = bytes.fromhex(row["telegram"].replace("_", "").replace("|", ""))
                identity = raw[2:10].hex().upper() if len(raw) >= 10 else "invalid"
            except (ValueError, AttributeError):
                identity = "invalid"
            groups[(identity, row["id"], row.get("name") or "")][result] += 1
    meters = []
    for (identity, meter_id, name), counts in sorted(groups.items()):
        layouts = []
        for (kind, status, payload, encrypted, clear), count in sorted(
                counts.items(), key=lambda item: repr(item[0])):
            layouts.append(dict(kind=kind, status=status, payload_bytes=payload,
                                encrypted_bytes=encrypted, clear_bytes=clear,
                                count=count))
        meters.append(dict(link_address=identity, id=meter_id, name=name,
                           count=sum(counts.values()), layouts=layouts))
    return dict(included=sum(m["count"] for m in meters), excluded=skipped,
                meters=meters)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", required=True, help="Collector CSV (mine=1 only)")
    args = parser.parse_args()
    try:
        report = audit(args.csv)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"audit: {exc}\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
