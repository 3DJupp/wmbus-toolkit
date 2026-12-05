#!/usr/bin/env python3
"""Export only explicitly selected, unencrypted standard TPL records as JSONL."""
import argparse
import csv
import datetime as dt
import json
from decimal import Decimal

LENGTHS = {0:0, 1:1, 2:2, 3:3, 4:4, 5:4, 6:6, 7:8, 8:0, 9:1, 10:2, 11:3, 12:4, 14:6}


def interpret(dif, vifs, data):
    if vifs == [0xFD, 0x0C] and dif & 15 == 1:
        return 'model_version', data[0], ''
    if vifs == [0x6D] and dif & 15 == 4:
        m, h, d, y = data
        if m & 128:
            return 'meter_datetime', None, ''
        year = 2000 + ((d >> 5) | ((y & 240) >> 1))
        try:
            value = dt.datetime(year, y & 15, d & 31, h & 31, m & 63)
        except ValueError:
            value = None
        return 'meter_datetime', value.isoformat() if value else None, ''
    if len(vifs) != 1 or dif & 15 not in (1, 2, 3, 4, 6, 7):
        return None, None, ''
    v = vifs[0]
    for lo, hi, quantity, unit, base in ((0, 7, 'energy', 'Wh', -3), (16, 23, 'volume', 'm3', -6), (40, 47, 'power', 'W', -3), (56, 63, 'volume_flow', 'm3/h', -6)):
        if lo <= v <= hi:
            value = Decimal(int.from_bytes(data, 'little', signed=True)).scaleb(base + v - lo)
            return quantity, str(value), unit
    return None, None, ''


def records(payload):
    """Return records plus explicit status; no guessing past unsupported fields."""
    out = []
    i = 0
    def take():
        nonlocal i
        if i >= len(payload):
            raise ValueError('truncated_record')
        value = payload[i]
        i += 1
        return value
    try:
        while i < len(payload):
            offset = i
            dif = take()
            if dif == 0x2F:
                continue
            if dif & 15 == 15:
                return out, 'special_dif'
            difes = []
            ext = dif
            while ext & 128:
                ext = take()
                difes.append(ext)
                if len(difes) > 10:
                    return out, 'extension_limit'
            vifs = [take()]
            while vifs[-1] & 128:
                vifs.append(take())
                if len(vifs) > 10:
                    return out, 'extension_limit'
            if vifs[0] == 0x7C:
                return out, 'unsupported_text_vif'
            n = dif & 15
            if n == 13:
                size = take()
                if size > 0xBF:
                    return out, 'unsupported_lvar'
            else:
                size = LENGTHS[n]
            if i + size > len(payload):
                return out, 'truncated_record'
            data = payload[i:i+size]
            i += size
            storage = (dif >> 6) & 1
            tariff = subunit = 0
            for j, e in enumerate(difes):
                storage |= (e & 15) << (1 + 4*j)
                tariff |= ((e >> 4) & 3) << (2*j)
                subunit |= ((e >> 6) & 1) << j
            quantity, value, unit = interpret(dif, vifs, data)
            out.append(dict(offset=offset, dif=f'{dif:02X}', dife=bytes(difes).hex().upper(), vif=bytes(vifs).hex().upper(), storage=storage, tariff=tariff, subunit=subunit, function=(dif >> 4) & 3, quantity=quantity, value=value, unit=unit, data_bytes=size))
    except ValueError as exc:
        return out, str(exc)
    return out, 'ok'


def decode(raw):
    try:
        frame = bytes.fromhex(raw.replace('_', '').replace('|', ''))
    except (ValueError, AttributeError):
        return [], 'invalid_hex'
    if len(frame) < 11 or len(frame) != frame[0]+1:
        return [], 'invalid_length'
    end = {0x72:23, 0x7A:15}.get(frame[10])
    if end is None:
        return [], 'unsupported_ci'
    if len(frame) < end:
        return [], 'truncated_header'
    cfg = int.from_bytes(frame[end-2:end], 'little')
    if (cfg >> 8) & 31:
        return [], 'encrypted'
    if (cfg >> 4) & 15:
        return [], 'invalid_config'
    return records(frame[end:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', required=True)
    args = parser.parse_args()
    with open(args.csv, newline='', encoding='utf-8-sig') as fh:
        reader = csv.DictReader(fh)
        if not {'mine','id','telegram'}.issubset(reader.fieldnames or []):
            parser.error('CSV needs mine, id and telegram')
        for row in reader:
            if row['mine'] != '1':
                continue
            parsed, status = decode(row['telegram'])
            if status in ('encrypted', 'unsupported_ci'):
                continue
            print(json.dumps(dict(id=row['id'], name=row.get('name',''), first_seen=row.get('first_seen',''), status=status, records=parsed), ensure_ascii=False))


if __name__ == '__main__':
    main()
