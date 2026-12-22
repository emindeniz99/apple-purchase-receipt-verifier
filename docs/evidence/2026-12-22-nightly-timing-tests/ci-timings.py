"""Reads the java-vendors leg logs fetch-logs.sh saved and prints one
tab-separated row per leg: the build result, the timing lines the cost
tests print, and figures derived from them.

Columns: d2..d59 are WorstCaseDepthCostTest's "cap-sized nested SETs N
deep" lines; dosFloor and pins are WorstCaseDosCostTest's two lines for the
same 59-deep shape; r65 is the 65-deep tree refused at the parse;
digestCls and depthCls are surefire's class times in seconds; chain100k_s
is the time between the 10,000-deep and 100,000-deep raw-chain lines,
which is the 100,000-deep chain's construction (pure array copying);
slope is (d59 - d2) / 57 ms per level; slopeGrowth is the per-level cost
from 32 to 59 over the per-level cost from 2 to 32; order is the first 8
hex digits of an MD5 over the order the test classes ran in.

Usage: python3 -I ci-timings.py <dir-of-logs>
"""
import hashlib
import os
import re
import sys
from datetime import datetime

LINES = {
    'd2': r'cap-sized nested SETs 2 deep: (\d+) ms',
    'd16': r'cap-sized nested SETs 16 deep: (\d+) ms',
    'd32': r'cap-sized nested SETs 32 deep: (\d+) ms',
    'd59': r'cap-sized nested SETs 59 deep: (\d+) ms',
    'dosFloor': r'\(parse floor\): (\d+) ms',
    'pins': r"worst shape under Apple's own pins: (\d+) ms",
    'capGenuine': r"genuine receipt at Apple's cap .*: (\d+) ms",
    'endpoint': r'endpoint body at the 3,145,728-byte cap: (\d+) ms',
    'hugeKey': r'eight 16,384-bit strangers: (\d+) ms',
    'fourSigners': r'four genuine Apple signers over cap-sized content: (\d+) ms',
    'r65': r'65-deep tree in a receipt: refused at the parse in (\d+) ms',
    'digestCls': r'Time elapsed: ([\d.]+) s.*DigestDenylistCostTest$',
    'depthCls': r'Time elapsed: ([\d.]+) s.*WorstCaseDepthCostTest$',
}
COLS = ['day', 'leg', 'result'] + list(LINES) + ['chain100k_s', 'd59/d2', 'slope', 'slopeGrowth', 'order']


def stamp(s):
    return datetime.strptime(s[:26], '%Y-%m-%dT%H:%M:%S.%f')


def row(name, text):
    r = {'day': name[:4], 'leg': name[5:-4]}
    r['result'] = 'FAIL' if 'BUILD FAILURE' in text else ('ok' if 'BUILD SUCCESS' in text else '?')
    for key, pattern in LINES.items():
        m = re.search(pattern, text, re.M)
        r[key] = m.group(1) if m else ''
    a = re.search(r'^(\S+)Z raw chain 10000 deep', text, re.M)
    b = re.search(r'^(\S+)Z raw chain 100000 deep', text, re.M)
    r['chain100k_s'] = '%.1f' % (stamp(b.group(1)) - stamp(a.group(1))).total_seconds() if a and b else ''
    if all(r[k] for k in ('d2', 'd32', 'd59')):
        c2, c32, c59 = int(r['d2']), int(r['d32']), int(r['d59'])
        r['d59/d2'] = '%.1f' % (c59 / c2)
        r['slope'] = '%.1f' % ((c59 - c2) / 57.0)
        r['slopeGrowth'] = '%.2f' % (((c59 - c32) / 27.0) / ((c32 - c2) / 30.0))
    else:
        r['d59/d2'] = r['slope'] = r['slopeGrowth'] = ''
    order = re.findall(r'Running io\.github\.emindeniz99\.applepurchasereceiptverifier\.(\w+)', text)
    r['order'] = hashlib.md5('\n'.join(order).encode()).hexdigest()[:8] if order else ''
    return r


def main():
    d = sys.argv[1]
    print('\t'.join(COLS))
    for name in sorted(os.listdir(d)):
        if name.endswith('.log'):
            text = open(os.path.join(d, name), encoding='utf-8', errors='replace').read()
            r = row(name, text)
            print('\t'.join(r[c] for c in COLS))


main()
