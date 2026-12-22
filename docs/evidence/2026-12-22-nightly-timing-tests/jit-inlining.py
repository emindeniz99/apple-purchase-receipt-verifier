"""Reads a HotSpot -XX:+LogCompilation file and prints, for every
compilation of BouncyCastle's RIPEMD160Digest.processBlock, its tier (or
OSR bci), how many calls were inlined, and why the others were not.

Usage: python3 -I jit-inlining.py <compilation.log>
"""
import collections
import re
import sys

text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
task = r"<task [^>]*method='org/bouncycastle/crypto/digests/RIPEMD160Digest processBlock \(\)V'[^>]*>(.*?)</task>"
for m in re.finditer(task, text, re.S):
    head = m.group(0)[:400]
    body = m.group(1)
    level = re.search(r"level='(\d)'", head)
    osr = re.search(r"osr_bci='(\d+)'", head)
    fails = collections.Counter(re.findall(r"<inline_fail reason='([^']*)'", body))
    done = re.search(r"<task_done[^>]*>", body)
    print('tier', level.group(1) if level else '4 (C2)',
          'osr_bci', osr.group(1) if osr else '-',
          'inlined', len(re.findall(r'<inline_success', body)),
          'not inlined', dict(fails),
          done.group(0) if done else 'no task_done')
