#!/usr/bin/env python3
"""Shahed verifier (Python, stdlib only). Usage: verify.py LOG.jsonl [LOG2.jsonl ...]
Exit 0 if every log is intact, 1 if any is broken. Spec: SPEC.md section 3."""
import json, hashlib, re, sys

HEX64 = re.compile(r'^[0-9a-f]{64}$')
ZERO = '0' * 64

def canon(o):
    # Canonical JSON: sorted keys, no whitespace, UTF-8, no floats (SPEC 2).
    def chk(x):
        if isinstance(x, float): raise ValueError('float not allowed')
        if isinstance(x, dict):
            for k, v in x.items(): chk(v)
        elif isinstance(x, list):
            for v in x: chk(v)
    chk(o)
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def entry_hash(r):
    return hashlib.sha256(canon({k: v for k, v in r.items() if k != 'entry_hash'})).hexdigest()

def verify_lines(lines):
    """Returns (ok, message). message is 'OK n entries, head H' or 'BROKEN at seq N: why'."""
    prev, last_t, domain, n = ZERO, '', None, 0
    for n, line in enumerate(lines):
        try:
            r = json.loads(line)
            if r.get('v') != 1: return False, f'BROKEN at seq {n}: unsupported version'
            if r.get('seq') != n: return False, f'BROKEN at seq {n}: seq is {r.get("seq")}'
            if domain is None: domain = r.get('domain')
            if r.get('domain') != domain: return False, f'BROKEN at seq {n}: domain changed'
            if not HEX64.match(str(r.get('prev_hash', ''))) or r['prev_hash'] != prev:
                return False, f'BROKEN at seq {n}: prev_hash does not match previous entry'
            if entry_hash(r) != r.get('entry_hash'):
                return False, f'BROKEN at seq {n}: entry_hash does not match content'
            t = r.get('observed_at', '')
            if not re.match(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$', t) or t < last_t:
                return False, f'BROKEN at seq {n}: observed_at missing, malformed or earlier than previous entry'
        except (ValueError, KeyError, AttributeError) as e:
            return False, f'BROKEN at seq {n}: unreadable entry'
        prev, last_t = r['entry_hash'], t
    if domain is None: return False, 'BROKEN: empty log'
    return True, f'OK {n + 1} entries, head {prev}'

def main(paths):
    bad = False
    for p in paths:
        with open(p, encoding='utf-8') as f:
            lines = [l for l in f.read().split('\n') if l.strip()]
        ok, msg = verify_lines(lines)
        print(f'{p}: {msg}'); bad |= not ok
    return 1 if bad else 0

if __name__ == '__main__':
    if len(sys.argv) < 2: sys.exit('usage: verify.py LOG.jsonl ...')
    sys.exit(main(sys.argv[1:]))
