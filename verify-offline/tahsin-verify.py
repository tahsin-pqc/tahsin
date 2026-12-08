#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
# tahsin-verify.py — the second implementation of the Tahsin offline verification rules.
#
# It exists because a verifier cannot vouch for itself. tahsin-verify.mjs and this file implement the
# same rules separately: different language, different code, different copy of the pinned hashes, and
# an ML-DSA-65 verification written here from FIPS 204 rather than called from the vendored library.
# Run either one; run both and compare, or pass --cross-check to either and it runs the other and
# refuses if the two verdicts differ.
#
#   python3 tahsin-verify.py --tree <dir> --anchor <file> [--ots-time ISO] [--from-repo R] [--from-site S]
#                            [--allow-extra] [--expect-core HEX] [--cross-check]
#   python3 tahsin-verify.py --tree <dir> --make-anchor <file> [--from-repo R] [--from-site S]
#
# Exit: 0 GREEN, 2 UNTRUSTED (the anchor itself), 3 REFUSED (the release), 1 usage error.
# Python 3 standard library only. No network, no packages, no file outside the tree is hashed.
import hashlib
import json
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------------------------
# ML-DSA-65 (FIPS 204) verification, written here from the standard: Algorithms 3, 7, 14, 20, 29,
# 34, 36, 39, 41 and 42. The transform is a plain radix-2 negacyclic NTT over the integers with
# zetas[i] = 1753^BitRev8(i) mod q; there is no Montgomery form and no table shared with any other
# implementation. The convolution is checked by the tests against a direct one.
# ---------------------------------------------------------------------------------------------
Q = 8380417
N = 256
D = 13
K = 6
L = 5
ETA = 4
TAU = 49
BETA = TAU * ETA
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
OMEGA = 55
C_TILDE_BYTES = 48
TR_BYTES = 64
PK_BYTES = 32 + K * 320
SIG_BYTES = C_TILDE_BYTES + L * 640 + (OMEGA + K)


def _shake(data, n, bits=256):
    return (hashlib.shake_256 if bits == 256 else hashlib.shake_128)(data).digest(n)


class _Stream:
    """A SHAKE stream read forward in arbitrary steps: each read is a prefix of the same output."""

    def __init__(self, data, bits=256):
        self.data, self.bits, self.have, self.pos = data, bits, 0, 0

    def take(self, n):
        need = self.pos + n
        while self.have < need:
            self.have = max(4096, self.have * 2)
        out = _shake(self.data, self.have, self.bits)[self.pos:need]
        self.pos = need
        return out


def _bitrev8(i):
    return int(format(i, '08b')[::-1], 2)


ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(N)]


def _ntt(a):
    a = list(a)
    k = 0
    length = 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            k += 1
            z = ZETAS[k]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def _intt(a):
    a = list(a)
    k = N
    length = 1
    while length <= 128:
        for start in range(0, N, 2 * length):
            k -= 1
            z = (-ZETAS[k]) % Q
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = z * ((t - a[j + length]) % Q) % Q
        length *= 2
    inv = pow(N, Q - 2, Q)
    return [v * inv % Q for v in a]


def _unpack_bits(buf, bits, count):
    vals, acc, nbits, i = [], 0, 0, 0
    mask = (1 << bits) - 1
    while len(vals) < count:
        while nbits < bits:
            if i >= len(buf):
                raise ValueError('not enough bytes')
            acc |= buf[i] << nbits
            i += 1
            nbits += 8
        vals.append(acc & mask)
        acc >>= bits
        nbits -= bits
    return vals


def _pack_bits(vals, bits):
    out, acc, nbits = bytearray(), 0, 0
    for v in vals:
        acc |= (v & ((1 << bits) - 1)) << nbits
        nbits += bits
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def _smod(a, m=Q):
    r = a % m
    return r - m if r > m >> 1 else r


def _decompose(r):
    rp = r % Q
    a0 = _smod(rp, 2 * GAMMA2)
    if rp - a0 == Q - 1:
        return 0, a0 - 1
    return (rp - a0) // (2 * GAMMA2), a0


def _use_hint(h, r):
    r1, r0 = _decompose(r)
    if h == 0:
        return r1
    m = (Q - 1) // (2 * GAMMA2)
    return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m


def _sample_in_ball(seed):
    s = _Stream(seed, 256)
    signs = int.from_bytes(s.take(8), 'little')
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = s.take(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def _rej_ntt_poly(rho, j, i):
    s = _Stream(bytes(rho) + bytes([j, i]), 128)
    out = []
    while len(out) < N:
        blk = s.take(3 * 256)
        for k in range(0, len(blk) - 2, 3):
            t = (blk[k] | (blk[k + 1] << 8) | (blk[k + 2] << 16)) & 0x7FFFFF
            if t < Q:
                out.append(t)
                if len(out) == N:
                    break
    return out


def _unpack_hint(buf):
    if len(buf) != OMEGA + K:
        return None
    h = [[0] * N for _ in range(K)]
    k = 0
    for i in range(K):
        cnt = buf[OMEGA + i]
        if cnt < k or cnt > OMEGA:
            return None
        for j in range(k, cnt):
            if j > k and buf[j] <= buf[j - 1]:
                return None
            h[i][buf[j]] = 1
        k = cnt
    for j in range(k, OMEGA):
        if buf[j] != 0:
            return None
    return h


def mldsa65_verify(public_key, message, signature):
    """True when `signature` is a valid ML-DSA-65 signature over `message`. Never raises on bytes."""
    if len(public_key) != PK_BYTES or len(signature) != SIG_BYTES:
        return False
    rho = public_key[:32]
    t1 = [_unpack_bits(public_key[32 + i * 320:32 + (i + 1) * 320], 10, N) for i in range(K)]
    c_tilde = signature[:C_TILDE_BYTES]
    zraw = signature[C_TILDE_BYTES:C_TILDE_BYTES + L * 640]
    z = []
    for i in range(L):
        packed = _unpack_bits(zraw[i * 640:(i + 1) * 640], 20, N)
        z.append([GAMMA1 - v for v in packed])
    h = _unpack_hint(signature[C_TILDE_BYTES + L * 640:])
    if h is None:
        return False
    for poly in z:
        if any(abs(v) >= GAMMA1 - BETA for v in poly):
            return False
    tr = _shake(public_key, TR_BYTES)
    # FIPS 204 Algorithms 2 and 7: the signed message is M' = IntegerToBytes(|ctx|,1) || ctx || M, so
    # with no context it starts with the two bytes 0x00 0x00.
    mu = _shake(tr + bytes([0, 0]) + message, TR_BYTES)
    c_hat = _ntt(_sample_in_ball(c_tilde))
    z_hat = [_ntt(p) for p in z]
    w1 = []
    for i in range(K):
        t1_hat = _ntt([(v << D) % Q for v in t1[i]])
        acc = [0] * N
        for j in range(L):
            aij = _rej_ntt_poly(rho, j, i)
            for k in range(N):
                acc[k] = (acc[k] + aij[k] * z_hat[j][k]) % Q
        wa = _intt([(acc[k] - t1_hat[k] * c_hat[k]) % Q for k in range(N)])
        w1.append([_use_hint(h[i][k], wa[k]) for k in range(N)])
    w1enc = b''.join(_pack_bits(poly, 4) for poly in w1)
    return _shake(mu + w1enc, C_TILDE_BYTES) == c_tilde


# ---------------------------------------------------------------------------------------------
# The rules. Same names, same order, same exit codes as tahsin-verify.mjs, implemented here.
# ---------------------------------------------------------------------------------------------
DEPS = {
    'vendor/noble/curves/abstract/fft.js': 'e5eb3e7f49c984dff4ef82a5461be9cf07b04d213650c73bd2535f3a61770444',
    'vendor/noble/curves/abstract/modular.js': '5b98e000675c0bc2912d55b89f64a6445b7f30b0dadfe88e3aad41449d45ae32',
    'vendor/noble/curves/utils.js': '8693d78c178b5c43abe2b5889a7710f920697089c0556f4b5035e5c250229828',
    'vendor/noble/hashes/_md.js': 'e92aede666d959f207b12411d1751a93998f644317e56ddb13989980add14464',
    'vendor/noble/hashes/_u64.js': 'b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102',
    'vendor/noble/hashes/hmac.js': '08970688331d05fba0a3c288fe70d14da7cca6b3f7b351376fac859891ff2677',
    'vendor/noble/hashes/legacy.js': '303799294506ec6f53cd919026e5fa13f446901dd8eeba59b4d509dca8819ab8',
    'vendor/noble/hashes/sha2.js': 'a0df19d70adb6890d684cba6d7f64bca932502301b52fdc531b87d0aae0bef6e',
    'vendor/noble/hashes/sha3.js': 'ec35892cbe36e7647db35bd046565058255d8f762d21cc6be3a6b79ef47c3bed',
    'vendor/noble/hashes/utils.js': '1ba3b1fe434318418c256236798e5afff5b4cc41773d3e3d320e4e7484beb6cb',
    'vendor/noble/post-quantum/_crystals.js': 'fd883f4527e2aee98912b880dfae5d38df67e40383b733dfe46b0988c7ed29f4',
    'vendor/noble/post-quantum/ml-dsa.js': '7c8d7268b9fa4cdce27631080e73bd7872a8aecc74f28c0c7ae5ffcebb19f584',
    'vendor/noble/post-quantum/utils.js': '6c0b7e41ec22c8ab56c41d0e7656244d1bb78f846e6144009a3aded61ec04de0',
}
DEP_SET = 'ee73dbf0cab09e92e1e4fa071dbc2632245b03052fccd8c00b7bfce8aaefc217'
SET_PATHS = ['tahsin-verify.mjs', 'tahsin-verify.py', 'README.md'] + ['tree/' + p for p in DEPS]
ALLOWED = set([
    'proof/manifest.json', 'proof/signature.json', 'proof/public-key.json', 'proof/log.jsonl',
    'proof/message.txt', 'proof/signature.b64', 'proof/public-key.pem',
    'verify-offline/tahsin-verify.mjs', 'verify-offline/tahsin-verify.py', 'verify-offline/DEPS.tsv',
    'verify-offline/README.md', 'verify-offline/anchor-example.txt',
    'proof/examples/commitment-pub.pem', 'proof/examples/commitment-statement.json',
    'proof/examples/commitment.json', 'proof/examples/commitment.sig.der',
    'proof/examples/disclosure.json',
])
ANCHOR_FIELDS = ['format', 'version', 'release', 'root', 'commit', 'seq', 'entry', 'key', 'min',
                 'core', 'page', 'from-repo', 'from-site', 'revoked', 'epoch', 'accepted']
HEX64 = re.compile(r'^[0-9a-f]{64}$')
ZERO = '0' * 64


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def canonical(o):
    return json.dumps(o, separators=(',', ':'), ensure_ascii=False)


class AnchorError(Exception):
    pass


class UsageError(Exception):
    pass


checks = []
verdict = 'GREEN'
fingerprint = None


def fail(level, name, why):
    global verdict
    checks.append({'name': name, 'ok': False, 'level': level, 'why': why})
    if level == 'REFUSED':
        verdict = 'REFUSED'
    elif level == 'UNTRUSTED' and verdict != 'REFUSED':
        verdict = 'UNTRUSTED'


def passed(name, detail=''):
    checks.append({'name': name, 'ok': True, 'level': 'OK', 'detail': detail})


def note(name, detail):
    checks.append({'name': name, 'ok': None, 'level': 'NOT-TESTED', 'detail': detail})


def exit_code():
    return 0 if verdict == 'GREEN' else 2 if verdict == 'UNTRUSTED' else 3


def read(path):
    with open(path, 'rb') as f:
        return f.read()


def row_path(tree, p):
    return os.path.join(tree, p[5:]) if p.startswith('tree/') else os.path.join(tree, 'verify-offline', p)


def check_deps(tree):
    rows = []
    for p in sorted(DEPS):
        abs_path = os.path.join(tree, p)
        if not os.path.exists(abs_path):
            fail('REFUSED', 'dependency ' + p, 'missing from the tree')
            continue
        try:
            h = sha256(read(abs_path))
        except OSError as e:
            fail('REFUSED', 'dependency ' + p, 'cannot be read: ' + str(e))
            continue
        if h != DEPS[p]:
            fail('REFUSED', 'dependency ' + p, 'is %s, pinned %s' % (h, DEPS[p]))
            continue
        rows.append(p + ' ' + h)
    agg = sha256('\n'.join(rows).encode())
    if len(rows) != len(DEPS):
        return agg
    if agg != DEP_SET:
        fail('REFUSED', 'dependency set', 'aggregate is %s, pinned %s' % (agg, DEP_SET))
    else:
        passed('dependency set', '%d files, aggregate %s' % (len(rows), agg))
    return agg


def check_set(tree):
    table = os.path.join(tree, 'verify-offline', 'DEPS.tsv')
    if not os.path.exists(table):
        fail('REFUSED', 'verification set',
             'verify-offline/DEPS.tsv is missing: nothing in this tree pins the files that check it')
        return None
    lines = [l for l in read(table).decode('utf-8').split('\n') if l.strip() and not l.startswith('#')]
    if not lines or lines[0] != 'path\tbytes\tsha256':
        fail('REFUSED', 'verification set', 'DEPS.tsv does not start with its path/bytes/sha256 header')
        return None
    rows = {}
    for line in lines[1:]:
        parts = line.split('\t')
        if len(parts) != 3 or not HEX64.match(parts[2]) or not parts[1].isdigit():
            fail('REFUSED', 'verification set',
                 'DEPS.tsv has a row that is not path, bytes, sha256: ' + json.dumps(line[:60]))
            return None
        if parts[0] in rows:
            fail('REFUSED', 'verification set', 'DEPS.tsv lists ' + parts[0] + ' twice')
            return None
        rows[parts[0]] = (int(parts[1]), parts[2])
    expected = sorted(SET_PATHS)
    missing = [p for p in expected if p not in rows]
    extra = sorted(p for p in rows if p not in expected)
    if missing or extra:
        fail('REFUSED', 'verification set', 'DEPS.tsv does not list exactly the set: '
             + ('missing ' + ', '.join(missing[:3]) if missing else '')
             + ('; ' if missing and extra else '')
             + ('unexpected ' + ', '.join(extra[:3]) if extra else ''))
        return None
    bad = 0
    for p in expected:
        abs_path = row_path(tree, p)
        if not os.path.exists(abs_path):
            fail('REFUSED', 'verification set', p + ' is missing from the tree')
            bad += 1
            continue
        try:
            buf = read(abs_path)
        except OSError as e:
            fail('REFUSED', 'verification set', p + ' cannot be read: ' + str(e))
            bad += 1
            continue
        h = sha256(buf)
        pin = rows[p]
        # Size and hash are compared separately and named separately: a row whose byte count is
        # stale is a different fault from a file whose bytes changed, and one message for both
        # sends a reader to look for a changed file that is not there.
        if len(buf) != pin[0]:
            detail = ('%s is %d bytes, DEPS.tsv pins %d bytes: the size does not match' % (p, len(buf), pin[0]))
            if h == pin[1]:
                detail += ' (its hash is still %s, so the byte count in DEPS.tsv is what is wrong)' % h
            else:
                detail += '; its hash is %s and DEPS.tsv pins %s, so the hash differs too' % (h, pin[1])
            fail('REFUSED', 'verification set', detail)
            bad += 1
        elif h != pin[1]:
            fail('REFUSED', 'verification set',
                 '%s hashes to %s, DEPS.tsv pins %s: the size matches at %d bytes, the hash does not'
                 % (p, h, pin[1], pin[0]))
            bad += 1
    if bad:
        return None
    self_hash = sha256(read(os.path.abspath(__file__)))
    if self_hash != rows['tahsin-verify.py'][1]:
        fail('REFUSED', 'verifier copy',
             'the copy in the tree is not the copy running: tree %s, running %s'
             % (rows['tahsin-verify.py'][1], self_hash))
        return None
    passed('verification set',
           '%d files match DEPS.tsv, and the copy in the tree is this verifier' % len(expected))
    core_rows = ['DEPS.tsv ' + sha256(read(table))]
    for p in expected:
        core_rows.append(p + ' ' + rows[p][1])
    return {'core': sha256('\n'.join(sorted(core_rows)).encode()), 'self': self_hash}


def manifest_shape_problem(m):
    if not isinstance(m, dict):
        return 'the manifest is not a JSON object'
    if m.get('schema') not in ('tahsin-proof-1', 'tahsin-proof-2', 'tahsin-proof-3'):
        return 'unknown schema ' + json.dumps(m.get('schema'))
    if m.get('algorithm') != 'ML-DSA-65':
        return 'algorithm is ' + json.dumps(m.get('algorithm'))
    files = m.get('files')
    if not isinstance(files, list):
        return 'files is not a list'
    if m.get('count') != len(files):
        return 'count says %s, the list holds %d' % (json.dumps(m.get('count')), len(files))
    for i, f in enumerate(files):
        if not isinstance(f, dict):
            return 'entry %d is not an object' % i
        if not isinstance(f.get('path'), str) or not f.get('path'):
            return 'entry %d has no path' % i
        if not isinstance(f.get('sha256'), str) or not HEX64.match(f['sha256']):
            return 'entry %s has no SHA-256' % f.get('path')
        if not isinstance(f.get('bytes'), int) or f['bytes'] < 0:
            return 'entry %s has no byte count' % f.get('path')
    return None


def check_manifest(tree):
    p = os.path.join(tree, 'proof', 'manifest.json')
    if not os.path.exists(p):
        fail('REFUSED', 'manifest', 'proof/manifest.json is missing')
        return None
    try:
        m = json.loads(read(p).decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as e:
        fail('REFUSED', 'manifest', 'proof/manifest.json cannot be read as JSON: ' + str(e))
        return None
    problem = manifest_shape_problem(m)
    if problem:
        fail('REFUSED', 'manifest', problem)
        return None
    files = sorted(({'path': f['path'], 'sha256': f['sha256'], 'bytes': f['bytes']} for f in m['files']),
                   key=lambda f: f['path'])
    recomputed = sha256(canonical(files).encode())
    if recomputed != m.get('root'):
        fail('REFUSED', 'manifest root', 'the list hashes to %s, the manifest claims %s' % (recomputed, m.get('root')))
    else:
        passed('manifest root', recomputed)
    root_real = os.path.realpath(tree)
    escaped = None
    for f in m['files']:
        r = os.path.realpath(os.path.join(tree, str(f['path'])))
        if not (r == root_real or r.startswith(root_real + os.sep)):
            escaped = str(f['path'])
            break
    if escaped is not None:
        fail('REFUSED', 'manifest path escape', 'an entry resolves outside the release root: ' + escaped)
    bad = missing = 0
    for f in m['files']:
        abs_path = os.path.join(tree, f['path'])
        if not os.path.exists(abs_path):
            missing += 1
            continue
        try:
            buf = read(abs_path)
        except OSError:
            missing += 1
            continue
        if sha256(buf) != f['sha256'] or len(buf) != f['bytes']:
            bad += 1
            if bad <= 3:
                fail('REFUSED', 'file ' + f['path'], 'bytes do not match the manifest')
    if not missing and not bad:
        passed('manifest files', '%d files re-hashed' % m['count'])
    else:
        fail('REFUSED', 'manifest files', '%d mismatched, %d missing of %d' % (bad, missing, m['count']))
    return m


def check_release_manifest(tree, m):
    """RELEASE-MANIFEST.json is generated before signing and is inside the signed set, so the signature
    covers its bytes. That is not enough on its own: a manifest can be signed while listing hashes that
    no longer describe the tree. This checks the contents against the same tree the signature covers,
    and refuses a manifest whose scope disagrees with the signed list."""
    p = os.path.join(tree, 'RELEASE-MANIFEST.json')
    if 'RELEASE-MANIFEST.json' not in set(f['path'] for f in m['files']):
        # Releases before v1.29.33 did not carry one, and their signature still covers every file they
        # published. Refusing here would make a shipped verifier retroactively invalidate every earlier
        # release, so a signed set without it is a note about what was not checked. A manifest that sits
        # in the tree unsigned is refused by the unrecorded-files check, which names the file.
        note('release manifest', 'not carried by this release: the signed manifest lists no RELEASE-MANIFEST.json, so it predates that file')
        return None
    if not os.path.exists(p):
        fail('REFUSED', 'release manifest', 'RELEASE-MANIFEST.json is missing: the release does not declare what it contains')
        return None
    try:
        rm = json.loads(read(p).decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as e:
        fail('REFUSED', 'release manifest', 'RELEASE-MANIFEST.json cannot be read as JSON: ' + str(e))
        return None
    if not isinstance(rm, dict):
        fail('REFUSED', 'release manifest', 'it is not a JSON object')
        return None
    if rm.get('schema') != 'tahsin-release-manifest-1':
        fail('REFUSED', 'release manifest', 'unknown schema ' + json.dumps(rm.get('schema')))
        return None
    if rm.get('release') != m.get('release'):
        fail('REFUSED', 'release manifest', 'it names %s, the signed manifest names %s' % (rm.get('release'), m.get('release')))
    files = rm.get('files')
    if not isinstance(files, list):
        fail('REFUSED', 'release manifest', 'files is not a list')
        return None
    listed = {}
    for f in files:
        if (not isinstance(f, dict) or not isinstance(f.get('path'), str) or not f.get('path')
                or not HEX64.match(str(f.get('sha256'))) or not isinstance(f.get('bytes'), int)):
            fail('REFUSED', 'release manifest', 'an entry is not path, sha256, bytes: ' + json.dumps(f)[:80])
            return None
        listed[f['path']] = f
    if len(listed) != len(files):
        fail('REFUSED', 'release manifest', 'it lists the same path twice')
    if rm.get('count') != len(files):
        fail('REFUSED', 'release manifest', 'count says %s, the list holds %d' % (rm.get('count'), len(files)))
    rows = sorted(({'path': f['path'], 'sha256': f['sha256'], 'bytes': f['bytes']} for f in listed.values()),
                  key=lambda f: f['path'])
    recomputed = sha256(canonical(rows).encode())
    if recomputed != rm.get('root'):
        fail('REFUSED', 'release manifest root', 'the list hashes to %s, the file claims %s' % (recomputed, rm.get('root')))
    else:
        passed('release manifest root', recomputed)
    self_paths = ('RELEASE-MANIFEST.json', 'SHA256SUMS.txt')
    signed = set(f['path'] for f in m['files'])
    expect = sorted(x for x in signed if x not in self_paths)
    missing = [x for x in expect if x not in listed]
    extra = [x for x in listed if x not in signed]
    if missing or extra:
        fail('REFUSED', 'release manifest set',
             'it does not list exactly the signed set: %d missing (%s), %d not in the signed set (%s)'
             % (len(missing), ', '.join(missing[:3]) or 'none', len(extra), ', '.join(extra[:3]) or 'none'))
    else:
        passed('release manifest set', '%d files, the signed set less itself and SHA256SUMS.txt' % len(listed))
    bad = 0
    for rel in sorted(listed):
        f = listed[rel]
        abs_path = os.path.join(tree, rel)
        if not os.path.exists(abs_path):
            bad += 1
            if bad <= 3:
                fail('REFUSED', 'release manifest ' + rel, 'listed here and missing from the tree')
            continue
        try:
            buf = read(abs_path)
        except OSError as e:
            bad += 1
            if bad <= 3:
                fail('REFUSED', 'release manifest ' + rel, 'cannot be read: ' + str(e))
            continue
        if sha256(buf) != f['sha256'] or len(buf) != f['bytes']:
            bad += 1
            if bad <= 3:
                fail('REFUSED', 'release manifest ' + rel, 'does not match the bytes in the tree')
    if not bad:
        passed('release manifest files', '%d files agree with the tree' % len(listed))
    else:
        fail('REFUSED', 'release manifest files', '%d of %d disagree with the tree' % (bad, len(listed)))
    ns = rm.get('not_signed')
    for e in (ns if isinstance(ns, list) else []):
        if isinstance(e, dict) and isinstance(e.get('path'), str) and e['path'] in signed:
            fail('REFUSED', 'release manifest scope', e['path'] + ' is declared not signed and is inside the signed set')
    return rm


def check_extra(tree, m, allow_extra):
    if allow_extra:
        note('unrecorded files', 'not checked: --allow-extra (a source checkout, not a release)')
        return
    listed = set(f['path'] for f in m['files'])
    extra = []
    try:
        for dirpath, dirnames, filenames in os.walk(tree):
            rel_dir = os.path.relpath(dirpath, tree).replace(os.sep, '/')
            dirnames[:] = [d for d in dirnames if not (rel_dir == '.' and d == '.git')]
            for name in filenames:
                rel = name if rel_dir == '.' else rel_dir + '/' + name
                if rel == '.git' or rel.startswith('.git/'):
                    continue
                if rel in ALLOWED or rel in listed:
                    continue
                extra.append(rel)
    except OSError as e:
        fail('REFUSED', 'unrecorded files', 'the tree cannot be listed: ' + str(e))
        return
    if not extra:
        passed('unrecorded files', 'none: every file in the tree is in the manifest or is part of the proof')
    else:
        fail('REFUSED', 'unrecorded files', '%d file(s) the manifest does not list: %s%s'
             % (len(extra), ', '.join(sorted(extra)[:3]), ', …' if len(extra) > 3 else ''))


def check_signature(tree, m):
    try:
        sig = json.loads(read(os.path.join(tree, 'proof', 'signature.json')).decode('utf-8'))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        fail('REFUSED', 'signature file', 'proof/signature.json cannot be read as JSON: ' + str(e))
        return None
    try:
        key_json = json.loads(read(os.path.join(tree, 'proof', 'public-key.json')).decode('utf-8'))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        fail('REFUSED', 'public key file', 'proof/public-key.json cannot be read as JSON: ' + str(e))
        return None
    if not isinstance(sig, dict):
        fail('REFUSED', 'signature file', 'proof/signature.json is not a JSON object')
        return None
    try:
        import base64
        pub = base64.b64decode(key_json.get('publicKey') or key_json.get('public_key') or key_json.get('key') or '')
    except Exception:
        pub = b''
    if not pub:
        fail('REFUSED', 'public key', 'no key material in proof/public-key.json')
        return None
    key_id = sha256(pub)
    if key_id != sig.get('key_id'):
        fail('REFUSED', 'key id', 'the key hashes to %s, the signature names %s' % (key_id, sig.get('key_id')))
    else:
        passed('key id', key_id)
    if sig.get('release') != m.get('release') or sig.get('root') != m.get('root'):
        fail('REFUSED', 'signature target', 'signature is over %s/%s, manifest is %s/%s'
             % (sig.get('release'), sig.get('root'), m.get('release'), m.get('root')))
    domain = sig.get('schema') if sig.get('schema') in ('tahsin-proof-2', 'tahsin-proof-3') else None
    if not domain:
        fail('REFUSED', 'signature schema', 'unknown schema ' + json.dumps(sig.get('schema')))
    if sig.get('schema') == 'tahsin-proof-2' and not HEX64.match(str(sig.get('head') or '')):
        fail('REFUSED', 'signature head', 'a v2 signature must sign a log head')
    if not domain or not isinstance(sig.get('signature'), str):
        return {'sig': sig, 'pub': pub, 'keyId': key_id}
    if domain == 'tahsin-proof-2':
        msg = '%s|%s|%s|%s' % (domain, sig.get('release'), sig.get('root'), sig.get('head'))
    else:
        msg = '%s|%s|%s' % (domain, sig.get('release'), sig.get('root'))
    try:
        import base64
        raw_sig = base64.b64decode(sig['signature'])
    except Exception as e:
        fail('REFUSED', 'ML-DSA-65 signature', 'could not be checked: ' + str(e))
        return {'sig': sig, 'pub': pub, 'keyId': key_id}
    try:
        ok = mldsa65_verify(pub, msg.encode('utf-8'), raw_sig)
    except Exception as e:
        fail('REFUSED', 'ML-DSA-65 signature', 'could not be checked: ' + str(e))
        return {'sig': sig, 'pub': pub, 'keyId': key_id}
    if ok:
        passed('ML-DSA-65 signature', 'over ' + msg[:96] + '…')
    else:
        fail('REFUSED', 'ML-DSA-65 signature', 'does not verify against the published key')
    return {'sig': sig, 'pub': pub, 'keyId': key_id}


def check_log(tree, m, s):
    p = os.path.join(tree, 'proof', 'log.jsonl')
    if not os.path.exists(p):
        fail('REFUSED', 'log', 'proof/log.jsonl is missing')
        return []
    entries = []
    raw = [l for l in read(p).decode('utf-8').split('\n') if l.strip()]
    for i, line in enumerate(raw):
        try:
            entries.append(json.loads(line))
        except ValueError as e:
            fail('REFUSED', 'log line %d' % (i + 1), 'cannot be read as JSON: ' + str(e))
            return []
    if not entries:
        fail('REFUSED', 'log', 'is empty')
        return []
    prev = ZERO
    bad = 0
    for i, e in enumerate(entries):
        obj = {}
        for k in ('seq', 'at', 'release', 'root', 'manifest_sha256', 'signature_sha256', 'prev'):
            if k in e:
                obj[k] = e[k]
        h = sha256(canonical(obj).encode())
        if e.get('seq') != i + 1 or e.get('prev') != prev or h != e.get('entry'):
            bad += 1
            if bad <= 3:
                fail('REFUSED', 'log entry %s' % e.get('seq'),
                     'does not chain or does not hash to its own entry value')
        prev = e.get('entry')
    if not bad:
        passed('log chain', '%d entries, head %s' % (len(entries), prev))
    last = entries[-1]
    import base64
    sig_bytes = base64.b64decode(str(s['sig'].get('signature') or ''))
    try:
        manifest_sha = sha256(read(os.path.join(tree, 'proof', 'manifest.json')))
        sig_sha = sha256(sig_bytes)
    except OSError as e:
        fail('REFUSED', 'signed entry', 'the manifest or signature cannot be read: ' + str(e))
        return entries
    tail = (last.get('root') == m.get('root') and last.get('release') == m.get('release')
            and last.get('manifest_sha256') == manifest_sha and last.get('signature_sha256') == sig_sha
            and (s['sig'].get('schema') != 'tahsin-proof-2' or s['sig'].get('head') == last.get('prev')))
    if tail:
        head = str(s['sig'].get('head') or '')
        passed('signed entry', 'seq %s %s matches manifest and signature, head %s is its prev'
               % (last.get('seq'), last.get('release'), head[:12] + '…' if head else ''))
    else:
        fail('REFUSED', 'signed entry', 'the last log entry does not describe this manifest and signature')
    return entries


def parse_anchor(path):
    if not os.path.exists(path):
        raise AnchorError('the anchor file does not exist: ' + path)
    try:
        raw = read(path).decode('utf-8')
    except (OSError, UnicodeDecodeError) as e:
        raise AnchorError('the anchor cannot be read: ' + str(e))
    lines = [l for l in raw.split('\n') if l.strip()]
    if not lines:
        raise AnchorError('the anchor is empty')
    last = lines[-1]
    if not last.startswith('payload:'):
        raise AnchorError('the last line of the anchor must be its payload: line; it is ' + json.dumps(last[:40]))
    body, fields = lines[:-1], {}
    for line in body:
        i = line.find(':')
        if i <= 0:
            raise AnchorError('the anchor has a line that is not "field: value": ' + json.dumps(line[:40]))
        k = line[:i].strip()
        name = 'from-repo' if k == 'repo' else 'from-site' if k == 'site' else k
        if name not in ANCHOR_FIELDS:
            raise AnchorError('the anchor names a field this format does not have: ' + json.dumps(k))
        if name in fields:
            raise AnchorError('the anchor repeats the field ' + name)
        fields[name] = line[i + 1:].strip()
    payload = '\n'.join(body) + '\n'
    h = sha256(payload.encode())
    stated = last[len('payload:'):].strip()
    if h != stated:
        raise AnchorError('the anchor payload hashes to %s, the anchor states %s' % (h, stated or '(nothing)'))
    if fields.get('format') != 'tahsin-anchor-1':
        raise AnchorError('unknown anchor format ' + json.dumps(fields.get('format') or ''))
    for need in ('core', 'key', 'seq', 'entry', 'min'):
        if not fields.get(need):
            raise AnchorError('the anchor does not pin ' + need)
    if not re.match(r'^\d+$', fields['seq']):
        raise AnchorError('the anchor seq is not a number: ' + json.dumps(fields['seq']))
    return {'fields': fields, 'payloadHash': h}


def parse_time(value):
    import datetime
    if not value:
        return None
    try:
        return datetime.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None


def check_anchor(path, m, s, entries, opt):
    a = parse_anchor(path)
    f = a['fields']
    if f.get('core') != opt['core']:
        raise AnchorError('the anchor pins verifier set %s, this one is %s' % (f.get('core'), opt['core']))
    passed('anchor core', 'pins this verifier set')
    passed('anchor payload', a['payloadHash'])
    anchored_page = os.path.join(opt.get('tree') or '', 'verify.html')
    if f.get('page'):
        if os.path.exists(anchored_page):
            got = sha256(read(anchored_page))
            if got != f['page']:
                fail('REFUSED', 'verify page', 'the anchor pins %s, this tree carries %s' % (f['page'], got))
                return
            passed('verify page', 'the anchor pins these bytes')
        else:
            note('verify page', 'the tree carries no verify.html: the release archive does not include it, because the page prints the manifest')
    else:
        note('verify page', 'the anchor does not pin verify.html')
    if f.get('key') != s['keyId']:
        raise AnchorError('the anchor names key %s, the release is signed by %s' % (f.get('key'), s['keyId']))
    passed('anchor key', s['keyId'])
    if opt.get('repo') and f.get('from-repo') != opt['repo']:
        fail('REFUSED', 'rule 1 repo', 'anchor says %s, the bytes came from %s' % (f.get('from-repo'), opt['repo']))
        return
    if opt.get('site') and f.get('from-site') != opt['site']:
        fail('REFUSED', 'rule 1 site', 'anchor says %s, the bytes came from %s' % (f.get('from-site'), opt['site']))
        return
    if not opt.get('repo') or not opt.get('site'):
        note('rule 1 repo/site', 'no --from-repo/--from-site given: the origin of the bytes is not verified')
    else:
        passed('rule 1 repo/site', 'both match the anchor')
    revoked = [x.strip() for x in (f.get('revoked') or '').split(',') if x.strip()]
    epoch = parse_time(f.get('epoch'))
    signed_at = parse_time(s['sig'].get('signed_at') or m.get('built_at'))
    if s['keyId'] in revoked and not (epoch and signed_at and signed_at < epoch):
        fail('REFUSED', 'rule 2 revocation', 'the signing key is revoked and this release does not predate the epoch')
        return
    passed('rule 2 revocation', 'key not revoked, or predates epoch' if revoked else 'no keys revoked')
    rank = {'tahsin-proof-1': 1, 'tahsin-proof-2': 2, 'tahsin-proof-3': 3}
    if not (rank.get(s['sig'].get('schema'), 0) >= rank.get(f.get('min'), 0)):
        fail('REFUSED', 'rule 3 schema floor', 'release schema %s is below min %s' % (s['sig'].get('schema'), f.get('min')))
        return
    passed('rule 3 schema floor', '%s >= %s' % (s['sig'].get('schema'), f.get('min')))
    seq = int(f['seq'])
    anchored = entries[seq - 1] if 0 <= seq - 1 < len(entries) else None
    last = entries[-1]
    anchor_at = parse_time(anchored.get('at')) if anchored else None
    last_at = parse_time(last.get('at'))
    if anchor_at and last_at and last_at < anchor_at:
        fail('REFUSED', 'rule 4 backdating',
             'the release entry is at %s, earlier than the anchored entry at %s' % (last.get('at'), anchored.get('at')))
        return
    passed('rule 4 backdating', 'release at %s, anchored entry at %s'
           % (last.get('at'), anchored.get('at') if anchored else 'none'))
    if not opt.get('otsTime'):
        note('rule 5 built_at <= ots_time', 'no --ots-time supplied: no timestamp evidence was evaluated')
    elif parse_time(m.get('built_at')) and parse_time(opt['otsTime']) and parse_time(m['built_at']) > parse_time(opt['otsTime']):
        fail('REFUSED', 'rule 5 impossible time',
             'built_at %s is later than the timestamp %s' % (m.get('built_at'), opt['otsTime']))
        return
    else:
        passed('rule 5 impossible time', '%s <= %s (ots_time asserted by the caller, not verified offline)'
               % (m.get('built_at'), opt['otsTime']))
    if not anchored or anchored.get('entry') != f.get('entry'):
        fail('REFUSED', 'rule 6 fork', 'the anchor names entry %s at seq %d, the log has %s'
             % (f.get('entry'), seq, anchored.get('entry') if anchored else 'nothing there'))
        return
    passed('rule 6 fork', 'anchored entry found at seq %d' % seq)
    if last.get('seq', 0) < seq:
        fail('REFUSED', 'rule 7 rollback', 'the release is at seq %s, below the anchor\'s %d' % (last.get('seq'), seq))
        return
    passed('rule 7 rollback', 'seq %s >= %d' % (last.get('seq'), seq))
    if last.get('seq', 0) > seq:
        accepted = parse_time(f.get('accepted'))
        if not (accepted and f.get('release') == m.get('release') and f.get('root') == m.get('root')):
            fail('UNTRUSTED', 'rule 8 acceptance',
                 'the release is at seq %s, above the anchor\'s %d, and the anchor does not accept it'
                 % (last.get('seq'), seq))
            return
        passed('rule 8 acceptance', 'seq %s accepted by the anchor at %s' % (last.get('seq'), f.get('accepted')))
    else:
        passed('rule 8 acceptance', 'the release is the anchored one')
    note('rule 9 tag signature', 'not evaluated: no offline tag key exists yet, and this verifier does not call gpg')


def make_anchor(tree, opt):
    try:
        m = json.loads(read(os.path.join(tree, 'proof', 'manifest.json')).decode('utf-8'))
        sig = json.loads(read(os.path.join(tree, 'proof', 'signature.json')).decode('utf-8'))
        key = json.loads(read(os.path.join(tree, 'proof', 'public-key.json')).decode('utf-8'))
        log = [json.loads(l) for l in read(os.path.join(tree, 'proof', 'log.jsonl')).decode('utf-8').split('\n') if l.strip()]
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise AnchorError('the release cannot be anchored: ' + str(e).split('\n')[0])
    if not log:
        raise AnchorError('the log is empty: there is nothing to anchor')
    last = log[-1]
    import base64
    pub = base64.b64decode(key.get('publicKey') or key.get('public_key') or key.get('key') or '')
    st = check_set(tree)
    if not st:
        raise AnchorError('the verifier set in this tree does not match its own DEPS.tsv, so there is no core to anchor')
    core = st['core']
    lines = ['format: tahsin-anchor-1', 'version: ' + str(m.get('release') or '').lstrip('v'),
             'release: ' + str(m.get('release')), 'root: ' + str(m.get('root'))]
    if m.get('commit'):
        lines.append('commit: ' + str(m['commit']))
    lines += ['seq: ' + str(last.get('seq')), 'entry: ' + str(last.get('entry')), 'key: ' + sha256(pub),
              'min: ' + str(sig.get('schema') or 'tahsin-proof-2'), 'core: ' + core]
    # verify.html prints the manifest, so the manifest cannot list it, and the signature covers the
    # manifest. The anchor is made after signing and lives outside the tree, so the page is pinned here.
    page_path = os.path.join(tree, 'verify.html')
    if os.path.exists(page_path):
        lines.append('page: ' + sha256(read(page_path)))
    if opt.get('fromRepo'):
        lines.append('from-repo: ' + opt['fromRepo'])
    if opt.get('fromSite'):
        lines.append('from-site: ' + opt['fromSite'])
    payload = '\n'.join(lines) + '\n'
    with open(opt['makeAnchor'], 'w', encoding='utf-8') as fh:
        fh.write(payload + 'payload: ' + sha256(payload.encode()) + '\n')
    print('ANCHOR %s — seq %s, key %s…, core %s…' % (opt['makeAnchor'], last.get('seq'), sha256(pub)[:16], core[:16]))
    print('compare its core: and key: lines with the ones you already hold before you trust it')


def print_report():
    if fingerprint:
        print('CORE %s  (compare with the anchor core: line)' % fingerprint['core'])
        print('SELF %s  (sha256 of this file)' % fingerprint['self'])
    for c in checks:
        tag = 'PASS' if c['ok'] is True else 'N/A ' if c['ok'] is None else 'FAIL'
        tail = c.get('detail') or c.get('why') or ''
        print('%s [%s] %s%s' % (tag, c['level'], c['name'], ' — ' + tail if tail else ''))
    print('VERDICT ' + verdict)


def cross_check(opt):
    here = os.path.dirname(os.path.abspath(__file__))
    other = os.path.join(here, 'tahsin-verify.mjs')
    if not os.path.exists(other):
        fail('REFUSED', 'cross-check', 'tahsin-verify.mjs is not next to this verifier, so the other implementation cannot be run')
        return
    args = ['node', other, '--tree', opt['tree']]
    if opt.get('anchor'):
        args += ['--anchor', opt['anchor']]
    for flag, key in (('--ots-time', 'otsTime'), ('--from-repo', 'fromRepo'),
                      ('--from-site', 'fromSite'), ('--expect-core', 'expectCore')):
        if opt.get(key):
            args += [flag, opt[key]]
    if opt.get('allowExtra'):
        args.append('--allow-extra')
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        note('cross-check', 'not run: node is not on PATH, so the other implementation was not started')
        return
    except Exception as e:
        fail('REFUSED', 'cross-check', 'the other implementation could not be started: ' + str(e))
        return
    text = (r.stdout or '') + (r.stderr or '')
    m = re.search(r'VERDICT (GREEN|UNTRUSTED|REFUSED)', text)
    theirs = m.group(1) if m else None
    their_fails = sorted(re.sub(r' — .*$', '', l) for l in text.split('\n') if l.startswith('FAIL ['))
    mine = sorted('FAIL [%s] %s' % (c['level'], c['name']) for c in checks if c['ok'] is False)
    if not theirs:
        fail('REFUSED', 'cross-check', 'the other implementation printed no verdict: '
             + json.dumps((text.split('\n') or [''])[0][:80]))
        return
    if theirs != verdict or their_fails != mine:
        fail('REFUSED', 'cross-check', 'the two implementations disagree: this one says %s, tahsin-verify.mjs says %s%s'
             % (verdict, theirs, (' and failed ' + ', '.join(their_fails[:3])) if their_fails else ''))
        return
    passed('cross-check', 'tahsin-verify.mjs reached %s with the same failing checks' % theirs)


USAGE = ('usage: tahsin-verify.py --tree DIR --anchor FILE [--ots-time ISO] [--from-repo R] [--from-site S] '
         '[--allow-extra] [--expect-core HEX] [--cross-check]\n'
         '       tahsin-verify.py --tree DIR --make-anchor FILE [--from-repo R] [--from-site S]')
VALUE_FLAGS = ['tree', 'anchor', 'make-anchor', 'ots-time', 'from-repo', 'from-site', 'expect-core']
BOOL_FLAGS = ['allow-extra', 'cross-check']


def camel(k):
    parts = k.split('-')
    return parts[0] + ''.join(p.capitalize() for p in parts[1:])


ALL_FLAGS = VALUE_FLAGS + BOOL_FLAGS

# Flags that only have meaning while checking a tree against an anchor. Given with --make-anchor
# they would be silently ignored, so they are named and refused instead.
CHECK_ONLY = [('otsTime', '--ots-time'), ('allowExtra', '--allow-extra'), ('crossCheck', '--cross-check')]


def unknown_flag(k):
    # A flag that does nothing is refused rather than ignored: a reader who mistypes or misplaces
    # one and still sees a verdict would believe it had taken effect.
    near = [f for f in ALL_FLAGS if f.startswith(k) or k.startswith(f)]
    if near:
        return 'unknown option --' + k + ' — did you mean --' + ' or --'.join(near) + '?'
    return 'unknown option --' + k + ' — the options are --' + ', --'.join(ALL_FLAGS)


def parse_args(argv):
    o = {}
    seen = set()
    i = 0
    while i < len(argv):
        a = argv[i]
        if not a.startswith('--'):
            raise UsageError('unexpected argument ' + json.dumps(a)
                             + ': every argument here is an option, so it needs a flag in front of it')
        k = a[2:]
        if k not in ALL_FLAGS:
            raise UsageError(unknown_flag(k))
        if k in seen:
            raise UsageError('--' + k + ' is given twice: the second one would silently replace the first, so it is refused')
        seen.add(k)
        if k in BOOL_FLAGS:
            o[camel(k)] = True
            i += 1
            continue
        if i + 1 >= len(argv):
            raise UsageError('--' + k + ' needs a value and nothing follows it')
        if argv[i + 1].startswith('--'):
            raise UsageError('--' + k + ' needs a value, but ' + argv[i + 1] + ' is an option: put the value right after --'
                             + k + ', and move ' + argv[i + 1] + ' to where it belongs')
        o[camel(k)] = argv[i + 1]
        i += 2
    return o


def validate_flags(opt):
    if opt.get('anchor') and opt.get('makeAnchor'):
        raise UsageError('--anchor and --make-anchor do different jobs and cannot be given together: '
                         '--anchor checks a tree against an anchor you already hold, --make-anchor writes '
                         'a new anchor from a tree that has already passed. Give one of them')
    if opt.get('makeAnchor'):
        for key, flag in CHECK_ONLY:
            if opt.get(key):
                raise UsageError(flag + ' only applies while checking a tree, so with --make-anchor it would do '
                                 'nothing: drop it here, and put it on the checking line --tree DIR --anchor FILE ' + flag)


def main():
    global fingerprint
    try:
        opt = parse_args(sys.argv[1:])
        validate_flags(opt)
    except UsageError as e:
        sys.stderr.write(str(e) + '\n' + USAGE + '\n')
        return 1
    if not opt.get('tree'):
        sys.stderr.write(USAGE + '\n')
        return 1
    if not os.path.exists(opt['tree']):
        sys.stderr.write('the tree does not exist: ' + opt['tree'] + '\n')
        return 1
    if not opt.get('anchor') and not opt.get('makeAnchor'):
        sys.stderr.write(USAGE + '\n')
        return 1
    check_deps(opt['tree'])
    if verdict == 'REFUSED':
        print_report()
        return exit_code()
    st = check_set(opt['tree'])
    if st:
        fingerprint = st
    if verdict == 'REFUSED':
        print_report()
        return exit_code()
    if opt.get('expectCore'):
        if not HEX64.match(opt['expectCore']):
            fail('UNTRUSTED', 'expect-core', '--expect-core is not a SHA-256: ' + json.dumps(opt['expectCore']))
        elif fingerprint['core'] != opt['expectCore']:
            fail('UNTRUSTED', 'expect-core',
                 'the verifier set hashes to %s, you pinned %s' % (fingerprint['core'], opt['expectCore']))
        else:
            passed('expect-core', fingerprint['core'])
    if opt.get('makeAnchor'):
        try:
            make_anchor(opt['tree'], opt)
        except AnchorError as e:
            fail('REFUSED', 'make-anchor', str(e))
            print_report()
            return exit_code()
        return 0
    m = check_manifest(opt['tree'])
    if not m:
        print_report()
        return exit_code()
    check_release_manifest(opt['tree'], m)
    check_extra(opt['tree'], m, opt.get('allowExtra'))
    s = check_signature(opt['tree'], m)
    if not s:
        print_report()
        return exit_code()
    entries = check_log(opt['tree'], m, s)
    if entries:
        try:
            check_anchor(opt['anchor'], m, s, entries, {
                'core': fingerprint['core'], 'otsTime': opt.get('otsTime'),
                'repo': opt.get('fromRepo'), 'site': opt.get('fromSite')})
        except AnchorError as e:
            fail('UNTRUSTED', 'anchor', str(e))
    if opt.get('crossCheck'):
        cross_check(opt)
    print_report()
    return exit_code()


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # one line and a verdict, never a stack frame
        print('FAIL [REFUSED] unexpected — ' + str(e).split('\n')[0])
        print('VERDICT REFUSED')
        sys.exit(3)
