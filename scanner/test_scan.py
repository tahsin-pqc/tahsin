# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
import os, subprocess, tempfile, unittest, sys
sys.path.insert(0, os.path.dirname(__file__))
import tahsin_scan as S

class T(unittest.TestCase):
    def test_nginx_conf(self):
        f = S.scan_text('ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA;\n', 'n.conf')
        names = {n for n, _ in f}
        self.assertIn('TLSv1', names); self.assertTrue(any(n.startswith('ECDHE-RSA') for n in names))
    def test_java_getinstance(self):
        names = {n for n, _ in S.scan_text('MessageDigest.getInstance("MD5");\nCipher.getInstance("DES/CBC/PKCS5Padding");', 'A.java')}
        self.assertIn('MD5', names); self.assertIn('DES/CBC/PKCS5Padding', names)
    def test_ssh_and_private_key(self):
        f = S.scan_text('ssh-rsa AAAA\n-----BEGIN RSA PRIVATE KEY-----\n', 'k')
        self.assertTrue(any(n == 'ssh-rsa' for n, _ in f)); self.assertTrue(any('private key' in n for n, _ in f))
    def test_certificate_der(self):
        d = tempfile.mkdtemp()
        for name, args in (('rsa', ['-newkey', 'rsa:2048']), ('ec', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'])):
            c = subprocess.run(['openssl', 'req', '-x509', '-nodes', '-days', '2', '-subj', '/CN=t'] + args + ['-keyout', d + '/k.pem', '-out', d + '/%s.pem' % name], capture_output=True)
            if c.returncode: self.skipTest('openssl not available')
        r = {n for n, _ in S.scan_path(d + '/rsa.pem')}; e = {n for n, _ in S.scan_path(d + '/ec.pem')}
        self.assertIn('RSA-2048 public key', r); self.assertIn('sha256WithRSAEncryption', r)
        self.assertIn('prime256v1 public key', e); self.assertIn('ecdsa-with-SHA256', e)
    def test_unreadable_cert_is_reported_not_crashing(self):
        f = S.scan_text('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----', 'x')
        self.assertEqual(f[0][0], 'unreadable certificate')
    def test_cli_roundtrip(self):
        d = tempfile.mkdtemp(); open(d + '/a.conf', 'w').write('MinProtocol = SSLv3\n')
        self.assertEqual(S.main([d, '-o', d + '/out.txt']), 0); self.assertIn('SSLv3', open(d + '/out.txt').read())

    def test_missing_path_is_an_error_not_an_empty_success(self):
        d = tempfile.mkdtemp()
        with open(os.devnull, 'w') as null:
            err = sys.stderr; sys.stderr = null
            try: code = S.main([d + '/no-such-file.conf'])
            finally: sys.stderr = err
        self.assertEqual(code, 2)
    def test_skipped_files_are_counted_and_named(self):
        d = tempfile.mkdtemp()
        with open(d + '/a.conf', 'w') as fh: fh.write('RSA-2048\n')
        with open(d + '/pic.png', 'w') as fh: fh.write('not text')
        with open(d + '/big.conf', 'w') as fh: fh.write('A' * (2_000_001))
        stats = S.new_stats()
        found = S.scan_path(d, stats=stats)
        self.assertEqual({n for n, _ in found}, {'RSA-2048'})
        self.assertEqual(stats['files'], 3); self.assertEqual(stats['read'], 1)
        self.assertEqual(stats['skipped_ext'], 1); self.assertEqual(stats['skipped_size'], 1)
        with open(os.devnull, 'w') as null:
            err = sys.stderr; sys.stderr = null
            try: code = S.main([d])
            finally: sys.stderr = err
        self.assertEqual(code, 0)
    def test_unwritable_output_is_an_error(self):
        d = tempfile.mkdtemp()
        with open(d + '/a.conf', 'w') as fh: fh.write('RSA-2048\n')
        with open(os.devnull, 'w') as null:
            err = sys.stderr; sys.stderr = null
            try: code = S.main([d + '/a.conf', '-o', d + '/missing-dir/out.txt'])
            finally: sys.stderr = err
        self.assertEqual(code, 2)

if __name__ == '__main__': unittest.main()
