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

if __name__ == '__main__': unittest.main()
