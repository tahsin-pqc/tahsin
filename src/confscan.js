// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// TLS and SSH configuration analyzers (roadmap phase 1.1 and 1.3).
// Input: pasted or uploaded config text (nginx, Apache, OpenSSL cnf, sshd_config, authorized_keys).
// Output: parser-style item lists. Public keys are read for type and bit length only; private
// material is never touched (secret patterns are refused upstream in parsers.SECRET).
(function (root) {
  const M = root.PQCM = root.PQCM || {};

  // ---------- TLS server config ----------
  const TLS_DIR = /^\s*(ssl_protocols|ssl_ciphers|ssl_certificate|ssl_ecdh_curve|ssl_prefer_server_ciphers|ssl_session|SSLProtocol|SSLCipherSuite|SSLHonorCipherOrder|SSLOpenSSLConfCmd|MinProtocol|MaxProtocol|CipherString|Ciphersuites|(?:smtpd|smtp|lmtp)_tls_(?:mandatory_)?protocols)\b/im;
  const WEB_CONF = /^\s*(worker_processes|events\s*\{|http\s*\{|server\s*\{|<VirtualHost\b|LoadModule\s+ssl_module|(?:frontend|backend|listen)[ \t]+\S+[ \t]*$|ssl-default-(?:bind|server)-(?:ciphers|ciphersuites|options|curves)\b|ssl-(?:min|max)-ver\b)/im; // a web server config with no live TLS line is still a config, not a text list
  const isTlsConfig = text => TLS_DIR.test(text) || WEB_CONF.test(text);

  function protoOf(tok) {
    const neg = /^-/.test(tok); const name = tok.replace(/^[+-]/, '');
    let v = null;
    if (/^(TLSv1|TLSv1\.0|TLS1)$/i.test(name)) v = 'TLSv1.0';
    else if (/^TLSv1\.1$/i.test(name)) v = 'TLSv1.1';
    else if (/^TLSv1\.2$/i.test(name)) v = 'TLSv1.2';
    else if (/^TLSv1\.3$/i.test(name)) v = 'TLSv1.3';
    else if (/^SSLv3$/i.test(name)) v = 'SSLv3';
    else if (/^SSLv2$/i.test(name)) v = 'SSLv2';
    return v ? { v, neg } : null;
  }

  // Returns { items, warnings } for a TLS config text.
  function scanTlsConfig(text) {
    const items = [], warnings = [];
    const protos = new Set(); let sawProto = false, sawTls13 = false, sawExpr = false;
    const handle = line => {
      // HAProxy: rewrite its directives into the equivalent canonical forms handled below
      const pf = /^(?:smtpd|smtp|lmtp)_tls_(?:mandatory_)?protocols\s*=\s*(.*)$/i.exec(line); // Postfix: "!SSLv2, !SSLv3, >=TLSv1.2"
      if (pf) { line = 'ssl_protocols ' + pf[1].split(/[\s,:]+/).filter(Boolean).map(x => x.replace(/^!/, '-').replace(/^>=/, '')).join(' ') + ';'; }
      let hp = /^ssl-default-(?:bind|server)-(?:ciphers|ciphersuites)\s+(\S+)/i.exec(line); if (hp) line = 'CipherString ' + hp[1];
      hp = /^ssl-(?:min|max)-ver\s+(\S+)/i.exec(line); if (hp) line = 'MinProtocol ' + hp[1];
      hp = /^ssl-default-(?:bind|server)-curves\s+(\S+)/i.exec(line); if (hp) line = 'ssl_ecdh_curve ' + hp[1].replace(/,/g, ':') + ';';
      if (/^(bind|server|default-server|ssl-default-(?:bind|server)-options)\b/i.test(line)) {
        const tk = line.split(/\s+/);
        tk.forEach((t, i) => {
          if (/^ssl-(?:min|max)-ver$/i.test(t) && tk[i + 1]) handle('MinProtocol ' + tk[i + 1]);
          else if (/^ciphers(?:uites)?$/i.test(t) && tk[i + 1]) handle('CipherString ' + tk[i + 1]);
          else if (/^curves$/i.test(t) && tk[i + 1]) handle('ssl_ecdh_curve ' + tk[i + 1].replace(/,/g, ':') + ';');
          else { const fm = /^force-(sslv3|tlsv1[0-3])$/i.exec(t); if (fm) handle('MinProtocol ' + ({ sslv3: 'SSLv3', tlsv10: 'TLSv1.0', tlsv11: 'TLSv1.1', tlsv12: 'TLSv1.2', tlsv13: 'TLSv1.3' })[fm[1].toLowerCase()]); }
        });
        return;
      }
      let m = /^(?:ssl_protocols|SSLProtocol)\s+(.+?);?$/i.exec(line);
      if (m) {
        m[1].split(/\s+/).forEach(tok => {
          if (/^all$/i.test(tok)) { sawProto = true; sawTls13 = true; return; } // "all" means whatever the library supports: no honest TLS 1.3 notice either way
          const p = protoOf(tok); if (!p) return;
          sawProto = true;
          if (p.neg) return; // Apache "-TLSv1" disables; only enabled versions are findings
          protos.add(p.v); if (p.v === 'TLSv1.3') sawTls13 = true;
        });
        return;
      }
      m = /^(?:MinProtocol|MaxProtocol)\s*=?\s*(\S+)/i.exec(line);
      if (m) { const p = protoOf(m[1].replace(/^TLSv/, 'TLSv')); if (p) { sawProto = true; protos.add(p.v); if (p.v === 'TLSv1.3') sawTls13 = true; } return; }
      m = /^(?:ssl_ciphers|SSLCipherSuite|CipherString|Ciphersuites)\s*=?\s*["']?([^;"']+)["']?/i.exec(line);
      if (m) {
        m[1].split(':').forEach(e => {
          e = e.trim(); if (!e) return;
          if (/^(TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|ADH|AECDH)-[A-Z0-9-]+|(?:AES|CAMELLIA|ARIA|SEED)\d{3}(?:-GCM)?-SHA\d*|DES-CBC3-SHA|RC4-SHA|RC4-MD5|CHACHA20-POLY1305(?:-SHA\d*)?|ECDHE-(?:RSA|ECDSA)-CHACHA20-POLY1305)$/i.test(e)) items.push({ text: e.toUpperCase(), type: 'cipher suite', where: 'TLS config cipher list' });
          else sawExpr = true; // OpenSSL expressions (HIGH, !aNULL, @STRENGTH...) are not expanded here
        });
        return;
      }
      m = /^(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+Curves)\s+([^;]+?);?$/i.exec(line);
      if (m) {
        m[1].split(/[:\s]+/).forEach(g => { if (/^[A-Za-z0-9-]{3,30}$/.test(g)) items.push({ text: g, type: 'algorithm', where: 'TLS config curves' }); });
      }
    };
    String(text).split(/\r?\n/).forEach(raw => { const line = raw.replace(/#.*$/, '').trim(); if (line) handle(line); });
    protos.forEach(v => items.push({ text: v, type: 'protocol', where: 'TLS config' }));
    if (sawProto && !sawTls13) warnings.push('tls13-missing');
    if (sawExpr) warnings.push('tls-expr-not-expanded');
    return { items, warnings };
  }

  // ---------- SSH server config + public keys ----------
  const SSH_DIR = /^\s*(HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|KexAlgorithms|Ciphers|MACs|CASignatureAlgorithms|HostKey|AuthorizedKeysFile|PermitRootLogin|PasswordAuthentication)\b/im;
  const SSH_HEADER = /^#.*\b(ssh_config|sshd_config)\b/m;
  const isSshConfig = text => SSH_DIR.test(text) || SSH_HEADER.test(text) || /^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-|sk-)/m.test(text);
  const SSH_LIST_DIRS = ['HostKeyAlgorithms', 'PubkeyAcceptedAlgorithms', 'PubkeyAcceptedKeyTypes', 'KexAlgorithms', 'Ciphers', 'MACs', 'CASignatureAlgorithms'];
  const KEYTYPE = /^(sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-ed25519|ssh-dss|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+([A-Za-z0-9+/=]{20,})/;

  // Bit length of an ssh-rsa public key blob (base64 of: string "ssh-rsa", mpint e, mpint n). 0 on failure.
  function rsaBlobBits(b64) {
    let bin; try { bin = atob(b64); } catch (e) { return 0; }
    const u32 = o => (bin.charCodeAt(o) << 24 | bin.charCodeAt(o + 1) << 16 | bin.charCodeAt(o + 2) << 8 | bin.charCodeAt(o + 3)) >>> 0;
    let o = 0; const take = () => { const l = u32(o); o += 4; const s = bin.slice(o, o + l); o += l; return s; };
    try {
      const kind = take(); if (kind !== 'ssh-rsa') return 0;
      take(); // e
      let n = take();
      while (n.length && n.charCodeAt(0) === 0) n = n.slice(1);
      if (!n.length) return 0;
      const lead = n.charCodeAt(0);
      return (n.length - 1) * 8 + (32 - Math.clz32(lead)); // full bytes + bit length of the first byte
    } catch (e) { return 0; }
  }

  // Returns { items, warnings } for sshd_config / ssh_config / authorized_keys / known_hosts text.
  function scanSsh(text) {
    const items = [], warnings = []; const keyCounts = new Map(); let relative = false;
    const DIR_RE = new RegExp('^(' + SSH_LIST_DIRS.join('|') + ')\\s+(\\S+)', 'i');
    String(text).split(/\r?\n/).forEach(raw => {
      const hash = raw.indexOf('#');
      const line = (hash >= 0 ? raw.slice(0, hash) : raw).trim(); if (!line) return;
      const dm = DIR_RE.exec(line);
      if (dm) {
        const dir = dm[1]; let list = dm[2];
        if (/^[+-^]/.test(list)) { relative = true; list = list.replace(/^[+-^]/, ''); }
        list.split(',').forEach(v => { const name = v.trim(); if (/^[A-Za-z0-9@._-]{3,60}$/.test(name)) items.push({ text: name, type: 'algorithm', where: 'sshd_config ' + dir }); });
        return;
      }
      const km = KEYTYPE.exec(line);
      if (km) {
        let name = km[1];
        if (km[1] === 'ssh-rsa') { const bits = rsaBlobBits(km[2]); if (bits) name += ' ' + bits; }
        const label = 'SSH public key ' + name;
        keyCounts.set(label, (keyCounts.get(label) || 0) + 1);
      }
    });
    for (const [label, n] of keyCounts) items.push({ text: label, type: 'key', where: 'SSH keys · ' + n + ' public key(s); only type and size read' });
    if (relative) warnings.push('ssh-relative-list');
    return { items, warnings };
  }

  M.confscan = { isTlsConfig, isSshConfig, scanTlsConfig, scanSsh, rsaBlobBits };
})(typeof window !== 'undefined' ? window : globalThis);
