// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Reads the client transcript produced by `openssl s_client -msg`. The group is
// taken from the ServerHello key_share extension bytes, not from a summary line,
// so the recorded evidence is the wire value the server actually chose.
'use strict';

const GROUP_NAMES = {
  0x0017: 'secp256r1',
  0x0018: 'secp384r1',
  0x0019: 'secp521r1',
  0x001d: 'X25519',
  0x001e: 'X448',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x0102: 'ffdhe4096',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024'
};

function hexDumpAfter(text, marker) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex(l => marker.test(l));
  if (start < 0) return null;
  const bytes = [];
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*$/.test(line)) {
      if (bytes.length) break;
      continue;
    }
    const m = /^\s+((?:[0-9a-fA-F]{2}\s+)*[0-9a-fA-F]{2})\s*$/.exec(line);
    if (!m) break;
    for (const hex of m[1].trim().split(/\s+/)) bytes.push(parseInt(hex, 16));
  }
  return bytes.length ? Buffer.from(bytes) : null;
}

// ServerHello: type(1) length(3) version(2) random(32) sid_len(1) sid cipher(2)
// compression(1) extensions_len(2) extensions(type(2) len(2) data).
function parseServerHello(buf) {
  if (!buf || buf.length < 40) return null;
  if (buf[0] !== 2) return null;
  let o = 4;
  const version = buf.readUInt16BE(o);
  o += 2 + 32;
  const sidLen = buf[o];
  o += 1 + sidLen;
  if (o + 3 > buf.length) return null;
  const cipher = buf.readUInt16BE(o);
  o += 2 + 1;
  if (o + 2 > buf.length) return { version, cipher, group: null, group_id: null };
  const extLen = buf.readUInt16BE(o);
  o += 2;
  const end = Math.min(buf.length, o + extLen);
  let group = null;
  while (o + 4 <= end) {
    const type = buf.readUInt16BE(o);
    const len = buf.readUInt16BE(o + 2);
    o += 4;
    if (type === 0x0033 && len >= 2 && o + 2 <= end) group = buf.readUInt16BE(o);
    o += len;
  }
  return { version, cipher, group, group_id: group === null ? null : '0x' + group.toString(16).padStart(4, '0') };
}

function parseClientOutput(text) {
  const hello = parseServerHello(hexDumpAfter(text, /<<<.*ServerHello/));
  const pick = re => {
    const m = re.exec(text);
    return m ? m[1].trim() : null;
  };
  // s_client prints a session block even when the handshake failed, with the
  // attempted version and "Verification: OK" for a certificate it never checked.
  // Only report those fields when a connection was actually established.
  const established = !/Cipher is \(NONE\)/.test(text) && /New, TLSv[\d.]+, Cipher is/.test(text);
  const protocol = established ? (pick(/^Protocol(?: version)?\s*:\s*(TLSv[\d.]+)/m) || pick(/^New,\s*(TLSv[\d.]+)/m)) : null;
  const cipher = established ? (pick(/Cipher is\s+([\w-]+)/) || pick(/Ciphersuite:\s*([\w-]+)/)) : null;
  const verification = established ? pick(/Verification:\s*(\w+)/) : null;
  const alertMatch = /SSL alert number (\d+)/.exec(text);
  const peerSignature = pick(/Peer signature type:\s*([\w-]+)/);
  const summaryGroup = pick(/Negotiated TLS1\.3 group:\s*([\w-]+)/) || pick(/Peer Temp Key:\s*([\w-]+)/);
  const named = summaryGroup && summaryGroup !== '<NULL>' ? summaryGroup : null;
  const group = hello && hello.group !== null ? (GROUP_NAMES[hello.group] || hello.group_id) : named;
  const decisive = [...new Set(text.split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => /^(Protocol( version)?\s*:|Ciphersuite:|Negotiated TLS1\.3 group:|Peer Temp Key:|Verification:|New, TLSv|SSL alert number)/.test(l)))].slice(0, 6);
  return {
    established,
    protocol,
    cipher,
    verification,
    group,
    group_id: hello ? hello.group_id : null,
    alert: alertMatch ? Number(alertMatch[1]) : null,
    peer_signature_type: peerSignature,
    observed_lines: decisive
  };
}

module.exports = { parseClientOutput, parseServerHello, GROUP_NAMES };
