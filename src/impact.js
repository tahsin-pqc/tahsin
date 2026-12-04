// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// "If this falls": what an adversary actually gains from one asset, in plain words.
// Derived only from the primitive, its usage role and its status. Nothing is invented:
// every line states a mechanism that follows from what the asset is, and the module says
// plainly when it has nothing to claim.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const GAIN = {
    decrypt: ['فك ما سُجّل من حركة المرور', 'recorded traffic decrypted'],
    forge: ['تزوير توقيعات تُقبل على أنها صحيحة', 'signatures forged and accepted as genuine'],
    auth: ['تزوير رسالة يقبلها رمز المصادقة (MAC)، لا توقيعًا', 'a message faked past the authentication code (a MAC), not a signature'],
    impersonate: ['انتحال مضيف أو خدمة بشهادة مزوّرة', 'a host or service impersonated with a forged certificate'],
    recover: ['استعادة المفتاح الخاص نفسه من المفتاح العام', 'the private key itself recovered from the public key'],
    break_now: ['كسر الحماية اليوم بأدوات متاحة، بلا حاجة إلى حاسوب كمّي', 'protection broken today with available tools, no quantum computer needed'],
    downgrade: ['إجبار الاتصال على إصدار أو شيفرة أضعف', 'a connection forced down to a weaker version or cipher'],
    nothing: ['لا مكسب معروف من هذا الأصل اليوم', 'no known gain from this asset today']
  };
  const pick = (k, lang) => GAIN[k][lang === 'ar' ? 0 : 1];

  // asset text lowercased, plus the item's role, status, class and type
  function of(it) {
    const t = String(it.text || '').toLowerCase();
    const role = it.role || 'unknown', st = it.status, type = it.type || '';
    const isCert = type === 'certificate' || /cert/.test(t);
    const isKey = type === 'key' || /key/.test(type);
    const rsaSmall = /rsa/.test(t) && /(512|1024|1023|768)/.test(t);
    const weakNow = st === 'weak';
    const quantum = st === 'vulnerable';
    const lines = [];
    const add = (k, why) => lines.push({ gain: k, ar: pick(k, 'ar'), en: pick(k, 'en'), why });
    if (weakNow) {
      if (/hmac[-_ ]?md-?5/.test(t)) add('auth', 'HMAC-MD5 is a MAC. The MD5 collision attacks do not break it (RFC 6151), so this is not a forged signature: what is deprecated is the hash underneath, and replacing it is not urgent.');
      else if (/md5/.test(t)) add('forge', 'MD5 collisions allow two different inputs with the same digest, so a signature or certificate over one can be replayed over the other.');
      else if (/(3des|tdea|triple-?des|des-?ede|cbc3)/.test(t)) add('decrypt', '3DES has a 64-bit block: the Sweet32 birthday attack breaks long-lived sessions, and it is deprecated (NIST SP 800-131A Rev.2).');
      else if (/(rc4|des|rc2|blowfish)/.test(t)) add('decrypt', 'A broken or deprecated cipher: traffic captured today can be decrypted with ordinary tools.');
      else if (/(sha-?1|sha1)/.test(t) && role === 'sig') add('forge', 'SHA-1 collisions are practical, so a signature over one document can be moved to another.');
      else if (/(ssl|tlsv1\.0|tlsv1\.1|tlsv1$)/.test(t)) add('downgrade', 'An old protocol version that can be forced or attacked with known techniques.');
      else add('break_now', 'Rated broken or deprecated by the classifier for this use.');
      if (rsaSmall) add('recover', 'A 1024-bit or smaller RSA key can be factored with resources available today, so the private key itself is recoverable.');
      if (isCert) add('impersonate', 'A certificate that can no longer be trusted to bind a name to a key.');
    } else if (quantum) {
      if (rsaSmall || (isKey && /rsa/.test(t))) add('recover', 'Shor\'s algorithm recovers the private key from the public key once a large enough quantum computer exists.');
      if (role === 'sig' || isCert) {
        add('forge', 'A signature scheme broken by a quantum computer: signatures can be forged for as long as the key is trusted.');
        if (isCert) add('impersonate', 'With a forged signature, a certificate can be issued for a name the attacker does not own.');
      }
      if (role === 'conf' || role === 'unknown') add('decrypt', 'Key establishment broken by a quantum computer: traffic recorded today can be decrypted later.');
    } else if (st === 'pqc' || st === 'hybrid') {
      add('nothing', 'Already post-quantum or hybrid for this use.');
    } else if (st === 'ok') {
      add('nothing', 'No quantum break known for this primitive at this size.');
    } else {
      add('nothing', 'Not enough is known about this asset to state a gain, and none is claimed.');
    }
    const ar = lines.map(l => l.ar), en = lines.map(l => l.en);
    return { keys: lines.map(l => l.gain), ar: ar.length ? ar : [GAIN.nothing[0]], en: en.length ? en : [GAIN.nothing[1]], lines };
  }
  M.impact = { of, GAIN };
})(typeof window !== 'undefined' ? window : globalThis);
