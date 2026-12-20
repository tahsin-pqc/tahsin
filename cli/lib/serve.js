// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// serve.js - a loopback page for the deep web scan, for people who would rather not type a long command.
//
// One command starts an HTTP server bound to 127.0.0.1 only, prints the URL, and the visitor opens it in
// their own browser. The page asks for the domain, the declaration that it is theirs, and the consenting
// person, then runs exactly the scan `pqcheck web` runs, with the same engine and the same gate: nothing
// is scanned until the declaration and the consent are in the form. The result is rendered by the same
// report renderer the CLI uses, and the signed report is offered as a download.
//
// Nothing leaves the machine: the server listens on the loopback interface, the page loads no scripts and
// no external resource, and the token in the URL keeps another local process from driving it.
const http = require('http');
const crypto = require('crypto');
const S = require('./scope'), R = require('./report'), RN = require('./render'), CH = require('./chain');
const W = require('./web');

const MAX_BODY = 8192;
const LANGS = ['ar', 'en'];

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// The page carries its own styles and no scripts; the CSP below is what makes that true in the browser too.
const CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'";
const CSS = `:root{color-scheme:dark}body{margin:0;background:#0d1220;color:#e8edf7;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:760px;margin:0 auto;padding:28px 18px 60px}h1{font-size:1.4rem;margin:0 0 6px}h2{font-size:1.05rem;margin:26px 0 8px}
p,li{color:#c9d3e4}label{display:block;margin:14px 0 4px;font-weight:600}input[type=text],input[type=email],input[type=number],textarea{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #2b3550;background:#131a2b;color:#e8edf7}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1 1 220px}button{margin-top:18px;padding:12px 18px;border:0;border-radius:10px;background:#ff9a5a;color:#20160d;font-weight:700;font-size:1rem;cursor:pointer}
.note{background:#131a2b;border:1px solid #2b3550;border-radius:10px;padding:12px 14px;margin:16px 0}.muted{color:#93a0b8;font-size:.92rem}
.err{border-color:#7a2b2b;background:#2a1414}.ok{border-color:#2b5d3a;background:#12251a}code{background:#131a2b;padding:1px 5px;border-radius:5px}
a{color:#ffb37a}`;

function shell(lang, inner) {
  const ar = lang === 'ar';
  return `<!doctype html><html lang="${ar ? 'ar' : 'en'}" dir="${ar ? 'rtl' : 'ltr'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${CSP}">
<title>${ar ? 'فحص عميق للنطاق · تحصين' : 'Deep domain scan · Tahsin'}</title><style>${CSS}</style></head>
<body><main>${inner}</main></body></html>`;
}

function formPage(lang, token, prefill) {
  const ar = lang === 'ar';
  const v = prefill || {};
  const other = ar ? 'en' : 'ar';
  const inner = `
<h1>${ar ? 'فحص عميق للنطاق، من جهازك' : 'A deep domain scan, from your own machine'}</h1>
<p class="muted">${ar
    ? 'هذه الصفحة يعرضها برنامج pqcheck من جهازك على 127.0.0.1 فقط. لا شيء يُرسل إلى أي خادم لنا: لا يوجد لنا خادم.'
    : 'This page is served by pqcheck on your own machine, on 127.0.0.1 only. Nothing is sent to any server of ours: we run none.'}</p>
<p class="muted"><a href="/${esc(token)}/?lang=${other}">${ar ? 'English' : 'العربية'}</a></p>
<div class="note"><b>${ar ? 'ما يفعله الفحص' : 'What the scan does'}</b><p>${ar
    ? 'يزحف على موقعك بصفحات قليلة، ويقرأ ما يصل إليه أي زائر: الكوكيز، وسياسة أمان المحتوى، وملفات مكشوفة، وسجلات البريد (SPF وDMARC وMX وCAA). يفتح اتصالًا حقيقيًا بالنطاق الذي تكتبه، من جهازك.'
    : 'It crawls a few pages of your site and reads what any visitor receives: cookies, Content Security Policy, exposed files, and the mail records (SPF, DMARC, MX, CAA). It opens a real connection to the domain you type, from your machine.'}</p></div>
<form method="post" action="/${esc(token)}/scan">
<input type="hidden" name="lang" value="${esc(lang)}">
<label for="domain">${ar ? 'النطاق الذي تملكه' : 'The domain you own'}</label>
<input id="domain" name="domain" type="text" required placeholder="example.com" value="${esc(v.domain)}" dir="ltr">
<label for="person">${ar ? 'اسم الشخص الذي يوافق' : 'Name of the person who consents'}</label>
<input id="person" name="person" type="text" required value="${esc(v.person)}">
<label for="email">${ar ? 'بريده الإلكتروني' : 'Their email address'}</label>
<input id="email" name="email" type="email" required value="${esc(v.email)}" dir="ltr">
<label>${ar ? 'نوع التصريح' : 'The kind of declaration'}</label>
<div class="row"><label style="font-weight:400"><input type="radio" name="kind" value="owner" ${v.kind === 'observer' ? '' : 'checked'}> ${ar ? 'أنا مالك النطاق' : 'I own the domain'}</label>
<label style="font-weight:400"><input type="radio" name="kind" value="observer" ${v.kind === 'observer' ? 'checked' : ''}> ${ar ? 'مراقب خارجي: أفحص ما يراه أي زائر' : 'External observer: I check what any visitor can see'}</label></div>
<p class="muted">${ar ? 'هذه الصفحة لا تفحص المنافذ في الحالتين: تزحف وتصافح فقط. الفرق أن التقرير يسجّل أي تصريح اخترت.' : 'This page scans no ports in either case: it crawls and makes the handshake, nothing more. The difference is which declaration the report records.'}</p>
<label for="note">${ar ? 'ملاحظة (اختياري)' : 'Note (optional)'}</label>
<input id="note" name="note" type="text" value="${esc(v.note)}">
<div class="row"><div><label for="maxpages">${ar ? 'أقصى عدد صفحات' : 'Max pages'}</label><input id="maxpages" name="maxpages" type="number" min="1" max="200" value="${esc(v.maxpages || 50)}"></div>
<div><label for="delay">${ar ? 'مهلة بين الطلبات (مللي ثانية)' : 'Delay between requests (ms)'}</label><input id="delay" name="delay" type="number" min="0" max="5000" value="${esc(v.delay || 500)}"></div></div>
<label><input type="checkbox" name="declare" value="on" ${v.declare ? 'checked' : ''}> ${ar
    ? 'أُقرّ بأن هذا النطاق لي، وأن لي حق فحصه.'
    : 'I state that this domain is mine, and that I may assess it.'}</label>
<button type="submit">${ar ? 'ابدأ الفحص' : 'Start the scan'}</button>
</form>
<p class="muted">${ar
    ? 'التصريح والموافقة يُسجّلان في التقرير، ولا يتحقق البرنامج منهما. الفحص قد يستغرق دقيقة. لا تُغلق هذه الصفحة حتى تظهر النتيجة.'
    : 'The declaration and the consent are recorded in the report; the tool does not verify them. The scan can take a minute. Keep this page open until the result appears.'}</p>
<p class="muted">${ar ? 'نفس الفحص من الطرفية: ' : 'The same scan from a terminal: '}<code dir="ltr">pqcheck web ${esc(v.domain || 'example.com')}</code></p>`;
  return shell(lang, inner);
}

function errorPage(lang, message, prefill) {
  const ar = lang === 'ar';
  const inner = `<h1>${ar ? 'لم يبدأ الفحص' : 'The scan did not start'}</h1>
<div class="note err"><p>${esc(message)}</p></div>
<p><a href="/${esc(prefill && prefill.token)}/">${ar ? 'رجوع إلى النموذج' : 'Back to the form'}</a></p>`;
  return shell(lang, inner);
}

// After a scan, the report page is the CLI's own renderer, unchanged; this bar is the only thing this page adds:
// the download of the signed JSON, and the way back to the form for a second domain.
function resultBar(lang, token) {
  const ar = lang === 'ar';
  return `<div dir="${ar ? 'rtl' : 'ltr'}" style="max-width:900px;margin:16px auto 0;padding:12px 16px;border:1px solid #2b5d3a;background:#12251a;border-radius:10px;color:#d8e6dc;font:15px/1.55 system-ui,-apple-system,'Segoe UI',sans-serif">
<b>${ar ? 'التقرير موقّع.' : 'The report is signed.'}</b> ${ar
    ? 'نزّل الملف الموقّع (JSON) واحتفظ به: هو ما يمكنك التحقق منه لاحقًا، والتوقيع بمفتاح على هذا الجهاز.'
    : 'Download the signed JSON and keep it: that is the file you can verify later, signed with the key on this machine.'}
<a href="/${esc(token)}/report" download style="color:#8fe0a8;font-weight:700">${ar ? 'تنزيل التقرير الموقّع' : 'Download the signed report'}</a>
· <a href="/${esc(token)}/${ar ? '?lang=ar' : ''}" style="color:#8fe0a8">${ar ? 'فحص نطاق آخر' : 'Scan another domain'}</a></div>`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('body too large')); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// One scan at a time: the tool is single-user by design, and a second scan would fight the first for the
// signing key file and the network.
let busy = false;

async function runScan(fields, opts) {
  const lang = LANGS.includes(fields.lang) ? fields.lang : 'en';
  const domain = String(fields.domain || '').trim().toLowerCase();
  if (!domain) throw new Error(lang === 'ar' ? 'اكتب النطاق أولًا.' : 'Type the domain first.');
  if (fields.declare !== 'on') throw new Error(lang === 'ar' ? 'لا فحص بلا تصريح: علّم خانة الإقرار.' : 'No scan without the declaration: tick the box.');
  let entry; try { entry = S.parseEntry(domain); } catch (e) { throw new Error((lang === 'ar' ? 'نطاق غير صالح: ' : 'Not a usable domain: ') + e.message); }
  if (entry.type !== 'domain' && entry.type !== 'host') throw new Error(lang === 'ar' ? 'هذه الصفحة تفحص نطاقًا أو مضيفًا، لا شبكة.' : 'This page scans a domain or a host, not a network.');
  const kind = fields.kind === 'observer' ? 'observer' : 'owner';
  const consent = S.makeConsent(entry.value, fields.person, fields.email, fields.note, null, kind);
  const decl = S.declaration([entry], 'serve', true);
  decl.consent = [consent];
  decl.statement = S.consentStatement([consent]);
  decl.rows = S.scopeRows(decl);
  const host0 = entry.value;
  // The form always scans the default https port; the tests point this at a local server.
  const origin = (opts && opts.origin) || 'https://' + host0;
  // A number field that cannot be read is refused by name, never turned into NaN. A NaN page cap is a cap
  // no comparison ever reaches, so the crawl runs unbounded; a NaN delay is 0 ms, so the requests are not
  // spaced; and both go into the signed report as null, so the report cannot say what limits the run had.
  const count = (v, lo, hi, en, ar) => {
    const s = String(v == null ? '' : v).trim();
    if (s === '') return null;
    if (!/^\d+$/.test(s)) throw new Error(lang === 'ar' ? ar + ' يجب أن يكون رقمًا صحيحًا.' : en + ' must be a whole number.');
    return Math.min(hi, Math.max(lo, Number(s)));
  };
  const maxPages = count(fields.maxpages, 1, 200, 'Max pages', 'أقصى عدد صفحات') || 50;
  const delayMs = count(fields.delay, 0, 5000, 'Delay between requests', 'المهلة بين الطلبات');
  const delay = delayMs == null ? 500 : delayMs;
  const webRes = await W.scan(origin, { maxPages, delayMs: delay, ignoreRobots: false, paths: true, timeout: 6000, ca: opts && opts.ca, ports: null });
  webRes.not_covered = W.NOT_COVERED;
  webRes.dns_checks.concat(webRes.port_checks).forEach(c => { c.where = host0; });
  const chkRes = [...webRes.dns_checks, ...webRes.port_checks];
  const rep = R.buildReport([], { scope: decl, by: 'serve', org: null, command: 'web ' + host0, previous: null, missing: [], pq: null, web: webRes, checks: chkRes, assessment: null });
  const k = R.loadKey(null, true);
  const doc = await R.sign(rep, k.key);
  const ver = await R.verify(doc, {});
  const fp = CH.fingerprint(rep);
  return { lang, doc, ver, fp, html: RN.html(doc, ver, fp), created: !!k.created };
}

function start(opts) {
  opts = opts || {};
  const token = opts.token || crypto.randomBytes(16).toString('hex');
  const host = '127.0.0.1';
  const port = opts.port == null ? 0 : +opts.port;
  // --lang: the language the page opens in. A ?lang= in the URL still wins, so the page's own switch keeps
  // working, and the form carries the language forward in its hidden field, the same way the query does.
  const initial = LANGS.includes(opts.lang) ? opts.lang : 'en';
  let last = null; // the signed report of the most recent scan, offered as a download
  const server = http.createServer(async (req, res) => {
    const send = (code, type, body, extra) => {
      res.writeHead(code, Object.assign({ 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' }, extra || {}));
      res.end(body);
    };
    const url = new URL(req.url, 'http://' + host + ':' + (server.address() ? server.address().port : port));
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts[0] !== token) return send(404, 'text/plain; charset=utf-8', 'not here');
    const lang = LANGS.includes(url.searchParams.get('lang')) ? url.searchParams.get('lang') : initial;
    if (req.method === 'GET' && parts.length === 1) return send(200, 'text/html; charset=utf-8', formPage(lang, token));
    if (req.method === 'GET' && parts[1] === 'report' && last) {
      return send(200, 'application/json; charset=utf-8', JSON.stringify(last.doc, null, 2) + '\n',
        { 'content-disposition': 'attachment; filename="' + last.name + '"' });
    }
    if (req.method === 'POST' && parts[1] === 'scan') {
      let fields;
      try { fields = Object.fromEntries(new URLSearchParams(await readBody(req))); } catch (e) { return send(413, 'text/plain; charset=utf-8', 'too large'); }
      const flang = LANGS.includes(fields.lang) ? fields.lang : initial;
      if (busy) return send(429, 'text/html; charset=utf-8', errorPage(flang, flang === 'ar' ? 'فحص آخر يعمل الآن. انتظر انتهاءه.' : 'Another scan is running. Wait for it to finish.', { token }));
      busy = true;
      try {
        const out = await runScan(fields);
        last = { doc: out.doc, name: 'pqcheck-report-' + out.doc.report.generated_at.slice(0, 10) + '.json' };
        return send(200, 'text/html; charset=utf-8', out.html.replace('<body>', '<body>' + resultBar(out.lang, token)));
      } catch (e) {
        return send(400, 'text/html; charset=utf-8', errorPage(flang, e.message, { token }));
      } finally { busy = false; }
    }
    return send(404, 'text/plain; charset=utf-8', 'not here');
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const p = server.address().port;
      resolve({ url: 'http://' + host + ':' + p + '/' + token + '/' + (opts.lang ? '?lang=' + initial : ''), port: p, token, server, close: () => new Promise(r => server.close(r)) });
    });
  });
}

module.exports = { start, formPage, runScan, resultBar, CSP };
