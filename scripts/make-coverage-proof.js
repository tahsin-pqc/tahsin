// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds coverage-proof.html: the evidence page for the coverage reader.
//
// The page is generated from a real run over the 32 reference documents in
// tests/fixtures/cbom-coverage, so every row on it is a result, not a claim. It prints pass and fail
// as they came out, the attribution the files require, and one line about what the suite does not
// prove. It carries no script: the numbers are in the HTML, so the page cannot disagree with itself.
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
require(path.join(root, 'src/index.js'));
const M = globalThis.PQCM;
const dir = path.join(root, 'tests', 'fixtures', 'cbom-coverage');
const spec = JSON.parse(fs.readFileSync(path.join(dir, 'expected.json'), 'utf8'));
const { navHtml, footerHtml } = require(path.join(root, 'nav.js'));
const integrity = require(path.join(root, 'integrity'));
const esc = M.util.esc;

const endpointOf = f => path.basename(f, '.json');
const rows = [];
for (const file of spec.files) {
  const text = fs.readFileSync(path.join(dir, file), 'utf8');
  const parsed = M.parsers.parseSource(text, { name: file });
  const a = M.analyze.analyze({ sources: [{ label: file, text }] });
  const c = a.coverage;
  const want = id => id === 'kex' ? (spec.expected.kex[endpointOf(file)] || spec.expected.kex.default) : spec.expected[id];
  const statesOk = c.questions.every(q => q.state === want(q.id));
  const pass = !parsed.errors.length && !parsed.warnings.length && c.answered === spec.expected.answeredCount && statesOk && c.fields.total === c.fields.understood && c.verdict === 'partial';
  rows.push({ file, bytes: Buffer.byteLength(text, 'utf8'), sha256: M.coverage.sha256hex(text), answered: c.answered, total: c.total, fields: c.fields, pass, silent: c.silent });
}
const passed = rows.filter(r => r.pass).length, failed = rows.length - passed;
const bodyDigest = M.coverage.sha256hex(JSON.stringify(rows.map(r => [r.file, r.sha256, r.answered, r.fields.total, r.fields.understood, r.pass])));

const rowHtml = rows.map(r => `<tr><td dir="ltr" class="mono">${esc(r.file)}</td><td>${r.answered} / ${r.total}</td><td>${r.fields.total}</td><td>${r.fields.understood}</td><td>${r.fields.unknown.length}</td><td>${r.silent.length}</td><td style="color:${r.pass ? '#2e7d32' : '#b3261e'}"><b>${r.pass ? 'pass' : 'FAIL'}</b></td></tr>`).join('');

const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Osama Mohamed">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'">
<title>تغطية القارئ: الدليل | Coverage proof</title>
<meta name="description" content="ماذا يقرأ قارئ CBOM في هذه الأداة، وماذا لا يقرأ: نتائج حقيقية على ٣٢ مستندًا مرجعيًا منشورًا، مع بصمة كل ملف.">
${integrity.cssLink()}${integrity.designLink({ components: false })}</head><body data-lang="ar">
${navHtml('coverage-proof.html', false)}
<main class="wrap" id="main">
<h1><span class="ar">تغطية القارئ: الدليل</span><span class="en">Coverage: the evidence</span></h1>
<p class="lead"><span class="ar">هذه الصفحة نتيجة تشغيل حقيقي على ٣٢ مستندًا مرجعيًا منشورًا، لا وصفًا لما يُفترض أن تفعله الأداة. لكل ملف: كم سؤالًا أجاب، وكم حقلًا فيه، وكم حقلًا فهمه القارئ، وكم سؤالًا بقي صامتًا، وهل اجتاز الفحص.</span><span class="en">This page is the output of a real run over 32 published reference documents, not a description of what the tool is supposed to do. Per file: how many questions it answers, how many fields it carries, how many of those fields the reader understood, how many questions stayed silent, and whether it passed.</span></p>

<div class="kpis"><div class="kpi"><b>${rows.length}</b><span><span class="ar">ملفًا مرجعيًا</span><span class="en">reference files</span></span></div>
<div class="kpi"><b style="color:#2e7d32">${passed}</b><span><span class="ar">اجتاز</span><span class="en">passed</span></span></div>
<div class="kpi"><b style="color:${failed ? '#b3261e' : '#2e7d32'}">${failed}</b><span><span class="ar">فشل</span><span class="en">failed</span></span></div>
<div class="kpi"><b>${spec.expected.answeredCount} / ${M.coverage.TOTAL}</b><span><span class="ar">أسئلة يجيب عليها كل ملف</span><span class="en">questions each file answers</span></span></div></div>

<div class="tw"><table class="mt"><thead><tr>
<th><span class="ar">الملف</span><span class="en">File</span></th>
<th><span class="ar">أسئلة</span><span class="en">Answers</span></th>
<th><span class="ar">حقول</span><span class="en">Fields</span></th>
<th><span class="ar">فُهمت</span><span class="en">Understood</span></th>
<th><span class="ar">لم تُفهم</span><span class="en">Not understood</span></th>
<th><span class="ar">صامت</span><span class="en">Silent</span></th>
<th><span class="ar">النتيجة</span><span class="en">Result</span></th>
</tr></thead><tbody>${rowHtml}</tbody></table></div>

<div class="box"><h3><span class="ar">ما لا تُثبته هذه المجموعة</span><span class="en">What this suite does not prove</span></h3>
<p><span class="ar">لا تُثبت أن الأداة تقرأ كل صيغة CBOM: هذه المستندات تصف ١٦ مضيفًا مختبريًا ولا تحمل مجموعات شفرات ولا شهادات ولا مادة مفاتيح، ولهذا يجيب كل ملف عن ثلاثة أسئلة من تسعة. ولا تُثبت صحة الأولويات على مستند كامل، ولا شيئًا عن أنظمة حقيقية: البيانات مخبرية ومنشورة، والقارئ هنا يُختبر على ما يقرأه لا على ما يستنتجه.</span><span class="en">It does not prove the tool reads every CBOM shape: these documents describe 16 lab hosts and carry no cipher suites, no certificates and no key material, which is why each answers three questions of nine. It does not prove the priorities are right on a complete document, and it says nothing about real systems: the data is lab data and published, and what is tested here is what the reader reads, not what it concludes.</span></p></div>

<div class="box"><h3><span class="ar">من أين جاءت الملفات</span><span class="en">Where the files come from</span></h3>
<p><span class="ar">مجموعة PQC TLS Key-Exchange Regression Dataset، الإصدار v2.0.0، نشر ٩ ديسمبر ٢٠٢٦، للمؤلفين Georgios Feretzakis و Alexandros Papaspyridis (securagen.ai)، بترخيص البيانات CC BY 4.0. لم تُعدَّل. المعرّف: </span><span class="en">PQC TLS Key-Exchange Regression Dataset, v2.0.0, published 9 December 2026, by Georgios Feretzakis and Alexandros Papaspyridis (securagen.ai), data licence CC BY 4.0. Unmodified. DOI: </span><a href="https://doi.org/10.5281/zenodo.24372079" dir="ltr">10.5281/zenodo.24372079</a>. <a href="https://github.com/securagenai/pqc-tls-benchmark-dataset" dir="ltr">source repository</a>, tag v2.0.0.</p>
<p class="small muted"><span class="ar">بصمة SHA-256 لجدول النتائج أعلاه: </span><span class="en">SHA-256 of the result table above: </span><code dir="ltr" class="mono" style="overflow-wrap:anywhere">${bodyDigest}</code>. <span class="ar">أي تغيير في رقم على هذه الصفحة يغيّر البصمة.</span><span class="en">Any change to a number on this page changes this digest.</span></p></div>
</main>
${footerHtml()}
</body></html>`;
fs.writeFileSync(path.join(root, 'coverage-proof.html'), html);
console.log('coverage-proof.html: ' + rows.length + ' files, ' + passed + ' passed, ' + failed + ' failed, digest ' + bodyDigest.slice(0, 16));
if (failed) process.exitCode = 1;
