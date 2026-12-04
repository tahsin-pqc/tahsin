# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""CSV / JSON / bilingual printable HTML renderers."""
from __future__ import annotations
import csv
import html
import io
import json

T = {
    "ar": {"dir": "rtl", "title": "تقرير جاهزية التشفير المقاوم للكمّي", "org": "الجهة", "date": "التاريخ", "readiness": "نسبة التقدم نحو PQC",
           "risk": "مستوى الخطر", "effort": "جهد الانتقال (أيام-فرد)", "months": "المدة التقديرية (شهور)", "assets": "الأصول",
           "name": "الأصل", "class": "التصنيف", "role": "الدور", "prio": "الأولوية", "where": "الموقع", "regs": "اللوائح وحالة التحقق",
           "status": "الحالة", "limits": "حدود التقرير", "assump": "الافتراضات"},
    "en": {"dir": "ltr", "title": "Post-Quantum Cryptography Readiness Report", "org": "Organisation", "date": "Date", "readiness": "Progress toward PQC",
           "risk": "Risk level", "effort": "Migration effort (person-days)", "months": "Estimated duration (months)", "assets": "Assets",
           "name": "Asset", "class": "Class", "role": "Role", "prio": "Priority", "where": "Location", "regs": "Regulation and verification status",
           "status": "Status", "limits": "Limits", "assump": "Assumptions"},
}


def to_json(report) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def to_csv(report) -> str:
    cols = ["priority", "canonical", "name", "klass", "role", "role_source", "key_bits", "category", "location", "source", "effort_days", "note"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for it in sorted(report["items"], key=lambda i: i["priority"]):
        # neutralise spreadsheet formula injection
        w.writerow([("'" + str(it.get(c)) if str(it.get(c) or "").startswith(("=", "+", "-", "@")) else it.get(c, "")) for c in cols])
    return buf.getvalue()


def _section(report, lang):
    t, s, e = T[lang], report["summary"], html.escape
    rows = "".join(
        f"<tr><td>{e(i['priority'])}</td><td>{e(str(i['name']))}</td><td>{e(i['klass'])}</td><td>{e(i['role'])}"
        f"{' *' if i['role_source'] == 'guess' else ''}</td><td>{e(str(i['location']))}</td></tr>"
        for i in sorted(report["items"], key=lambda i: i["priority"]))
    regs = "".join(f"<tr><td>{e(r['jurisdiction'])}</td><td>{e(r['title'])}</td><td class='st-{e(r['status'])}'>{e(r['status'])}</td>"
                   f"<td>{e(str(r.get('last_checked') or ''))}</td></tr>" for r in report["regulations"])
    pct = "n/a" if s["readiness_pct"] is None else f"{s['readiness_pct']}%"
    return f"""<section dir="{t['dir']}"><h1>{t['title']}</h1>
<p>{t['org']}: {e(report['org'] or '-')} | {t['date']}: {e(report['generated_at'])}</p>
<div class="kpis"><div><b>{pct}</b>{t['readiness']}</div><div><b>{e(s['risk_label'])}</b>{t['risk']}</div>
<div><b>{s['effort_person_days']}</b>{t['effort']}</div><div><b>{s['calendar_months_est']}</b>{t['months']}</div></div>
<h2>{t['assets']}</h2><table><tr><th>{t['prio']}</th><th>{t['name']}</th><th>{t['class']}</th><th>{t['role']}</th><th>{t['where']}</th></tr>{rows}</table>
<p>* role guessed from name</p>
<h2>{t['regs']}</h2><table><tr><th>-</th><th>-</th><th>{t['status']}</th><th>{t['date']}</th></tr>{regs}</table>
<h2>{t['limits']}</h2><ul>{''.join('<li>' + e(x) + '</li>' for x in report['limits'])}</ul>
<h2>{t['assump']}</h2><pre>{e(json.dumps(report['assumptions'], ensure_ascii=False, indent=1))}</pre></section>"""


def to_html(report, lang: str = "both") -> str:
    langs = ["ar", "en"] if lang == "both" else [lang if lang in T else "en"]
    body = "<hr style='page-break-after:always'>".join(_section(report, l) for l in langs)
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tahsin report</title><style>
body{{font-family:system-ui,'Noto Naskh Arabic',sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%;font-size:.9rem}}td,th{{border:1px solid #ccc;padding:.3rem .5rem;text-align:start}}
.kpis{{display:flex;gap:1rem;flex-wrap:wrap}}.kpis div{{flex:1;min-width:140px;border:1px solid #ccc;padding:.6rem}}.kpis b{{display:block;font-size:1.4rem}}
.st-verified{{background:#c8f0d0}}.st-unverified{{background:#f7e3b5}}pre{{white-space:pre-wrap;font-size:.8rem}}
@media print{{body{{margin:0}}}}</style></head><body>{body}</body></html>"""
