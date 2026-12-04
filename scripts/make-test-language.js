// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Generates i18n/de.json, the test language that proves the layer end to end: a language that is not
// Arabic and not English, added as a file and nothing else. It is a test, not shipped translation:
// meta.test keeps it out of the language menu unless a page is opened with ?testlang=1.
//
// The map below covers the chrome a visitor sees first (menu, footer, buttons, the tool's tabs) and
// a few long strings chosen because German runs noticeably longer than English. Every other key is
// absent on purpose, which is the other half of the test: a missing key must fall back to English
// instead of rendering blank.
//
// Run: node scripts/make-test-language.js
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const en = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n/en.json'), 'utf8')).strings;

const DE = {
  // menu groups and links
  'Tool and work': 'Werkzeug und Arbeit',
  'Tool': 'Werkzeug',
  'Dashboard': 'Übersicht',
  'SQL console': 'SQL-Konsole',
  'Tools': 'Werkzeuge',
  'Services': 'Leistungen',
  'Verify': 'Prüfen',
  'Shor demo': 'Shor-Demo',
  'Modules': 'Module',
  'Signed commitment': 'Signierte Selbstverpflichtung',
  'Selective disclosure': 'Selektive Offenlegung',
  'Scan diff': 'Scan-Vergleich',
  'Migration plan': 'Migrationsplan',
  'Evidence pack': 'Nachweispaket',
  'Readiness badge': 'Bereitschaftsabzeichen',
  'Learn': 'Wissen',
  'Docs': 'Dokumentation',
  'Checklist': 'Prüfliste',
  'Playbook': 'Leitfaden',
  'Glossary': 'Glossar',
  'FAQ': 'Häufige Fragen',
  'Trust and legal': 'Vertrauen und Recht',
  'Trust': 'Vertrauen',
  'Developers': 'Für Entwickler',
  'API': 'API',
  'Privacy': 'Datenschutz',
  'Terms': 'Bedingungen',
  'Copyright': 'Urheberrecht',
  'Sitemap': 'Sitemap',
  // chrome
  'Skip to content': 'Zum Inhalt springen',
  'Menu': 'Menü',
  'Quantum readiness': 'Quantenbereitschaft',
  'Free to use. Your files are processed in your browser.': 'Kostenlos nutzbar. Ihre Dateien werden in Ihrem Browser verarbeitet.',
  'Open →': 'Öffnen →',

  'Back': 'Zurück',
  'Both': 'Beide',
  'Read': 'Lesen',
  'Scan': 'Prüfen',
  'Discover': 'Ermitteln',
  // the tool
  'Sources': 'Quellen',
  'Assumptions': 'Annahmen',
  'Results': 'Ergebnisse',
  'Next: assumptions': 'Weiter: Annahmen',
  'Choose files': 'Dateien wählen',
  'Drag files here': 'Dateien hierher ziehen',
  'Add a source by hand': 'Quelle manuell hinzufügen',
  'Analyse': 'Analysieren',
  'Print / Save PDF': 'Drucken / PDF speichern',
  'Assets': 'Werte',
  'Report': 'Bericht',
  'Solutions': 'Lösungen',
  'Agility': 'Agilität',
  'History': 'Verlauf',
};

const strings = {};
let missing = [];
for (const [english, german] of Object.entries(DE)) {
  const key = Object.keys(en).find(k => en[k] === english);
  if (!key) { missing.push(english); continue; }
  strings[key] = german;
}
if (missing.length) {
  console.error('these English strings are not in i18n/en.json any more: ' + missing.join(' | '));
  process.exit(1);
}

const out = {
  meta: { code: 'de', name: 'Deutsch', dir: 'ltr', locale: 'de-DE', test: true },
  strings: {},
};
for (const k of Object.keys(strings).sort()) out.strings[k] = strings[k];
fs.writeFileSync(path.join(ROOT, 'i18n/de.json'), JSON.stringify(out, null, 2) + '\n');
console.log('i18n/de.json: ' + Object.keys(out.strings).length + ' of ' + Object.keys(en).length + ' strings translated (test language, English fallback for the rest)');
