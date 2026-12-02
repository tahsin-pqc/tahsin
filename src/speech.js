// Reading the executive summary aloud with the browser's own speech engine.
// No model, no download, and no request from this page: the voices belong to the device.
// The rule that matters here is honesty: never read Arabic with a non-Arabic voice. If the device
// has no Arabic voice, say so and leave the text on screen instead of sounding broken.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const isArabic = v => /^ar([-_]|$)/i.test(String((v && v.lang) || ''));
  function arabicVoice(voices) {
    const list = (voices || []).filter(isArabic);
    if (!list.length) return null;
    return list.find(v => /^ar[-_]?eg$/i.test(String(v.lang).replace('_', '-'))) || list[0];
  }
  // What the page should do, given the device: read, or explain why it will not.
  function plan(opts) {
    const o = opts || {};
    if (!o.supported) return { can: false, reason: 'unsupported' };
    const text = String(o.text || '').trim();
    if (!text) return { can: false, reason: 'no-text' };
    const v = arabicVoice(o.voices);
    if (!v) return { can: false, reason: 'no-arabic-voice' };
    return { can: true, reason: 'ok', voice: v.name, lang: v.lang, text: text };
  }
  M.speech = { plan, arabicVoice };
})(typeof window !== 'undefined' ? window : globalThis);
