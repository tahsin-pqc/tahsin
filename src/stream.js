// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin streaming reader: bounded-memory processing of File/Blob inputs.
// - Reads the file in fixed-size windows (Blob.slice); at most one window is in memory.
// - Progress and cancellation are supported; nothing is written to localStorage or any server.
// - Line-oriented formats (lists, scanner text output, logs) stream with NO file-size limit:
//   memory stays bounded by the window plus one line (lines are capped, see MAX_LINE).
// - The secret pre-scan uses the same SECRET pattern as the whole-text path, with an 8 KB
//   overlap carried across window boundaries so a pattern spanning two windows is caught.
// - JSON (CBOM/SBOM/testssl) and XML (nmap) still need a bounded in-memory parse; their
//   limits are documented in the UI and in docs (parse, not read, is the memory cost).
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const CHUNK = 4 * 1024 * 1024;        // read window: 4 MB
  const OVERLAP = 8 * 1024;             // bytes of context carried across windows for the secret scan
  const MAX_LINE = 16 * 1024 * 1024;    // one logical line may not exceed 16 MB (defence against hostile input)

  function err(code) { const e = new Error(code); e.code = code; return e; }

  // Async generator of Uint8Array windows over a Blob, with progress + cancel.
  async function* chunks(blob, opts) {
    opts = opts || {};
    const size = blob.size, cs = opts.chunkSize || CHUNK;
    for (let off = 0; off < size; off += cs) {
      if (opts.signal && opts.signal.cancelled) throw err('cancelled');
      const buf = new Uint8Array(await blob.slice(off, Math.min(off + cs, size)).arrayBuffer());
      if (opts.onProgress) opts.onProgress(Math.min(off + cs, size), size);
      if (opts.tick) await opts.tick(); // let the page paint between windows
      yield buf;
    }
  }

  // UTF-8 decoded logical lines across window boundaries (\n and \r\n; last line need not end with \n).
  async function* lines(blob, opts) {
    const dec = new TextDecoder('utf-8');
    let tail = '';
    for await (const buf of chunks(blob, opts)) {
      const text = tail + dec.decode(buf, { stream: true });
      let p = 0, nl;
      while ((nl = text.indexOf('\n', p)) !== -1) {
        let line = text.slice(p, nl);
        if (line.endsWith('\r')) line = line.slice(0, -1);
        if (line.length > MAX_LINE) throw err('line-too-long');
        yield line;
        p = nl + 1;
      }
      tail = text.slice(p);
      if (tail.length > MAX_LINE) throw err('line-too-long');
    }
    const last = tail + dec.decode();
    if (last) yield last.endsWith('\r') ? last.slice(0, -1) : last;
  }

  // Streaming secret pre-scan. Same SECRET pattern as parsers.parseSource; stops at the first hit.
  async function scanSecrets(blob, opts) {
    const dec = new TextDecoder('utf-8');
    const re = M.parsers.SECRET;
    let prev = '', read = 0;
    for await (const buf of chunks(blob, opts)) {
      read += buf.length;
      const text = dec.decode(buf, { stream: true });
      if (re.test(prev + text)) return { secret: true, bytesRead: read };
      prev = text.length > OVERLAP ? text.slice(-OVERLAP) : text;
    }
    return { secret: false, bytesRead: read };
  }

  // Streams a line-oriented file through the same scanner as the small-file path
  // (parsers.createTextScan), so results are identical to scanning the whole text.
  // Stops early with truncated=true once maxItems is reached.
  async function streamTextScan(blob, opts) {
    opts = opts || {};
    const cap = opts.maxItems || (M.parsers.LIMITS && M.parsers.LIMITS.maxItems) || 20000;
    const scan = M.parsers.createTextScan();
    let lineNo = 0, truncated = false, chars = 0, ctrl = 0;
    for await (const line of lines(blob, opts)) {
      lineNo++;
      // Mostly non-printable bytes are not scanner output: refuse the file instead of reading it as asset names.
      chars += line.length;
      const m = line.match(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufffd]/g);
      if (m) ctrl += m.length;
      if (chars >= 4096 && ctrl / chars > 0.02) throw err('binary-input');
      scan.push(line);
      if (scan.count() >= cap) { truncated = true; break; }
    }
    const items = scan.end();
    return { mode: 'scan', items: truncated ? items.slice(0, cap) : items, truncated, lines: lineNo, warnings: items.warnings || [] };
  }

  M.stream = { CHUNK, OVERLAP, MAX_LINE, chunks, lines, scanSecrets, streamTextScan };
})(typeof window !== 'undefined' ? window : globalThis);
