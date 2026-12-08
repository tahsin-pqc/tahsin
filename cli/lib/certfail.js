// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// One definition of "this failure was the certificate, not the network", so every request that reads a
// response over TLS reports the finding instead of an empty answer. Verification stays on for every such
// request: the tool reports what a visitor gets, and a browser refuses a host whose chain does not
// validate, so a response read over an unverified connection is not evidence about the site.
const CODES = /^(CERT_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|ERR_TLS_CERT_ALTNAME_INVALID|HOSTNAME_MISMATCH)/;
const isCertError = e => CODES.test(String((e && (e.code || e.message)) || e));
// The sentence every caller uses, so the reason reads the same wherever it surfaces. It names the one
// supported way to scan a host whose chain is trusted by a CA this machine does not have: --ca FILE.
const note = code => 'the certificate chain did not validate (' + code + '), so nothing read over that connection is evidence: a browser refuses this host. The certificate findings carry the news; a private CA is trusted by naming it with --ca FILE, never by turning verification off.';
module.exports = { isCertError, note, CODES };
