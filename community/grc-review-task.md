# A two-week review task: PQC risk assessment validation

**For:** the first contributor (أول مساهم): the security and GRC professional who wrote to the project about reviewing its risk scoring.

**Name slot:** `{{NAME}}` <!-- the only place a name is needed: fill this one token before sending and nothing else in the file changes -->

**From:** Osama Mohamed, project lead.

This is written for whoever takes the first review, so it stands on its own until that person is named. Nothing in it depends on who they are.

## What this is

A voluntary, time-boxed collaboration: about two weeks, roughly 8 to 12 hours of work, done whenever it suits you. It is not a job offer, not a trial period for a job, and not a paid engagement.

To be unambiguous about it, since it would be unfair to leave it implied:

- **No salary, no fee and no equity.** Nothing here is paid, and nothing here creates an expectation of payment later.
- **No ownership.** Your review is published with your name on it; the code stays under MIT, and the project stays the lead's.
- **Any commercial relationship needs a separate written agreement**, signed before the work starts. Contributing to this review does not create one, and does not obligate either of us to one.
- **You can stop at any time.** If you get two days in and decide it is not worth your evenings, say so and keep what you have written; a partial review published honestly is more useful than a complete one written out of obligation.

What you get: your name on a review in a public repository, the inaccuracies you find fixed with your name in the commit that fixes them, and a written reference from the lead if that is useful to you.

## The task

Review the risk-scoring logic, test it against five documented cryptographic cases, and say where it is wrong.

1. **Review the logic.** Read `src/analyze.js` (`roleFromName`, `weakContext`, `unitKey`, `analyze`), the classifier in `src/core.js`, the algorithm database in `src/algoinfo.js`, the regulation items in `src/regs.js`, and the priority rules stated in the README. Say what the scoring assumes, and where an assumption would produce a wrong answer for a real organisation.
2. **Pick five documented test cases.** Each case needs a source you can cite: a table in [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/IR/2026/NIST.IR.8547.pdf), a stage in the [OWASP Post-Quantum Cryptography Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html), a hybrid group from RFC 10024, or the migration phases in the [NIST NCCoE migration project](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/). Suggested shapes, if you want a starting point rather than a prescription:
   - a TLS 1.2 endpoint still offering an RSA key-exchange suite;
   - a CBOM in which RSA-2048 appears only as a signing certificate;
   - a JWT signed with `RS256` next to one signed with `HS256`;
   - an `sshd_config` that still permits `ssh-rsa`;
   - an endpoint that negotiates `X25519MLKEM768` and nothing else post-quantum.
3. **Run each case through Tahsin** and record the input file, the version, and the exact rows it produced. Sanitize the input: no customer data, no real internal hostnames, no private keys.
4. **Compare against what a security analyst would expect**, and say why. Where Tahsin is right, say so in one line; the point of the exercise is not to find five faults.
5. **Name every inaccurate classification**, one per row: the input, the row, what Tahsin said, what it should say, the source that settles it, and how confident you are. If a case is arguable, say that instead of picking a side silently.
6. **Propose the improvement**, with the reference: a rule change, a new field, a warning, or a sentence the report should print. A proposal that would make the tool claim more than the evidence supports will be declined; say what the evidence supports.

## Deliverable

A markdown file in the repository, `docs/reviews/YYYY-MM-<your-handle>.md`, or a pull request adding it. Include:

- the five cases, each with its input file, source and expected outcome;
- a table of findings: case, Tahsin's output, expected output, verdict, source, confidence;
- what the review did not cover, stated plainly;
- your name or handle as you want it credited, or a request to stay anonymous.

If you prefer to send it privately first, that is fine: send it to the lead, and he will publish it unless you ask him not to.

## Ground rules

- **No customer data and no third-party scanning.** Use synthetic or sanitized inputs, and hosts you control. Do not scan anyone else's infrastructure.
- **No compliance claims.** The review does not certify Tahsin, and the project does not claim that Tahsin guarantees NIST, ISO or any regulator's requirement is met. If a case tempts you toward that sentence, write what the evidence supports instead.
- **Disagreement is welcome**, including with the lead. A review that agrees with everything has not been much of a review.
- **Report security problems privately**, through `SECURITY.md`, not in the review file.
- **Licence:** the review is published in this repository under the same MIT licence as the rest of it. Say if you would rather it were CC BY 4.0; that is a reasonable request and will be honoured.

## What this is not

It is not an audit of Tahsin, not a certification, and not a paid engagement. It is a careful second pair of eyes on one piece of logic, published with your name, and the fixes that come out of it.

## If you want to go further afterwards

There is a path from here to a standing reviewer role, and it is described in `GOVERNANCE.md`. It is earned by reviewed work, it is not promised in advance, and it still involves no payment unless a separate agreement says otherwise.
