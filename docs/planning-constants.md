# Planning constants

Every number Tahsin uses to plan rather than to measure, in one place. None of them is a measurement: each row says where its value came from and what changes when it changes, and the tool prints the source beside every number it derives from these rows. **Changing any of them changes the output.**

The table is generated from `src/core.js` (`PLANNING`), which is also where `DEFAULTS` comes from, so this page cannot drift from the code: `tests/planning-constants.test.js` fails if a constant is missing here or carries no declared source.

Where each one is editable:

- the web tool, step 2 (Assumptions and settings);
- `pqcheck config set KEY VALUE` for the command line, or the matching flag (`--team`, `--days-per-month`, `--secrecy-years`, `--migration-years`);
- `pqcheck config` with no arguments prints this same table with the values in force.

| Constant | Default | Source | What it is | What changes when you change it |
|---|---|---|---|---|
| `Z` | 15 | assumption | Central Z: years until RSA/ECC can be broken | decides which key-exchange assets count as exposed today |
| `Zopt` | 25 | assumption | Optimistic Z: a late quantum computer | the upper bound in the exposure scenario table |
| `Zcons` | 10 | assumption | Conservative Z: an early quantum computer | the lower bound in the exposure scenario table |
| `Y` | 5 | assumption | Y: years you need to migrate | added to the data lifetime in the Mosca inequality |
| `team` | 2 | assumption | Engineers on the migration team | turns person-days into months and weeks |
| `daysPerMonth` | 18 | assumption | Productive days per month per engineer | turns person-days into months, each month rounded up to the next half |
| `rate` | 0 | your input | Day rate (empty means no cost is shown) | multiplied by person-days to give the indicative cost |
| `units.tls` | 3 | assumption | Days per TLS endpoint or cipher suite | sets the person-days for each asset of this kind |
| `units.cert` | 4 | assumption | Days per certificate or key | sets the person-days for each asset of this kind |
| `units.code` | 6 | assumption | Days per algorithm in code or libraries | sets the person-days for each asset of this kind |
| `units.other` | 5 | assumption | Days per other asset | sets the person-days for each asset of this kind |
| `units.weak` | 2 | assumption | Days to fix a broken-today asset | sets the person-days for each asset of this kind |

## What is stored in a signed report

The report records the planning numbers that produced its figures in `analysis.assumptions`: Y, the three Z values, team, the per-asset day counts, and `days_per_month`. `days_per_month` is optional: a `tahsin-report/2` report produced before it existed still verifies, and the command line then prints that the months figure cannot be traced to a productive-days value rather than assuming one. Nothing here is a forecast: Z is a scenario and the report says so where it prints it.
