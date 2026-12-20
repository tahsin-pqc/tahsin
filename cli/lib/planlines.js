// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The two lines the command line prints for numbers that came from planning constants rather than from
// measurement. They live here, not inline in main.js, so a test can hold them to their labels: a number
// that loses the word "assumption" reads as a measurement, which is the defect these lines exist to stop.
//
// days_per_month is optional in a signed report: a tahsin-report/2 report produced before the key existed
// still verifies, and when the key is absent the line says the months figure cannot be traced to a
// productive-days value instead of printing a default the report never used.
function effortLine(analysis, plan) {
  const an = analysis || {}, asmp = an.assumptions || {};
  if (an.effort_person_days == null) return null;
  const team = asmp.team != null ? asmp.team : (plan && plan.team != null ? plan.team : 2);
  const dpm = asmp.days_per_month != null ? asmp.days_per_month : (asmp.team != null ? null : (plan && plan.daysPerMonth != null ? plan.daysPerMonth : null));
  const units = asmp.units || { tls: 3, cert: 4, code: 6, other: 5, weak: 2 };
  return 'effort: ' + an.effort_person_days + ' person-days' + (an.effort_months != null ? ' (≈' + an.effort_months + ' mo.)' : '') +
    ' — planning assumptions, not benchmarks: team ' + team + ', ' +
    (dpm != null ? dpm + ' productive days/month' : 'productive days per month NOT RECORDED in this report, so the months figure cannot be traced to one') +
    ', days per asset type (' + Object.keys(units).map(k => k + ' ' + units[k]).join(', ') + ')';
}
function constantsLine(analysis, plan) {
  const asmp = (analysis && analysis.assumptions) || {};
  const team = asmp.team != null ? asmp.team : (plan && plan.team != null ? plan.team : 2);
  const dpm = asmp.days_per_month != null ? asmp.days_per_month : (asmp.team != null ? null : (plan && plan.daysPerMonth != null ? plan.daysPerMonth : null));
  return 'planning constants: every number in the effort and exposure lines is an assumption, not a measurement: Z 15 / 25 / 10 (central / optimistic / conservative), Y 5, team ' + team + ', ' +
    (dpm != null ? dpm + ' productive days per month' : 'productive days per month (not recorded in this report)') +
    ', days per asset type. "pqcheck config" lists each one with its value and its source; changing any of them changes the numbers above.';
}
module.exports = { effortLine, constantsLine };
