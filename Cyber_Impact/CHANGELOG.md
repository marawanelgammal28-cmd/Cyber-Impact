# CYBER IMPACT — Consolidated Changelog

This file records the current application enhancements included in this clean source package. Historical QA reports and superseded changelog copies have been removed to avoid conflicting instructions and outdated test counts.

## Alert classification and fuzzy inference

- Added dedicated True Positive, False Positive and Needs Review playbook outcomes.
- Defined Needs Review as a credible suspicious or security-relevant activity that is not proven malicious and has no established benign explanation; missing evidence alone does not imply False Positive.
- Added a local Mamdani Fuzzy Inference System with ten normalized evidence/context inputs, five linguistic membership states, an explainable fuzzy rule base, max-min inference and centroid defuzzification.
- Added separate True Positive, False Positive and Needs Review confidence degrees, configurable confidence and ambiguity boundaries, activated-rule explanations and persisted input memberships/evidence.
- Preserved manual analyst classifications and kept them separate from automated results; reprocessing does not silently overwrite analyst decisions.
- Added a dedicated Windows System Event Triage playbook. Routine Windows System telemetry is treated as operational activity; service installation (Event ID 7045) and service start-type change (Event ID 7040) remain Needs Review until authorization or intent is established.

## Synthetic playbook sample statistics

- Added tenant-scoped SQLite persistence for playbook samples, sample versions, unique scenario counts, associated alert counts and timestamps.
- Derived counts from trusted synthetic generator records instead of hardcoded statistics.
- Prevented duplicate counting when a sample is loaded more than once and kept synthetic statistics separate from ordinary operational alert totals.
- Added sample-level and aggregate statistics to Settings.

## Login security and account lockout

- Kept the five-failed-attempt threshold, 15-minute attempt window and 15-minute lockout.
- Separated the incorrect-credentials message from the ordinary repeated-failure warning.
- Replaced the ordinary warning with a dedicated lockout message while a lockout is active and display the calculated remaining lockout duration where available.
- Preserved persistent failed-attempt tracking and generic credential-error wording.

## Needs Review SLA lifecycle

- Added tenant-configurable default durations: Critical 15 minutes, High 60 minutes, Medium 240 minutes, Low 1,440 minutes and Normal 1,440 minutes.
- Start a persistent UTC SLA cycle when an alert enters Needs Review; refresh and reprocessing do not reset the timer.
- Close the active cycle on reclassification to True Positive or False Positive; create a new numbered cycle if the alert later returns to Needs Review.
- Recalculate active deadlines from the original start time after policy changes.
- Track Within SLA, At Risk, SLA Breached and Completed. Alerts without a persisted cycle are reported separately as No SLA cycle, not as Within SLA.
- Added dashboard indicators, triage status filtering, deadline/overdue sorting and cycle history.

## Alert register date/time filters

- Added **All dates** as the default Unified Alert Register filter.
- Added UTC custom date/time range filtering with second-level selection from 1 January 2000 through the current UTC time.
- Added month and year filtering, with future periods excluded.
- Improved mixed ISO timestamp parsing so fractional-second timestamps are handled correctly.
- Kept the date-only filtering behavior backwards-compatible for existing code paths.

## Persistence, architecture and user interface

- Added additive SQLite migrations for fuzzy classification results/settings, sample statistics and SLA policies/cycles.
- Preserved tenant isolation for new classification, sample and SLA records.
- Integrated classification explanations, confidence and SLA information into alert triage, dashboard and Settings.
- No new runtime dependency or external API requirement was introduced for these enhancements.

## Validation record

- Python compilation completed successfully for the updated application and tests.
- Latest local non-browser regression run: **40 passed, 2 deselected** (the optional Playwright browser tests).
- Browser smoke tests require a running Streamlit app, Playwright Chromium and disposable local QA credentials; they are not represented as passed by the non-browser run.
- Windows Event Viewer acquisition must be validated on a Windows host. Hosted deployment, browser rendering and production database migration should be validated in a backed-up staging environment.
