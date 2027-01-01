# Trained models: what was tested

Nour asked on 2027-01-01 to train a model for the severity of a CVE and for the setup it needs, if
the data is good enough and it helps. Both were trained and tested that day. **Neither is used in
Dark Watch.** CAVIE stays a set of written rules.

**Data:** the official CVE Program records of 30 December 2026, 259,545 published CVEs since
2022. **Model:** the words and word pairs of the title and description plus the weakness type
(TF-IDF, logistic regression). **Test:** up to 60,000 CVEs published before October 2026 to learn
from, 12,000 random newer ones to test on.

## Severity

**It is not needed.** All 8,117 CVEs in our knowledge base have an official CVSS score. Since July
2026, almost every CVE that still has none is about the Linux kernel (6,664 of about 6,730).

| How often the level is right | All CVEs (12,000) | Products like ours (394) |
| --- | --- | --- |
| Always say the most common level | 45% | 58% |
| Usual score of the weakness type | 57% | 59% |
| The model | 64% | 62% |

It also finds only 26% of the Critical CVEs, and 26% of the High and Critical ones come out as
Medium or Low. That is the mistake that matters most here. The official score stays the only source
of the level.

## Needs a special setup

A CVE counts as "needs a setup" if its publisher states one, or if its CVSS 4.0 score has
Attack Requirements: Present. 24,480 CVEs to learn from, without VulDB, which almost never uses that
value.

| Products like ours (613 newer CVEs) | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Our word rules (CAVIE-COND-02) | 0.59 | 0.19 | 0.28 |
| The model | 0.59 | 0.54 | 0.57 |

This looks better, but it does not hold on other data:

- On 1,348 known-exploited CVEs with conditions from
  [cve-default-exploitability](https://github.com/abhas9/cve-default-exploitability), it is no better
  than guessing (AUC 0.52). Those conditions were written by an AI and not checked, so this is a
  warning and not proof.
- On our 31 CVEs with a reviewed condition, it finds 77% and the rules 42%.
- It would flag 697 more of our CVEs. A random look at 20 shows clear mistakes, such as
  CVE-2016-8869 and CVE-2020-35615 in Joomla, whose descriptions name no special setup.
- It cannot say **which** setup is needed, so a reader cannot check it.

## What would change this

1. About 50 CVEs of our products, labelled by the team, to measure any model on the right data.
2. A large language model that quotes the words it relies on, so that code can check the quote.
   It was not tested: it needs an API key or a downloaded model.
