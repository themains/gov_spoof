# Open House

**Most measured domains request neither rejection nor quarantine under DMARC.**
Of 613 domains measured across 224 jurisdictions — parliaments, presidencies,
cabinets and supreme courts — 340 fall in that group. That is 55%. We measure
published policy. We did not test whether a forged message reached an inbox.

A house is what a legislature calls itself. *Open* is what its security posture
usually turns out to be.

| DMARC policy | share of 613 measured domains |
|---|---|
| `reject` — requests rejection | **22.5%** |
| `quarantine` — requests quarantine | 22.0% |
| `none` — requests neither | 19.1% |
| no DMARC record at all | **33.9%** |
| record published but malformed | 2.4% |

Four things decide how much weight that table carries.

The last row is its own category. A malformed record and a missing one
call for different remedies. Three domains published conflicting records,
which the study treats as invalid.

The table uses the policy for the domain measured. A domain can inherit a
parent record with a separate subdomain policy (`sp`). In the August 20, 2026
snapshot, 8 domains have a strict parent policy but an effective policy of
`none`. Reading only the parent policy would miss them.

The denominator is domains we could actually ask about. The sweep covers 647
domains, including hand-confirmed additions. We exclude 34 domains.
17 no longer resolve at all, 9 sit behind unreachable nameservers, and 8 turned
out not to be the institution's domain. Every result carries a status — `ok`,
`absent`, `invalid`, `nxdomain` or `lookup_failed` — and anything unrecognized
falls to `lookup_failed`, because conflating "publishes nothing" with "we could
not ask" is the easiest way to manufacture a finding here, and an early version
of this code did exactly that. The unreachable ones were re-checked through a
second resolver and none changed, so we kept those exclusions for this snapshot.

An institution can list several domains, and several institutions can list
the same domain. For the institution count we restore every link in the frame.
Of 605 bodies with measured domains, 332 have no measured domain requesting
rejection or quarantine, or 54.9%. We call this “unprotected” below.

The policy figures come from a single sweep on one day. We recorded each
nameserver as we found it. Nothing
separates a lasting configuration from a momentary one, and repeat measurement
is the obvious next step and has not been taken.

## SPF and DNSSEC measure different things

314 domains publish a hard-fail SPF policy. SPF authenticates the envelope
sender, which can differ from the address a reader sees. **135 of those
domains lack an enforcing DMARC policy.**

DNSSEC is enabled on 132 of the 613 zones we could test, about 22%. It is here
because the same lookup returns it, not because it bears on spoofing: DNSSEC
protects the path a resolver takes to an answer, not the header a reader sees.
Measuring it is easy to get wrong in one specific way. DNSKEY queries travel
over TCP where DMARC and SPF travel over UDP, so a network that intercepts
UDP/53 answers every DMARC query and silently drops every DNSKEY query — a sweep
that looks completely healthy and in which no zone anywhere appears signed. An
earlier version of this page reported exactly that. The sweep now probes TCP
against a known-signed zone before it starts, records which nameserver answered,
and writes `lookup_failed` rather than "unsigned" when none does. Each column is
checked against its own failure ceiling, because a healthy DMARC column says
nothing about whether any other lookup got an answer, and a DNSSEC column that
comes back uniform in either direction is rejected outright: all unsigned was the
original failure, and all signed would be a validating resolver telling the same
kind of lie.

## Where the domains came from

Wikidata records no website for 172 live institutions in the frame. Reviewing
other sources gave us 126 accepted, 29 rejected, 17 still unresolved. A further
40 entries cannot have a website to find — a crown shared between realms is a
person, not an institution with a domain — and are recorded as such rather than
counted as failures.

| where the domain came from | domains | unprotected |
|---|---|---|
| Wikidata `P856` | 493 | 54.2% |
| resolved and hand-confirmed | 120 | **60.8%** |

Of the 126 accepted domains, 6 lacked a usable measurement.
The 4 domains in both sources count once, with the hand-confirmed group.
The observed share is higher there. The missing institutions could move the
overall share either way. We cannot rank them from these data.

## Two institutions no longer own their domain

Spoofing is the cheap attack. Losing the domain outright is the expensive one,
and it has already happened.

`apn-dz.org` belonged to Algeria's Assemblée Populaire Nationale. The Internet
Archive has it serving the parliament in 2005, sitting on a *"This website is
for sale!"* parking page by 2015, and today it is a private detective agency in
Ichikawa, Japan. `asambleanacionalvenezuela.org` served Venezuela's National
Assembly in 2020 and now serves an Indonesian gambling site.

Whoever holds a lapsed institutional domain inherits everything still pointing
at it: old links, old correspondence, printed citations, and the ability to send
mail that is not a forgery at all, because they own the domain. The Algerian
domain publishes a valid DMARC record, so until this check existed the table
above counted it as a parliament with a valid record.

Those 2 are excluded, with 2 Wikidata entries that were never institutional, 3
bodies that no longer exist, and 1 parallel body — Venezuela's supreme tribunal
in exile, where the sitting court is already in the frame. 8 domains in all,
each verdict evidenced in `data/domain_control_review.csv`. Wikidata's `P856` is
whatever someone typed and nothing validates it: it gave India's head of state
an SEO blog article as an official website, and Pakistan's Supreme Court the
homepage of a press-freedom NGO.

## Branch gaps shrink within countries

| branch | domains | countries | unprotected |
|---|---|---|---|
| Supreme courts | 116 | 92 | 46.6% |
| Heads of state | 140 | 137 | 55.7% |
| Legislatures | 214 | 204 | **58.4%** |
| Executives / governments | 143 | 136 | 58.0% |

Courts look best defended, and legislatures worst with executives a few tenths
behind them. That ordering changes when we compare branches within countries. The
four branches are not measured in the same countries. Supreme courts appear in
92 of them and legislatures in 204. The column
compares different sets of countries, and a difference between branches is
indistinguishable from a difference between the countries each branch is drawn
from.

We compare branches within countries, assigning each domain to the branch and
country recorded in the sweep. The contrast is identified off the 176
countries with at least two branches measured, covering 565 of the 613 domains;
a country with only one branch is absorbed by its own fixed effect and tells the
comparison nothing. Difference against supreme courts in percentage points,
standard errors clustered by country:

| contrast | no country FE | country FE | Wikidata only, country FE |
|---|---|---|---|
| Heads of state | +9.2 (6.5) | +2.6 (9.2) | +5.0 (10.4) |
| Legislatures | +11.9 (5.6) | +4.3 (8.2) | +3.9 (9.5) |
| Executives | +11.5 (6.4) | +6.1 (8.9) | +10.7 (10.5) |

The last column repeats the comparison within countries on the 493 domains
assigned to Wikidata alone. Executives move the most, from +6.1 to +10.7
points. Both estimates are imprecise.

In the full sample every gap shrinks after adjustment and none is
distinguishable from zero. On the 55 countries where all four branches
were measured, the shares are supreme
courts at 46.7%, legislatures 50.9%, heads of state 51.8%, executives 52.6%.
Courts stay ahead, but the other three reorder — legislatures go from worst to
second best — and the spread across all four halves, from 11.8 points to 5.9.

The estimates are consistent with country composition explaining part of the
gap. They also leave room for sizable differences within countries. All three gaps
still point the same way after the control; executives keep the largest, at +6.1
points against a standard error of 8.9, which is a direction worth measuring
again rather than a result.

## The five countries that mandate DMARC

Five countries require DMARC on government domains: the US, UK, Netherlands, New
Zealand and Denmark. Their institutions reach **60.0%** at `p=reject`, against
**21.2%** elsewhere.

Read that the way you read the branch table, and for the same reason. These five
are also among the richest and most technically capable states in the frame, and
20 domains across 5 countries cannot separate the mandate from the capacity of
the countries that write mandates. A policy effect is a plausible reading here,
not a demonstrated one.

Among the measured domains in the United States and the Netherlands, all
request rejection. Other countries in the group show a mix of policies.

## Why it matters

The [European Repository of Cyber Incidents][eurepoc] gives some context.
Its figures cover intrusions generally. Here is the breakdown
among incidents with a coded initial-access technique:

| how intrusions started | share |
|---|---|
| Phishing | 35.4% |
| Exploiting a public-facing application | 34.8% |
| Valid accounts | 10.9% |

Phishing and public-facing exploits are the two leading categories, 179
incidents against 176. The phishing count does not tell us how many incidents
involved a forged sender address.

Read the coverage before the shares. EuRepoC codes an initial-access technique
for 506 of 3,414 incidents, or 14.8%, and better-documented intrusions get
richer coding, so this is not a random seventh of the data. Among political
targets specifically only 11 incidents are coded — too few to carry anything,
and among those few exploits lead phishing 5 to 3. The table describes intrusions
in general. It does not describe intrusions into legislatures, and this project
cannot yet tell you whether those differ.

**Posture is not outcome.** This measures one surface. It does not show that any
institution has been compromised, and a well-configured domain is not a safe
one. Incident data is included here to test that link; the test has not been run.

## Method

- **Frame** — Wikidata: legislative body (`P194`), head-of-state office
  (`P1906`), executive (`P208`), highest court (`P209`), restricted to entities
  with an ISO-3166 country code. Coverage depends on the links in Wikidata and the subsequent review. It reaches 238 jurisdictions; the 224 above are
  those where at least one institutional domain could be measured.
- **Known frame edges** — `gov.uk` serves three jurisdictions in the frame, and
  Heard Island resolves to the Supreme Court of the Australian Capital
  Territory. Neither moves a headline figure; both are visible in
  `data/institution_domains.csv`.
- **Measurement** — [`checkdmarc`][cd] for DMARC, SPF, MTA-STS and DNSSEC, then
  `verify_dns_posture.py`, which re-asks the same questions through `dig` on a
  different resolver and exits non-zero where the two disagree. It runs against
  each sweep by hand rather than in a build, because it touches the network and
  no build target here is allowed to.
- **What we send** — every posture lookup is passive DNS. The one exception is
  `site_content.py`, which makes a single unauthenticated GET of the homepage
  each institution publishes, to check the domain still belongs to the body it
  is filed under. That is the same request a browser makes when a person visits
  the page, and it is the whole of it: **nothing here scans, enumerates paths,
  authenticates, or touches mail infrastructure.**
- **Reproduce** — `make setup`, then `make check` regenerates the tables from
  the frozen snapshot and checks the headline figures against this page.

## Disclosure

DMARC and DNSSEC status is public configuration: anyone can resolve any of it in
a single DNS query, and it is already published commercially by sector. It is not
exploitable in itself — the risk falls on people *receiving* spoofed mail. So it
is published per institution, because naming is what creates accountability.

Work on exploitable exposure — services and vulnerabilities — will be reported
**in aggregate only**, and findings will go to the affected institution's
national CSIRT before publication. That distinction is enforced by a build gate,
not by good intentions.

## Related

- [themains/pwned_pols][pp] — breach exposure of politicians' email addresses,
  the project this grew out of
- Supersedes [themains/gov_security][sg]

[eurepoc]: https://eurepoc.eu/
[cd]: https://github.com/domainaware/checkdmarc
[pp]: https://github.com/themains/pwned_pols
[sg]: https://github.com/themains/gov_security
