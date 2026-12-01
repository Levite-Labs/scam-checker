---
name: scam-checker
description: Vet a job posting, recruiter email, or link for scam signals BEFORE engaging — domain age, look-alike domains, SPF/DMARC, free-mail recruiters, an automated cross-check of the role against the company's real careers pages, URL tricks, and red-flag phrases. Use whenever a recruiter, job posting, offer, assessment, or "onboarding" request arrives, or before sending any document, ID, or personal data to a prospective employer.
---

# Scam Checker — job postings, recruiter emails, phishing links

Born from a real recruiting scam: a "recruiter" ran a fake remote
Frontend Developer role from hoffmancorpcareers.com — registered 46 days
earlier, a look-alike of the real hoffmancorp.com, which had already
posted its own recruiting-scam alert. The written assessment looked
polished. It was still fake.

**Rule this skill enforces: run the check BEFORE any assessment, reply
with personal data, or document is sent — not after.**

## The tool

`scam_check.py` (this repo; Python 3, stdlib only, no API keys)

```bash
# Full check — sender email + real domain + role (careers cross-check)
python3 scam_check.py --email sender@suspect-domain.com --real realcompany.com --role "Job Title"
python3 scam_check.py --domain suspect-domain.com --real realcompany.com
python3 scam_check.py --url "https://link" --text posting.txt
# Agent consumption: --json appends a machine-readable verdict block;
# exit codes: 0 = no flags, 1 = suspicious, 2 = likely scam
python3 scam_check.py --email a@b.com --real c.com --json
```

Checks: RDAP domain age (new domain = heavy risk), web-archive first
snapshot, DNS/MX, SPF + DMARC, look-alike similarity vs the company's real
domain, free-mailbox recruiter flag (a "recruiter" for a real company
writing from Gmail/Yahoo/Outlook), **careers cross-check** (with `--role`,
the tool fetches the real company's own careers pages and flags the role
if it is not posted there), URL tricks (punycode, IP host, '@' in URL,
shorteners, risky TLDs, subdomain stuffing), and red-flag phrases in the
text (equipment checks, gift cards, "we'll send you a check", no-interview,
early SSN/banking asks, Telegram/WhatsApp moves).

Scoring: 0–19 no automated flags · 20–44 SUSPICIOUS · 45+ LIKELY SCAM.
Every point prints its evidence. Reference case: the Hoffman scam scores
93 end-to-end (look-alike 35 + 49-day-old domain 30 + role missing from
the real careers page 20 + no DMARC 8); the real company's domain scores 0.

## The full procedure (tool + human-grade verification)

1. **Run the tool** on the sender's email domain, any links, and the
   posting text. Always pass `--real` with the company's true domain when
   known — look-alike detection is the highest-signal check — and `--role`
   so the careers cross-check runs.
2. **Find the real domain independently** (search the company name; never
   trust a domain supplied by the message itself).
3. **Careers page / ATS**: the tool checks the real site's careers pages
   automatically; if it reports "could not be fetched" (JS-heavy ATS),
   verify manually — zero matching roles = the posting is fake regardless
   of score.
4. **Search "<company> scam alert"** — big targets post their own warnings
   (Hoffman did). Also check ScamAdviser on the suspect domain.
5. **Report the verdict** with the evidence lines, in plain words: what's
   real, what's fake, what (if anything) was already exposed, and the exact
   next step. Never send ID/SSN/banking/money while a check is open.

## Hard lessons baked in

- A "sent" receipt proves nothing about legitimacy — legitimacy lives on
  the receiving side (the real company's own site).
- Scammers copy real postings word-for-word; a professional-looking
  assessment is NOT evidence.
- The kill pattern is usually step two: fake offer → "onboarding" asking
  for SSN/direct deposit, or an equipment check. Flag that sequence on sight.
