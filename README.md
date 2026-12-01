# Scam Checker — Levite Labs
Job postings, recruiter emails, and phishing links, checked BEFORE you engage.

Born from a real recruiting scam: a fake remote Frontend Developer role run from a 46-day-old look-alike domain impersonating a real construction company — which had already posted its own scam alert. The assessment looked polished. It was still fake.

## What it checks
Domain age (RDAP) + web-archive first snapshot, DNS/MX, SPF + DMARC, look-alike similarity against the company's real domain, free-mailbox recruiters (a "recruiter" writing from Gmail), an automated cross-check of the role against the company's real careers pages, URL tricks (punycode, IP hosts, shorteners, subdomain stuffing), and red-flag phrases (equipment checks, gift cards, no-interview offers, early SSN/banking asks).

It is not a malware scanner — for "is this link already known-bad," VirusTotal is the right tool. This is the check that runs BEFORE that question matters: is this job, this recruiter, this offer even real?

## The rule
Run the check BEFORE any assessment, reply with personal data, or document is sent — then confirm the exact role exists on the company's real careers page. A professional-looking posting is not evidence of anything.

## Run it
```
python3 scam_check.py --email sender@suspect-domain.com --real realcompany.com --role "Job Title"
```
Python 3, standard library only, no API keys. `--json` for a machine-readable verdict (built for AI agents); exit codes 0/1/2 = clean / suspicious / likely scam.

## As an agent skill
`SKILL.md` in this repo is an agent skill: point a compatible AI agent at it and the agent runs the full procedure — tool first, then the company's real careers page and a "<company> scam alert" search — before anything is sent.

Scoring: 0–19 no automated flags · 20–44 SUSPICIOUS · 45+ LIKELY SCAM. Every point prints its evidence; a clean score is not proof of legitimacy.

By Levite Labs — security tooling from Adriatic Neural Network LLC.
