#!/usr/bin/env python3
"""
scam_check.py — Is this job posting / email / link real or a scam?

Checks (all free, no API keys):
  DOMAIN  — RDAP registration age, web-archive first snapshot, DNS (A/MX),
            SPF + DMARC presence, free-mailbox sender flag,
            look-alike distance vs the company's real domain (--real)
  CAREERS — the role cross-checked against the real company's own
            careers pages (--role, needs --real)
  URL     — punycode, IP-as-host, '@' trick, URL shorteners, risky TLDs,
            excessive subdomains, brand names stuffed in subdomains
  TEXT    — red-flag phrases from the posting/email body (--text file)

Agent use: --json appends a machine-readable verdict block.
Exit codes: 0 = no flags, 1 = suspicious, 2 = likely scam.

Scoring: points are RISK points. 0-19 LIKELY LEGIT (still verify),
20-44 SUSPICIOUS, 45+ LIKELY SCAM. Every point comes with evidence.
A clean score is NOT proof of legitimacy — always confirm the posting
exists on the company's real careers page before sending documents.

Usage:
  scam_check.py --domain hoffmancorpcareers.com --real hoffmancorp.com
  scam_check.py --email melinak@hoffmancorpcareers.com --real-domain hoffmancorp.com
  scam_check.py --url "https://sketchy-link.example/x" --text posting.txt
"""
import argparse, json, re, socket, subprocess, sys, urllib.request
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlparse

RISKY_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".work", ".live",
              ".online", ".site", ".buzz", ".icu", ".rest", ".cfd", ".sbs"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly",
              "shorturl.at", "is.gd", "rebrand.ly", "tiny.cc", "ow.ly"}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
             "aol.com", "icloud.com", "proton.me", "protonmail.com",
             "gmx.com", "mail.com", "yandex.com"}

# (regex, points, label) — classic job/phishing scam tells
TEXT_FLAGS = [
    (r"gift ?cards?", 25, "asks for gift cards"),
    (r"(equipment|training|starter kit)[^\n]{0,40}(check|fee|payment|purchase)", 25, "equipment/training fee or check"),
    (r"we will (send|mail) you a check", 25, "'we'll send you a check' advance-fee pattern"),
    (r"wire (transfer|us|the money)", 20, "wire transfer request"),
    (r"cryptocurrency|bitcoin (payment|fee)", 20, "crypto payment involved"),
    (r"telegram|whatsapp", 12, "moves the conversation to Telegram/WhatsApp"),
    (r"no interview (required|needed|necessary)", 15, "no interview required"),
    (r"(ssn|social security number)", 15, "asks for SSN early in the process"),
    (r"bank(ing)? (details|information|login|credentials)", 15, "asks for banking details early"),
    (r"kindly (do|complete|proceed)", 6, "'kindly' phrasing common in scam scripts"),
    (r"\$\s?\d[\d,]*\s?(per|/)\s?(week|day)\b[^\n]{0,30}(no experience|entry)", 12, "high pay pitched at no-experience applicants"),
    (r"urgent(ly)? (required|needed|action)", 6, "manufactured urgency"),
    (r"work from home[^\n]{0,60}\$\s?\d{3,}", 10, "work-from-home + big money pitch"),
    (r"password[^\n]{0,30}(confirm|verify|enter)", 15, "asks you to enter/confirm a password"),
    (r"click (here|the link below) to verify", 10, "'click to verify' pressure link"),
]

findings = []  # (points, evidence)

def flag(points, evidence):
    findings.append((points, evidence))

DOH_TYPES = {"A": 1, "MX": 15, "TXT": 16}

def dig(record, name):
    """DNS lookup over HTTPS (Google DoH) — this VM's resolver refuses
    MX/TXT queries, so plain dig false-flags every domain."""
    try:
        url = f"https://dns.google/resolve?name={name}&type={DOH_TYPES[record]}"
        req = urllib.request.Request(url, headers={"User-Agent": "scam-check/1.0"})
        with urllib.request.urlopen(req, timeout=12) as r:
            data = json.load(r)
        return [a.get("data", "") for a in data.get("Answer", [])]
    except Exception:
        return []

def rdap_age_days(domain):
    """Registration age in days via RDAP, or None if lookup fails."""
    for url in (f"https://rdap.org/domain/{domain}",
                f"https://rdap.verisign.com/com/v1/domain/{domain}",
                f"https://rdap.verisign.com/net/v1/domain/{domain}"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "scam-check/1.0"})
            with urllib.request.urlopen(req, timeout=12) as r:
                data = json.load(r)
            for ev in data.get("events", []):
                if ev.get("eventAction") in ("registration", "registered"):
                    d = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    return (datetime.now(timezone.utc) - d).days, ev["eventDate"][:10]
            return None, None
        except Exception:
            continue
    return None, None

def registrable(host):
    parts = host.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host

def check_domain(domain, real=None):
    domain = registrable(domain.strip().lower())
    print(f"\n== DOMAIN: {domain} ==")
    age, regdate = rdap_age_days(domain)
    if age is None:
        flag(10, f"{domain}: registration date could not be verified (hidden/no RDAP record)")
        print("  registration: unverifiable")
    else:
        print(f"  registered: {regdate} ({age} days ago)")
        if age < 90:
            flag(30, f"{domain} registered only {age} days ago ({regdate}) — brand-new domain")
        elif age < 365:
            flag(15, f"{domain} registered {age} days ago ({regdate}) — under a year old")
    try:
        socket.getaddrinfo(domain, None)
        print("  DNS resolves: yes")
    except Exception:
        flag(10, f"{domain} does not resolve in DNS")
        print("  DNS resolves: NO")
    try:
        req = urllib.request.Request(
            f"https://archive.org/wayback/available?url={domain}",
            headers={"User-Agent": "scam-check/1.0"})
        with urllib.request.urlopen(req, timeout=12) as r:
            snap = json.load(r).get("archived_snapshots", {}).get("closest", {})
        if snap.get("timestamp"):
            ts = snap["timestamp"]
            print(f"  web archive first snapshot: {ts[:4]}-{ts[4:6]}-{ts[6:8]}")
        else:
            print("  web archive: no snapshots of this domain")
    except Exception:
        print("  web archive: check unavailable")
    mx = dig("MX", domain)
    print(f"  MX records: {len(mx)}")
    if not mx:
        flag(10, f"{domain} has no MX records — cannot legitimately send/receive company mail")
    spf = [t for t in dig("TXT", domain) if "v=spf1" in t]
    dmarc = dig("TXT", f"_dmarc.{domain}")
    print(f"  SPF: {'yes' if spf else 'no'} | DMARC: {'yes' if dmarc else 'no'}")
    if mx and not spf:
        flag(8, f"{domain} sends mail with no SPF record")
    if mx and not dmarc:
        flag(8, f"{domain} has no DMARC policy — trivially spoofable")
    if real:
        real = registrable(real.strip().lower())
        ratio = SequenceMatcher(None, domain, real).ratio()
        print(f"  compared to real domain {real}: similarity {ratio:.2f}")
        if domain != real and ratio > 0.72:
            flag(35, f"{domain} is a LOOK-ALIKE of the real {real} (similarity {ratio:.2f})")
        elif domain != real:
            flag(5, f"sender domain {domain} is not the company's known domain {real}")

def check_url(url):
    print(f"\n== URL: {url} ==")
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if not host:
        flag(10, "URL has no parseable host")
        return
    if "xn--" in host:
        flag(20, f"{host} uses punycode — classic homograph spoofing")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        flag(25, "URL host is a raw IP address, not a domain")
    if "@" in url.split("://", 1)[-1].split("/")[0]:
        flag(20, "URL contains '@' before the host — hides the real destination")
    if host in SHORTENERS:
        flag(12, f"{host} is a URL shortener — real destination hidden")
    tld = "." + host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        flag(8, f"{tld} is a high-abuse TLD")
    subs = host.split(".")[:-2]
    if len(subs) >= 2:
        flag(8, f"{host} stacks {len(subs)} subdomains — brand-stuffing pattern")
    reg = registrable(host)
    if host != reg and len(subs) == 1 and len(subs[0]) > 3:
        print(f"  note: real destination domain is {reg} (subdomain: {subs[0]})")
    check_domain(reg)

def check_careers(real_domain, role):
    """Cross-check the role against the company's REAL careers pages.
    The single highest-signal verification: if the role is not on the
    real company's own site/ATS, the posting is fake regardless of score.
    Conservative: unverifiable pages score nothing."""
    print(f"\n== CAREERS CROSS-CHECK: {role!r} on {real_domain} ==")
    role_words = [w for w in re.split(r"[^a-z0-9]+", role.lower()) if len(w) > 2]
    paths = ["", "/careers", "/jobs", "/careers/jobs", "/join-us",
             "/about/careers", "/company/careers", "/work-with-us"]
    fetched = 0
    for path in paths:
        url = f"https://{real_domain}{path}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "scam-check/1.0"})
            with urllib.request.urlopen(req, timeout=12) as r:
                final_url = r.geturl()
                body = r.read(600_000).decode("utf-8", "ignore").lower()
            fetched += 1
            text_only = re.sub(r"<[^>]+>", " ", body)
            hits = sum(1 for w in role_words if w in text_only)
            need = len(role_words) if len(role_words) <= 3 else len(role_words) - 1
            if role_words and hits >= need:
                print(f"  role keywords found on {final_url} ({hits}/{len(role_words)} words)")
                print("  careers check: role appears on the real company's site")
                return
        except Exception:
            continue
    if fetched == 0:
        print("  careers pages could not be fetched — verify manually on the real site")
        return
    flag(20, f"role '{role}' NOT found on {real_domain}'s own careers pages "
             f"({fetched} pages checked) — real companies post real roles on their own site")
    print(f"  careers check: role NOT found on the real site ({fetched} pages checked)")

def check_text(path):
    print(f"\n== TEXT: {path} ==")
    try:
        text = open(path, encoding="utf-8", errors="ignore").read()
    except Exception as e:
        print(f"  could not read file: {e}")
        return
    low = text.lower()
    hits = 0
    for pattern, points, label in TEXT_FLAGS:
        if re.search(pattern, low):
            flag(points, f"text: {label}")
            hits += 1
    print(f"  red-flag phrases matched: {hits}")

def main():
    ap = argparse.ArgumentParser(description="Job-posting / phishing scam checker")
    ap.add_argument("--domain")
    ap.add_argument("--email", help="sender email address")
    ap.add_argument("--url")
    ap.add_argument("--text", help="file containing the posting/email text")
    ap.add_argument("--real", "--real-domain", dest="real",
                    help="the company's REAL domain, for look-alike comparison")
    ap.add_argument("--role", help="job title — cross-checked against the "
                    "real company's own careers pages (needs --real)")
    ap.add_argument("--json", action="store_true",
                    help="append a machine-readable JSON verdict block (for agents)")
    a = ap.parse_args()
    if not any([a.domain, a.email, a.url, a.text]):
        ap.print_help(); sys.exit(2)
    if a.email:
        dom = a.email.split("@")[-1].strip().lower()
        print(f"Sender email domain: {dom}")
        if dom in FREE_MAIL:
            if a.real and dom != registrable(a.real.strip().lower()):
                flag(20, f"sender recruits for a company from a FREE mailbox ({dom}) — "
                         "real recruiters email from the company domain")
            else:
                flag(8, f"sender uses a free mailbox ({dom})")
            print("  free mailbox: YES")
        check_domain(dom, a.real)
    if a.domain:
        check_domain(a.domain, a.real)
    if a.url:
        check_url(a.url)
    if a.text:
        check_text(a.text)
    if a.role and a.real:
        check_careers(registrable(a.real.strip().lower()), a.role)
    total = sum(p for p, _ in findings)
    print("\n== EVIDENCE ==")
    for p, e in sorted(findings, key=lambda x: -x[0]):
        print(f"  [+{p}] {e}")
    if not findings:
        print("  (no red flags found by the automated checks)")
    verdict = ("LIKELY SCAM" if total >= 45 else
               "SUSPICIOUS — verify on the company's real careers page before engaging" if total >= 20 else
               "NO AUTOMATED RED FLAGS — still confirm the posting on the company's real site")
    print(f"\nRISK SCORE: {total}  →  {verdict}")
    print("Reminder: a clean score is not proof. Scammers copy real postings; "
          "the ground truth is always the company's own careers page + a "
          "web search for '<company> scam alert'.")
    if a.json:
        level = ("likely_scam" if total >= 45 else
                 "suspicious" if total >= 20 else "no_automated_flags")
        print("\n== JSON ==")
        print(json.dumps({
            "score": total,
            "verdict": level,
            "findings": [{"points": p, "evidence": e}
                         for p, e in sorted(findings, key=lambda x: -x[0])],
            "ground_truth_rule": "confirm the role exists on the company's "
                                 "real careers page before engaging",
        }, indent=2))
    sys.exit(2 if total >= 45 else 1 if total >= 20 else 0)

if __name__ == "__main__":
    main()
