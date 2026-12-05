#!/usr/bin/env python3
"""Scan public careers feeds, keep a dated list of postings, write it encrypted.

Config comes from the FEED_CONFIG environment variable (JSON), the passphrase
from FEED_PASSPHRASE. Neither is stored in this repository.

FEED_CONFIG = {
  "country": "India",
  "keywords": ["embedded", "firmware", ...],      # title words that mark a match
  "exclude": ["sap", "finance", ...],              # title words that cancel a match
  "sources": [
    {"name": "...", "type": "oracle_hcm", "host": "https://xxx.oraclecloud.com", "site": "Aerospace"},
    {"name": "...", "type": "ashby", "board": "applied"},
    {"name": "...", "type": "lever", "board": "acronaviation"},
    {"name": "...", "type": "mercedes"}
  ]
}

Output: docs/data.enc - the whole job list (also the state for the next scan),
AES-256-GCM with a key derived from the passphrase by PBKDF2-SHA256. The page
docs/index.html asks for the passphrase and decrypts it in the browser.
"""
import base64, datetime, json, os, re, sys, urllib.parse, urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "docs", "data.enc")
ITERATIONS = 600_000
UA = {"User-Agent": "Mozilla/5.0 (feed-watch)"}
IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))


# ---------- encryption (format must match docs/index.html) ----------

def _key(passphrase, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(passphrase.encode())

def encrypt(obj, passphrase):
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(passphrase, salt, ITERATIONS)).encrypt(iv, json.dumps(obj).encode(), None)
    b = lambda x: base64.b64encode(x).decode()
    return json.dumps({"v": 1, "iter": ITERATIONS, "salt": b(salt), "iv": b(iv), "ct": b(ct)})

def decrypt(text, passphrase):
    d = json.loads(text)
    u = base64.b64decode
    key = _key(passphrase, u(d["salt"]), d["iter"])
    return json.loads(AESGCM(key).decrypt(u(d["iv"]), u(d["ct"]), None))


# ---------- feed readers: each returns a list of job dicts ----------

def _get(url, timeout=60):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return json.load(r)

def oracle_hcm(src, country):
    host, site, out, offset = src["host"].rstrip("/"), src["site"], [], 0
    while True:
        url = (f"{host}/hcmRestApi/resources/latest/recruitingCEJobRequisitions?onlyData=true"
               f"&expand=requisitionList.secondaryLocations&finder=findReqs;siteNumber={site},"
               f"limit=200,offset={offset},sortBy=POSTING_DATES_DESC")
        item = _get(url)["items"][0]
        reqs = item.get("requisitionList", [])
        for r in reqs:
            locs = [r.get("PrimaryLocation") or ""] + [s.get("Name") or "" for s in r.get("secondaryLocations", [])]
            if any(country in l for l in locs):
                out.append({"id": str(r["Id"]), "title": r["Title"], "location": "; ".join(l for l in locs if l),
                            "posted": (r.get("PostedDate") or "")[:10],
                            "url": f"{host}/hcmUI/CandidateExperience/en/sites/{site}/job/{r['Id']}"})
        offset += len(reqs)
        if not reqs or offset >= item.get("TotalJobsCount", 0):
            return out

def ashby(src, country):
    out = []
    for j in _get(f"https://api.ashbyhq.com/posting-api/job-board/{src['board']}")["jobs"]:
        addr = (j.get("address") or {}).get("postalAddress") or {}
        locs = [j.get("location") or ""] + [s.get("location") or "" for s in j.get("secondaryLocations", [])]
        if addr.get("addressCountry") == country or any(country in l for l in locs):
            out.append({"id": j["id"], "title": j["title"], "location": "; ".join(l for l in locs if l),
                        "posted": (j.get("publishedAt") or "")[:10], "url": j["jobUrl"]})
    return out

COUNTRY_CODES = {"India": "IN"}

def lever(src, country):
    out, code = [], COUNTRY_CODES.get(country, country)
    for j in _get(f"https://api.lever.co/v0/postings/{src['board']}?mode=json"):
        if j.get("country") == code:
            posted = datetime.datetime.fromtimestamp(j["createdAt"] / 1000, IST).date().isoformat() if j.get("createdAt") else ""
            out.append({"id": j["id"], "title": j["text"], "location": j["categories"].get("location", ""),
                        "posted": posted, "url": j["hostedUrl"]})
    return out

def mercedes(src, country):
    rows, first = {}, 1
    fields = ["PositionID", "PositionTitle", "PositionURI", "PositionLocation.CountryName",
              "PositionLocation.CityName", "PublicationStartDate"]
    while True:
        data = {"LanguageCode": "EN", "SearchParameters": {"FirstItem": first, "CountItem": 500,
                "MatchedObjectDescriptor": fields}, "SearchCriteria": []}
        res = _get("https://jobs.api.mercedes-benz.com/search?data=" + urllib.parse.quote(json.dumps(data)))["SearchResult"]
        items = res.get("SearchResultItems", [])
        for i in items:
            m = i["MatchedObjectDescriptor"]
            locs = m.get("PositionLocation", [])
            if any(l.get("CountryName") == country for l in locs):
                rows[m["PositionID"].upper()] = {
                    "id": m["PositionID"].upper(), "title": m["PositionTitle"],
                    "location": "; ".join(sorted({l.get("CityName", "") for l in locs if l.get("CountryName") == country})),
                    "posted": (m.get("PublicationStartDate") or "")[:10], "url": m["PositionURI"]}
        first += len(items)
        if not items or first > res.get("SearchResultCountAll", 0):
            return list(rows.values())

READERS = {"oracle_hcm": oracle_hcm, "ashby": ashby, "lever": lever, "mercedes": mercedes}


# ---------- merge with the previous scan ----------

def main():
    cfg = json.loads(os.environ["FEED_CONFIG"])
    passphrase = os.environ["FEED_PASSPHRASE"]
    country = cfg.get("country", "India")
    kw = [k.lower() for k in cfg.get("keywords", [])]
    ex = [k.lower() for k in cfg.get("exclude", [])]
    now = datetime.datetime.now(IST)
    today = now.date().isoformat()

    state = {"jobs": {}, "sources": {}}
    if os.path.exists(DATA):
        state = decrypt(open(DATA).read(), passphrase)
    first_run = not state["jobs"]

    for src in cfg["sources"]:
        name = src["name"]
        try:
            found = READERS[src["type"]](src, country)
        except Exception as e:  # one broken feed must not stop the rest
            state["sources"][name] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300], "checked": now.isoformat(timespec="minutes")}
            print(f"[{name}] FAILED: {e}", file=sys.stderr)
            continue
        seen = set()
        for j in found:
            key = f"{name}|{j['id']}"
            seen.add(key)
            old = state["jobs"].get(key)
            title_l = j["title"].lower()
            hit = lambda words: any(re.search(r"\b" + re.escape(w), title_l) for w in words)
            j.update(company=name, match=hit(kw) and not hit(ex),
                     first_seen=old["first_seen"] if old else now.isoformat(timespec="minutes"), closed_on=None,
                     baseline=old["baseline"] if old else first_run, last_seen=today)
            state["jobs"][key] = j
        for key, j in state["jobs"].items():
            if j["company"] == name and key not in seen and not j.get("closed_on"):
                j["closed_on"] = today
        state["sources"][name] = {"ok": True, "count": len(found), "checked": now.isoformat(timespec="minutes")}
        print(f"[{name}] {len(found)} postings in {country}")

    # forget jobs closed more than 30 days ago
    cutoff = (now.date() - datetime.timedelta(days=30)).isoformat()
    state["jobs"] = {k: j for k, j in state["jobs"].items() if not (j.get("closed_on") and j["closed_on"] < cutoff)}
    state["scanned"] = now.isoformat(timespec="minutes")
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    open(DATA, "w").write(encrypt(state, passphrase))
    print(f"saved {len(state['jobs'])} jobs")

if __name__ == "__main__":
    main()
