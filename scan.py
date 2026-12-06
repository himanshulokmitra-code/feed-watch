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
    {"name": "...", "type": "mercedes"},
    {"name": "...", "type": "workday", "tenant": "nvidia", "wd": "wd5", "site": "NVIDIAExternalCareerSite", "matches_only": true},
    {"name": "...", "type": "amazon", "matches_only": true},
    {"name": "...", "type": "workable", "account": "origin-10x"}
  ]
  "matches_only": keep only postings whose title matches (for employers with hundreds of unrelated roles).
  "country_only": the site lists only jobs in that country (no country in the location text).
  "match_all": count every posting as a match (the source query already filters, e.g. Accenture).
}

Output: docs/data.enc - the whole job list (also the state for the next scan),
AES-256-GCM with a key derived from the passphrase by PBKDF2-SHA256. The page
docs/index.html asks for the passphrase and decrypts it in the browser.
"""
import base64, datetime, email.utils, html, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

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

def _get(url, timeout=60, tries=5):
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:   # Eightfold answers 429 when paged quickly
            if e.code not in (429, 503) or attempt == tries - 1:
                raise
            time.sleep(20 * (attempt + 1))

def oracle_hcm(src, country):
    host, site, out, offset = src["host"].rstrip("/"), src["site"], [], 0
    while True:
        url = (f"{host}/hcmRestApi/resources/latest/recruitingCEJobRequisitions?onlyData=true"
               f"&expand=requisitionList.secondaryLocations&finder=findReqs;siteNumber={site},"
               + (f"locationId={src['location_id']}," if src.get("location_id") else "") +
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

def _post(url, body, timeout=60, tries=6):
    data = json.dumps(body).encode()
    for attempt in range(tries):
        req = urllib.request.Request(url, data=data, headers={**UA, "Content-Type": "application/json",
                                                              "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:   # Workday answers 429 when called too fast
            if e.code not in (422, 429, 503) or attempt == tries - 1:   # NXP's Workday throttles with 422
                raise
            time.sleep(20 * (attempt + 1))

def _ago(text):
    """Workday's 'Posted 3 Days Ago' -> ISO date (approximate; '30+' -> 30)."""
    t, today = (text or "").lower(), datetime.datetime.now(IST).date()
    if "today" in t: n = 0
    elif "yesterday" in t: n = 1
    else:
        m = re.search(r"(\d+)", t)
        if not m: return ""
        n = int(m.group(1))
    return (today - datetime.timedelta(days=n)).isoformat()

def workday(src, country):
    """src: tenant, wd (e.g. "wd5"), site; or host when the site has no wdN part (NXP).
    The country filter is found in the site's own facets."""
    base = src.get("host") or f"https://{src['tenant']}.{src['wd']}.myworkdayjobs.com"
    api = f"{base}/wday/cxs/{src['tenant']}/{src['site']}/jobs"
    first = _post(api, {"appliedFacets": {}, "limit": 1, "offset": 0, "searchText": ""})
    # prefer a country-level value ("India"); else every location value naming the country
    exact, partial = {}, {}
    def walk(facets):
        for f in facets:
            for v in f.get("values", []):
                if "values" in v:
                    walk([v]); continue
                d = v.get("descriptor", "")
                if d.strip() == country: exact.setdefault(f["facetParameter"], []).append(v["id"])
                elif re.search(r"\b" + re.escape(country) + r"\b", d) and "location" in f["facetParameter"].lower():
                    partial.setdefault(f["facetParameter"], []).append(v["id"])
    walk(first.get("facets", []))
    if exact:
        facets = {k: v for k, v in exact.items()}
    elif partial:   # use the facet with the most values (usually "locations")
        k = max(partial, key=lambda k: len(partial[k])); facets = {k: partial[k]}
    else:
        return []
    out, offset, total = [], 0, None
    while True:
        page = _post(api, {"appliedFacets": facets, "limit": 20, "offset": offset, "searchText": ""})
        if total is None: total = page.get("total", 0)   # Workday sends the total on the first page only
        posts = page.get("jobPostings", [])
        for p in posts:
            jid = (p.get("bulletFields") or [p["externalPath"].rsplit("_", 1)[-1]])[0]
            out.append({"id": jid, "title": p["title"], "location": p.get("locationsText", ""),
                        "posted": _ago(p.get("postedOn")), "url": f"{base}/en-US/{src['site']}{p['externalPath']}"})
        offset += len(posts)
        if not posts or offset >= total or offset >= 2000:
            return out
        time.sleep(2)

def amazon(src, country):
    code = {"India": "IND"}.get(country, country)
    out, offset = [], 0
    while True:
        q = urllib.parse.urlencode({"country": code, "result_limit": 100, "offset": offset, "sort": "recent",
                                    "base_query": src.get("query", "")})
        d = _get("https://www.amazon.jobs/en/search.json?" + q)
        for j in d["jobs"]:
            try: posted = datetime.datetime.strptime(" ".join(j["posted_date"].split()), "%B %d, %Y").date().isoformat()
            except ValueError: posted = ""
            out.append({"id": j["id_icims"], "title": j["title"], "location": j.get("normalized_location", ""),
                        "posted": posted, "url": "https://www.amazon.jobs" + j["job_path"]})
        offset += len(d["jobs"])
        if not d["jobs"] or offset >= d.get("hits", 0) or offset >= 5000:
            return out

def workable(src, country):
    out, token = [], None
    while True:
        body = {"query": "", "location": [], "department": [], "worktype": [], "remote": []}
        if token: body["token"] = token
        d = _post(f"https://apply.workable.com/api/v3/accounts/{src['account']}/jobs", body)
        for j in d.get("results", []):
            locs = j.get("locations") or [j.get("location") or {}]
            if any(l.get("country") == country for l in locs):
                out.append({"id": j["shortcode"], "title": j["title"],
                            "location": "; ".join(", ".join(x for x in (l.get("city"), l.get("country")) if x) for l in locs),
                            "posted": (j.get("published") or "")[:10],
                            "url": f"https://apply.workable.com/{src['account']}/j/{j['shortcode']}/"})
        token = d.get("nextPage")
        if not token or not d.get("results"):
            return out

BROWSER_UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                            "(KHTML, like Gecko) Chrome/131.0 Safari/537.36", "Accept": "text/html"}

def _html(url, timeout=60, browser=True):
    # Neurealm refuses anything that doesn't look like a browser; Ayar's Cloudflare refuses a fake one
    with urllib.request.urlopen(urllib.request.Request(url, headers=BROWSER_UA if browser else UA), timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

def _multipart(url, fields, timeout=60):
    """POST form fields as multipart/form-data (Accenture and Zwayam want it)."""
    b = "----feedwatch" + os.urandom(8).hex()
    body = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items())
    body += f"--{b}--\r\n"
    req = urllib.request.Request(url, data=body.encode(), headers={**UA, "Content-Type": f"multipart/form-data; boundary={b}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)

def accenture(src, country):
    """Accenture lists ~25k jobs in India, so search only for src['queries'].
    Put each query in double quotes: unquoted words also match the description and return 10k jobs."""
    rows = {}
    for q in src.get("queries", ['"embedded"']):
        start = 0
        while True:
            d = _multipart("https://www.accenture.com/api/accenture/elastic/findjobs", {
                "startIndex": start, "maxResultSize": 100, "jobKeyword": q, "jobCountry": country,
                "jobLanguage": "en", "countrySite": "in-en", "sortBy": 0, "totalHits": "true", "jobFilters": "[]"})
            data = d.get("data") or []
            for j in data:
                url = (j.get("jobDetailUrl") or "").replace("{0}", "in-en")
                m = re.search(r"id=([^&]+)", url)
                jid = m.group(1) if m else url
                loc = j.get("location")
                rows[jid] = {"id": jid, "title": j.get("title", ""),
                             "location": ", ".join(loc) if isinstance(loc, list) else (loc or country),
                             "posted": (j.get("postedDate") or j.get("updateDate") or "")[:10], "url": url}
            start += len(data)
            total = (d.get("totalHits") or {}).get("total", 0) if isinstance(d.get("totalHits"), dict) else d.get("totalHits", 0)
            if not data or start >= min(total, 1000):
                break
    return list(rows.values())

def capgemini(src, country):
    code = {"India": "in-en"}.get(country, country)
    q = urllib.parse.urlencode({"page": 1, "size": 2000, "country_code": code, "brand": src.get("brand", "")})
    out = []
    for j in _get("https://cg-job-search-microservices.azurewebsites.net/api/job-search?" + q)["data"]:
        out.append({"id": j.get("ref") or j["id"], "title": j["title"], "location": j.get("location", ""),
                    "posted": (j.get("updated_at") or "")[:10], "url": j.get("apply_job_url", "")})
    return out

def zwayam(src, country):
    """Zwayam (Naukri) career sites: src domain + company_id (base64, as the site sends it)."""
    out, start = [], 0
    while True:
        crit = {"paginationStartNo": start, "selectedCall": "sort",
                "sortCriteria": {"name": "modifiedDate", "isAscending": False}, "anyOfTheseWords": ""}
        d = _multipart("https://public.zwayam.com/jobs/search", {"filterCri": json.dumps(crit),
                       "domain": src["domain"], "companyId": src["company_id"]})["data"]
        rows = d.get("data") or []
        for r in rows:
            s = r["_source"]
            loc = s.get("location") or s.get("locAgg") or ""
            if src.get("country_only") or country in loc:   # some sites give only the city
                ts = s.get("jobCreatedDate")
                out.append({"id": s.get("refNumber") or str(s["id"]), "title": s.get("jobTitle") or s.get("roles", ""),
                            "location": loc,
                            "posted": datetime.datetime.fromtimestamp(ts / 1000, IST).date().isoformat() if ts else "",
                            "url": f"https://{src['domain']}/"})   # the site's job links don't open directly
        start += len(rows)
        if not rows or not d.get("hasMoreData") or start >= 3000:
            return out
        time.sleep(0.5)

def peoplestrong(src, country):
    """PeopleStrong career sites (L&T). Optional src['org_prefix'] keeps one business unit."""
    out, offset = [], 0
    while True:
        d = _post(f"{src['host'].rstrip('/')}/api/cp/rest/altone/cp/jobs/v1?offset={offset}&limit=99", {})
        rows = d.get("response") or []
        for j in rows:
            if not (j.get("locationHierarchyComplete") or "").startswith(country):
                continue
            if src.get("org_prefix") and not (j.get("organizationUnit") or "").startswith(src["org_prefix"]):
                continue
            t = (j.get("jobTitle") or "").strip()
            out.append({"id": j.get("jobCode") or str(j["requisitionId"]), "title": t.title() if t.islower() else t,
                        "location": j.get("locationHierarchy", ""), "posted": j.get("jobPostedDate", ""),
                        "url": j.get("jobDetailUrl", "")})
        offset += len(rows)
        if not rows or offset >= d.get("totalRecords", 0):
            return out
        time.sleep(0.5)

def rippling(src, country):
    out, page = [], 0
    while True:
        d = _get(f"https://ats.rippling.com/api/v2/board/{src['board']}/jobs?page={page}&pageSize=100")
        items = d.get("items") or []
        for j in items:
            locs = j.get("locations") or []
            if any(l.get("country") == country for l in locs):
                out.append({"id": j["id"], "title": j["name"].strip(), "location": "; ".join(l.get("name", "") for l in locs),
                            "posted": "", "url": j["url"]})
        page += 1
        if not items or page >= d.get("totalPages", 1):
            return out

def page_json(src, country):
    """Job list embedded in a careers page as `<var> = [...]` (Ayar Labs / Paycor)."""
    m = re.search(re.escape(src["var"]) + r"\s*=\s*(\[.*?\]);", _html(src["page"], browser=False), re.S)
    if not m:
        raise ValueError(f"{src['var']} not found on page")
    out = []
    for j in json.loads(m.group(1)):
        if j.get("country") == country:
            out.append({"id": j["id"], "title": j["title"],
                        "location": ", ".join(x for x in (j.get("city"), j.get("country")) if x),
                        "posted": (j.get("datePosted") or "")[:10], "url": j.get("url", src["page"])})
    return out

def neurealm(src, country):
    h = _html("https://www.neurealm.com/about-us/openings/")
    out = []
    for card in re.findall(r'class="jobcard">(.*?)</a>', h, re.S):
        t = re.search(r'class="jobtitle">(.*?)</h4>', card, re.S)
        c = re.search(r'class="placecity">(.*?)</span>', card, re.S)
        u = re.search(r'href="([^"]*job-details[^"]*)"', card)
        d = re.search(r'class="date">(.*?)</p>', card)
        if not (t and u):
            continue
        code = re.search(r"job_code=([^&\"]+)", u.group(1))
        try: posted = datetime.datetime.strptime(d.group(1).strip(), "%d %b %Y").date().isoformat() if d else ""
        except ValueError: posted = ""
        out.append({"id": code.group(1) if code else u.group(1), "title": re.sub(r"\s+", " ", t.group(1)).strip(),
                    "location": c.group(1).strip() if c else "", "posted": posted,
                    "url": u.group(1).replace("&amp;", "&")})
    if not out:
        raise ValueError("no job cards found")
    return out

def successfactors(src, country):
    """SuccessFactors career sites (RMK): HTML search pages, 25 rows each. src host, country_code."""
    host, out, start, total = src["host"].rstrip("/"), [], 0, None
    while True:
        cc = f"&optionsFacetsDD_country={src['country_code']}" if src.get("country_code") else ""
        h = _html(f"{host}/search/?q={cc}&startrow={start}", browser=False)
        if total is None:
            m = re.search(r"Results <b>.*?</b>.*?<b>(\d+)</b>", h, re.S)
            total = int(m.group(1)) if m else 0
        rows = h.split('class="data-row')[1:]
        for r in rows:
            a = re.search(r'href="([^"]+)" class="jobTitle-link">(.*?)</a>', r, re.S) or \
                re.search(r'class="jobTitle-link" href="([^"]+)">(.*?)</a>', r, re.S)
            if not a: continue
            loc = re.search(r'class="jobLocation">\s*(.*?)\s*</span>', r, re.S)
            date = re.search(r'class="jobDate[^"]*">\s*(.*?)\s*</span>', r, re.S)
            try: posted = datetime.datetime.strptime(date.group(1).strip(), "%b %d, %Y").date().isoformat() if date else ""
            except ValueError: posted = ""
            path = a.group(1)
            out.append({"id": path.rstrip("/").rsplit("/", 1)[-1], "title": html.unescape(a.group(2).strip()),
                        "location": re.sub(r"\s+", " ", loc.group(1)).strip() if loc else "", "posted": posted,
                        "url": host + path})
        start += len(rows)
        if not rows or start >= total:
            return out

def rss(src, country):
    """Any RSS job feed. Optional src['title_has'] keeps items whose title contains it (e.g. ", IN)")."""
    import xml.etree.ElementTree as ET
    with urllib.request.urlopen(urllib.request.Request(src["url"], headers=UA), timeout=60) as r:
        root = ET.fromstring(r.read())
    out = []
    for it in root.iter("item"):
        t = (it.findtext("title") or "").strip()
        if src.get("title_has") and src["title_has"] not in t:
            continue
        link = (it.findtext("link") or "").strip()
        try: posted = email.utils.parsedate_to_datetime(it.findtext("pubDate")).date().isoformat()
        except Exception: posted = ""
        loc = ""
        m = re.search(r"\(([^()]*)\)\s*$", t)
        if src.get("title_has") and m:
            loc, t = m.group(1), t[:m.start()].strip()
        tl = [e.text for e in it if e.tag.endswith("location") or e.tag.endswith("city")]
        out.append({"id": (it.findtext("guid") or link).split("?")[0].rstrip("/").rsplit("/", 1)[-1], "title": t,
                    "location": loc or ", ".join(x for x in tl if x), "posted": posted, "url": link})
    return out

def jibe(src, country):
    """iCIMS Jibe career sites (Schneider). Akamai there refuses browser-like agents; UA is plain."""
    out, page = [], 1
    code = {"India": "IN"}.get(country, country)
    while True:
        d = _get(f"{src['host'].rstrip('/')}/api/jobs?location={urllib.parse.quote(country)}&page={page}&limit=100")
        jobs = d.get("jobs") or []
        for j in (x["data"] for x in jobs):
            if j.get("country_code") != code: continue
            try: posted = datetime.datetime.strptime(j.get("posted_date", ""), "%B %d, %Y").date().isoformat()
            except ValueError: posted = (j.get("create_date") or "")[:10]
            out.append({"id": j["req_id"], "title": j["title"], "location": j.get("full_location", ""), "posted": posted,
                        "url": f"{src['host'].rstrip('/')}/jobs/{j['slug']}"})
        if not jobs or page * 100 >= d.get("totalCount", 0):
            return out
        page += 1

def smartrecruiters(src, country):
    code = {"India": "in"}.get(country, country)
    out, offset = [], 0
    while True:
        d = _get(f"https://api.smartrecruiters.com/v1/companies/{src['company']}/postings?country={code}&limit=100&offset={offset}")
        for j in d.get("content", []):
            out.append({"id": j["id"], "title": j["name"], "location": (j.get("location") or {}).get("fullLocation", ""),
                        "posted": (j.get("releasedDate") or "")[:10],
                        "url": f"https://jobs.smartrecruiters.com/{src['company']}/{j['id']}"})
        offset += len(d.get("content", []))
        if not d.get("content") or offset >= d.get("totalFound", 0):
            return out

def eightfold(src, country):
    """Eightfold PCSX search (Infineon, Qualcomm): 10 per page."""
    host, out, start = src["host"].rstrip("/"), [], 0
    code = {"India": "IN"}.get(country, country)
    while True:
        q = urllib.parse.urlencode({"domain": src["domain"], "query": "", "location": country, "start": start})
        d = _get(f"{host}/api/pcsx/search?{q}")["data"]
        pos = d.get("positions") or []
        for j in pos:
            if not any(l.endswith(", " + code) for l in j.get("standardizedLocations") or []):
                continue
            ts = j.get("postedTs") or j.get("creationTs")
            out.append({"id": j.get("displayJobId") or str(j["id"]), "title": j["name"],
                        "location": "; ".join(j.get("locations") or []),
                        "posted": datetime.datetime.fromtimestamp(ts, IST).date().isoformat() if ts else "",
                        "url": host + j.get("positionUrl", "")})
        start += len(pos)
        if not pos or start >= d.get("count", 0) or start >= 3000:
            return out
        time.sleep(1.5)

def heading_links(src, country):
    """Plain careers page listing each job as <h2><a href=".../slug/">Title</a></h2> (JSR Dynamics).
    src: page, link_prefix (only links starting with it), location, skip (titles to ignore)."""
    h = _html(src["page"], browser=False)
    rows, skip = {}, {t.lower() for t in src.get("skip", [])}
    for url, title in re.findall(r'<h[1-4][^>]*>\s*<a href="([^"]+)"[^>]*>(.*?)</a>\s*</h[1-4]>', h, re.S):
        title = html.unescape(re.sub(r"<[^>]+>|\s+", " ", title)).strip()
        if not url.startswith(src["link_prefix"]) or title.lower() in skip or url.rstrip("/") == src["page"].rstrip("/"):
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")   # by title: the site reuses links
        rows[slug] = {"id": slug, "title": title, "location": src.get("location", ""), "posted": "", "url": url}
    if not rows:
        raise ValueError("no job headings found")
    return list(rows.values())

def avature(src, country):
    """Avature career sites (Harman): server-rendered search pages, 20 jobs each, worldwide."""
    host, out, off, seen = src["host"].rstrip("/"), {}, 0, set()
    while off < 3000:
        h = _html(f"{host}/en_US/careers/SearchJobs/?listFilterMode=1&jobRecordsPerPage=20&jobOffset={off}", timeout=30)
        blocks = h.split("article__header__text__title")[1:]
        links = set(re.findall(r'href="([^"]*JobDetail/[^"]+)"', h))
        print(f"  avature offset {off}: {len(blocks)} jobs, {len(links - seen)} new", flush=True)
        if not links - seen:   # page number ignored or end of list
            break
        seen |= links
        for b in blocks:
            a = re.search(r'href="([^"]*JobDetail/[^"]+)"[^>]*>(.*?)</a>', b, re.S)
            if not a: continue
            text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", b)))   # &nbsp; around the bullets
            m = re.search(r"Location: (.*?) • Ref # (\S+) • Date Posted: (\S+)", text)
            loc = m.group(1).strip() if m else ""
            if not (country in loc or loc.startswith("IN_")):   # Harman also writes "IN_Bangalore_..."
                continue
            try: posted = datetime.datetime.strptime(m.group(3), "%d-%b-%Y").date().isoformat() if m else ""
            except ValueError: posted = ""
            url = html.unescape(a.group(1))
            out[url] = {"id": url.rstrip("/").rsplit("/", 1)[-1], "title": html.unescape(re.sub(r"\s+", " ", a.group(2))).strip(),
                        "location": re.sub(r"^IN_|_HII$", "", loc).replace("_", " "), "posted": posted, "url": url}
        if not blocks:
            break
        off += len(blocks)
        time.sleep(1)
    if not seen:
        raise ValueError("no job list on the search page")
    return list(out.values())

READERS = {"oracle_hcm": oracle_hcm, "ashby": ashby, "lever": lever, "mercedes": mercedes,
           "workday": workday, "amazon": amazon, "workable": workable, "accenture": accenture,
           "capgemini": capgemini, "zwayam": zwayam, "peoplestrong": peoplestrong, "rippling": rippling,
           "page_json": page_json, "neurealm": neurealm, "successfactors": successfactors, "rss": rss,
           "jibe": jibe, "smartrecruiters": smartrecruiters, "eightfold": eightfold,
           "heading_links": heading_links, "avature": avature}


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

    only = {n.strip() for n in os.environ.get("FEED_ONLY", "").split(",") if n.strip()}
    for src in cfg["sources"]:
        name = src["name"]
        if only and name not in only:
            continue
        try:
            found = READERS[src["type"]](src, country)
        except Exception as e:  # one broken feed must not stop the rest
            state["sources"][name] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300], "checked": now.isoformat(timespec="minutes")}
            print(f"[{name}] FAILED: {e}", file=sys.stderr)
            continue
        # a company scanned for the first time: its current postings are the baseline, not "new"
        source_first = first_run or not state["sources"].get(name, {}).get("ok")
        seen = set()
        for j in found:
            title_l = j["title"].lower()
            hit = lambda words: any(re.search(r"\b" + re.escape(w), title_l) for w in words)
            match = bool(src.get("match_all")) or (hit(kw) and not hit(ex))
            if src.get("matches_only") and not match:   # big employers: keep only fitting titles
                continue
            key = f"{name}|{j['id']}"
            seen.add(key)
            old = state["jobs"].get(key)
            if old and old.get("posted"):
                j["posted"] = old["posted"]   # Workday only gives "N days ago"; keep the first estimate
            j.update(company=name, match=match,
                     first_seen=old["first_seen"] if old else now.isoformat(timespec="minutes"), closed_on=None,
                     baseline=old["baseline"] if old else source_first, last_seen=today)
            state["jobs"][key] = j
        for key, j in state["jobs"].items():
            if j["company"] == name and key not in seen and not j.get("closed_on"):
                j["closed_on"] = today
        state["sources"][name] = {"ok": True, "count": len(seen), "checked": now.isoformat(timespec="minutes")}
        print(f"[{name}] {len(found)} postings in {country}, {len(seen)} kept")

    # forget companies removed from the config (their status chip and their jobs)
    names = {src["name"] for src in cfg["sources"]}
    state["sources"] = {n: v for n, v in state["sources"].items() if n in names}
    state["jobs"] = {k: j for k, j in state["jobs"].items() if j["company"] in names}

    # forget jobs closed more than 30 days ago
    cutoff = (now.date() - datetime.timedelta(days=30)).isoformat()
    state["jobs"] = {k: j for k, j in state["jobs"].items() if not (j.get("closed_on") and j["closed_on"] < cutoff)}
    state["scanned"] = now.isoformat(timespec="minutes")
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    open(DATA, "w").write(encrypt(state, passphrase))
    print(f"saved {len(state['jobs'])} jobs")

if __name__ == "__main__":
    main()
