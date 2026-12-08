import socket, os, io, json, time, hmac, base64, hashlib, secrets
from urllib.parse import urlencode
from datetime import date, datetime, timedelta, timezone
import qrcode, qrcode.image.svg
from upstash_redis import Redis
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Header, Request, Depends
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.middleware.gzip import GZipMiddleware
from openpyxl import Workbook
load_dotenv()
if os.getenv("VERCEL") and not os.getenv("SECRET_KEY"): raise RuntimeError("Set SECRET_KEY")
SECRET = os.getenv("SECRET_KEY", "local-dev-only").encode()
ADMIN_ID, ADMIN_PASS = os.getenv("ADMIN_ID", "ADMIN@aptech"), os.getenv("ADMIN_PASS", "admin@123")
if os.getenv("VERCEL") and not os.getenv("ADMIN_PASS"): raise RuntimeError("Set ADMIN_PASS")
TIMINGS = ("09:00-11:00", "11:00-13:00", "15:00-17:00", "17:00-19:00", "19:00-21:00")
def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception: return "127.0.0.1"
if not os.getenv("VERCEL"): print(f"\n  Open on phone (same WiFi): http://{lan_ip()}:8000\n")
db = Redis(url=os.environ["UPSTASH_REDIS_REST_URL"], token=os.environ["UPSTASH_REDIS_REST_TOKEN"])
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware, minimum_size=800)
HERE, PKT = os.path.dirname(os.path.abspath(__file__)), timezone(timedelta(hours=5))
# kind: required fields, optional fields
KINDS = {"courses": ("", ""),
 "students": ("name email course batch status", "phone guardian password"),
 "batches": ("timing days faculty type start semester status", "classes"),
 "staff": ("name roles timing joined status", "phone resigned password")}

@app.middleware("http")
async def headers(r, call_next):
    res = await call_next(r)
    res.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                        "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Cross-Origin-Opener-Policy": "same-origin",
                        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()"})
    if r.url.path.startswith("/api"): res.headers["Cache-Control"] = "no-store"
    return res

def fail(m, c=400): raise HTTPException(c, m)
def get(k, i):
    v = db.hget(k, i); return json.loads(v) if v else None
def table(k): return {i: json.loads(v) for i, v in sorted(db.hgetall(k).items())}
def sign(s): return hmac.new(SECRET, s.encode(), hashlib.sha256).hexdigest()
def hashpw(p, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100000).hex()
def checkpw(p, h): return hmac.compare_digest(hashpw(p, h.split("$")[0]), h)
def clean(r): return {k: v for k, v in r.items() if k != "password"}
def throttle(i, lim=10):
    i = i[:80]; n = db.incr("tries:" + i)
    if n == 1: db.expire("tries:" + i, 300)
    if n > lim: fail("Too many attempts. Wait 5 minutes.", 429)

def user(authorization: str = Header("")):
    try:
        body, sig = authorization.removeprefix("Bearer ").split(".")
        assert hmac.compare_digest(sig, sign(body))
        u = json.loads(base64.urlsafe_b64decode(body)); assert u["exp"] > time.time()
    except Exception: fail("Please log in again", 401)
    if u["kind"] == "admin": u["roles"] = ["admin"]
    else:
        r = get(u["kind"], u["id"])
        if not r or r["status"] == "inactive": fail("Account disabled", 401)
        u["rec"], u["roles"] = r, r.get("roles", ["student"])
    return u
def admin(u=Depends(user)):
    if "admin" not in u["roles"]: fail("Admin only", 403)
def own(u, bid, read=False):
    b = get("batches", bid)
    if not b: fail("Batch not found", 404)
    ok = "admin" in u["roles"] or ("faculty" in u["roles"] and b["faculty"] == u["id"]) or (read and "councellor" in u["roles"])
    if not ok: fail("Not your batch", 403)
    return b

@app.post("/api/login")
def login(d: dict, request: Request):
    i, p = str(d.get("id", "")).strip(), str(d.get("password", ""))
    throttle("ip:" + (request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "x")), 40)
    throttle(i)
    kind = None
    if i == ADMIN_ID and hmac.compare_digest(p.encode(), ADMIN_PASS.encode()): kind = "admin"
    else:
        for k in ("staff", "students"):
            r = get(k, i)
            if not r and k == "students":
                r = next((s for s in table(k).values() if s["email"].lower() == i.lower()), None)
            if r and r["status"] != "inactive" and checkpw(p, r["password"]):
                kind, i = k, r["id"]; break
    if not kind: fail("Wrong ID or password", 401)
    db.delete("tries:" + str(d.get("id", "")).strip())
    body = base64.urlsafe_b64encode(json.dumps({"id": i, "kind": kind, "exp": time.time() + 36000}).encode()).decode()
    return {"token": body + "." + sign(body)}

@app.get("/api/me")
def me(u=Depends(user)):
    out = {"kind": u["kind"], "roles": u["roles"], "me": clean(u.get("rec", {"name": "Administrator"}))}
    if u["kind"] == "students":
        b = get("batches", u["rec"]["batch"]) or {}
        out["batch"] = b; out["faculty"] = (get("staff", b.get("faculty", "")) or {}).get("name", "")
        return out
    data = {k: [clean(r) for r in table(k).values()] for k in KINDS}
    if "admin" not in u["roles"]:
        coun = "councellor" in u["roles"]
        data["batches"] = [b for b in data["batches"] if coun or ("faculty" in u["roles"] and b["faculty"] == u["id"])]
        mine = {b["id"] for b in data["batches"]}
        data["students"] = [s for s in data["students"] if s["batch"] in mine]
        data["staff"] = [{k: x[k] for k in ("id", "name", "roles")} for x in data["staff"]] if coun else []
    out["data"] = data
    return out

@app.post("/api/password")
def password(d: dict, u=Depends(user)):
    if u["kind"] == "admin": fail("Change ADMIN_PASS in .env")
    throttle("pw:" + u["id"])
    r = u["rec"]
    if not checkpw(str(d.get("old", "")), r["password"]): fail("Current password is wrong")
    if len(str(d.get("new", ""))) < 6: fail("Minimum 6 characters")
    r["password"] = hashpw(str(d["new"])); db.hset(u["kind"], u["id"], json.dumps(r))
    return {"ok": True}

@app.post("/api/save/{kind}", dependencies=[Depends(admin)])
def save(kind: str, d: dict, new: bool = False):
    if kind not in KINDS: fail("Unknown", 404)
    i = str(d.get("id", "")).strip()
    if not i or "|" in i: fail("Valid ID required")
    old = get(kind, i)
    if new and old: fail("Already exists")
    row = {"id": i}
    req, opt = KINDS[kind]
    for f in (req + " " + opt).split():
        v = d.get(f, "")
        v = [str(x) for x in v] if isinstance(v, list) else str(v).strip()
        if not v and f in req.split(): fail(f + " is required")
        if f == "password": v = hashpw(v) if v else (old or {}).get(f) or fail("Password required")
        row[f] = v
    if kind == "batches":
        if row["timing"] not in TIMINGS: fail("Choose a valid batch timing")
        row["classes"] = row.get("classes") or "12"
        if not (row["classes"].isdigit() and 1 <= int(row["classes"]) <= 200): fail("Total classes must be 1 to 200")
    db.hset(kind, i, json.dumps(row)); return {"ok": True}

@app.delete("/api/delete/{kind}/{i:path}", dependencies=[Depends(admin)])
def delete(kind: str, i: str):
    if kind not in KINDS: fail("Unknown", 404)
    link = {"courses": ("students", "course"), "staff": ("batches", "faculty"), "batches": ("students", "batch")}.get(kind)
    if link and any(r[link[1]] == i for r in table(link[0]).values()): fail(f"In use by {link[0]}")
    db.hdel(kind, i); return {"ok": True}

def today(): return datetime.now(PKT)
def slot(): return int(time.time() // 300)
def qr_token(k, w): return sign(f"qr|{k}|{w}")[:20]
def sessions(bid): return {k: json.loads(v) for k, v in db.hgetall("sessions").items() if k.rsplit("|", 1)[0] == bid}

@app.post("/api/session/{bid:path}")
def start(bid: str, u=Depends(user)):
    b, t = own(u, bid), today()
    h, m = map(int, b["timing"].split("-")[1].split(":"))
    end = t.replace(hour=h, minute=m, second=0, microsecond=0).timestamp()
    if end <= time.time() + 600: end = time.time() + 7200  # outside class time: stay open 2 hours
    key = f"{bid}|{t.date()}"; old = get("sessions", key)
    if old and time.time() < old["end"]: return {"ok": True}
    roster = [s["id"] for s in table("students").values() if s["batch"] == bid and s["status"] == "active"]
    db.hset("sessions", key, json.dumps({"end": end, "roster": roster}))
    return {"ok": True}

@app.get("/api/live/{bid:path}")
def live(bid: str, request: Request, u=Depends(user)):
    own(u, bid)
    key = f"{bid}|{today().date()}"
    s = get("sessions", key)
    if not s or time.time() >= s["end"]: return {"open": False}
    base = os.getenv("PUBLIC_URL", "").rstrip("/") or str(request.base_url).rstrip("/")
    if not os.getenv("PUBLIC_URL") and request.url.hostname in ("localhost", "127.0.0.1", "::1"): base = f"http://{lan_ip()}:{request.url.port or 8000}"
    if os.getenv("VERCEL"): base = base.replace("http://", "https://", 1)
    url = base + "/students/attendance?" + urlencode({"k": key, "t": qr_token(key, slot())})
    img = qrcode.make(url, image_factory=qrcode.image.svg.SvgPathImage, border=4)
    names, here = table("students"), db.smembers("present:" + key)
    return {"open": True, "qr": base64.b64encode(img.to_string()).decode(), "left": 300 - int(time.time() % 300),
            "students": [[i, names.get(i, {}).get("name", i), "P" if i in here else "Waiting"] for i in s["roster"]]}

@app.post("/api/mark")
def mark(d: dict, u=Depends(user)):
    if u["kind"] != "students" or u["rec"]["status"] != "active": fail("Only active students", 403)
    key, tok = str(d.get("k", "")), str(d.get("t", ""))
    s = get("sessions", key)
    if not s or time.time() >= s["end"]: fail("Attendance is closed")
    ok = [qr_token(key, slot())] + ([qr_token(key, slot() - 1)] if time.time() % 300 < 60 else [])
    if tok not in ok: fail("QR expired. Scan the new QR.")
    if u["id"] not in s["roster"]: fail("You are not in this class")
    if d.get("present") is not True: fail("Tick the checkbox")
    db.sadd("present:" + key, u["id"]); return {"ok": True}

def presence(keys):
    p = db.pipeline()
    for k in keys: p.smembers("present:" + k)
    return dict(zip(keys, p.exec() if keys else []))

def build(bid, a: date, z: date):
    if not 0 <= (z - a).days <= 92: fail("Range up to 3 months")
    days = [str(a + timedelta(n)) for n in range((z - a).days + 1)]
    ses = sessions(bid); pres = presence([k for k in ses if k.rsplit("|", 1)[1] in days])
    rows = []
    for st in table("students").values():
        if st["batch"] != bid: continue
        marks = []
        for d in days:
            k = f"{bid}|{d}"; s = ses.get(k)
            marks.append("NC" if not s else "P" if st["id"] in pres[k] else "A" if st["id"] in s["roster"] and time.time() >= s["end"] else "-")
        p, t = marks.count("P"), marks.count("P") + marks.count("A")
        rows.append([st["id"], st["name"], t, p, f"{round(100*p/t)}%" if t else "-"] + marks)
    return {"head": ["Student ID", "Student Name", "Total Classes", "Present", "Attendance"] + days, "rows": rows,
            "conducted": any(f"{bid}|{d}" in ses for d in days)}

@app.get("/api/report")
def report(batch: str, start: date, end: date, u=Depends(user)):
    own(u, batch); return build(batch, start, end)

TIME_LABEL = {"09:00-11:00": "9-11 AM", "11:00-13:00": "11-1 PM", "15:00-17:00": "3-5 PM", "17:00-19:00": "5-7 PM", "19:00-21:00": "7-9 PM"}

def attendance_sheet(bt, fac, course, rows, days, a: date, z: date):
    """Aptech 'Daily Attendence Sheet' layout. rows = [(id, name, course, [mark per day])]"""
    from openpyxl.styles import Font, Alignment, Border, Side
    from openpyxl.worksheet.properties import PageSetupProperties
    from openpyxl.utils import get_column_letter as L
    wb = Workbook(); ws = wb.active
    tl, dy = TIME_LABEL.get(bt["timing"], bt["timing"]), bt.get("days", "")
    ws.title = "".join(c for c in f"{z:%b %y}".upper() + f" {course}({bt['id']}) {dy}({tl.split()[0]})" if c not in "[]:*?/\\")[:31]
    thin = Side(style="thin"); box = Border(left=thin, right=thin, top=thin, bottom=thin)
    mid = Alignment(horizontal="center", vertical="center", wrap_text=True)
    n = max(13, len(days)); last = 4 + n; nrows = max(21, len(rows)) + 1
    def put(r, c, v="", sz=14, al=mid, color=None):
        x = ws.cell(r, c, v); x.font = Font(name="Arial Black", size=sz, bold=True, color=color); x.alignment = al; x.border = box
        if isinstance(v, str): x.data_type = "s"  # never let a name become a formula
    def span(r, c1, c2, v, sz=14, al=mid):
        for c in range(c1, c2 + 1): put(r, c, "", sz)
        put(r, c1, v, sz, al); ws.merge_cells(start_row=r, start_column=c1, end_row=r, end_column=c2)
    for r in range(1, 7 + nrows + 10): ws.row_dimensions[r].height = 44.1
    for c, w in zip("ABCD", (9, 26, 55, 26)): ws.column_dimensions[c].width = w
    for c in range(5, last + 1): ws.column_dimensions[L(c)].width = 16
    multi = (a.year, a.month) != (z.year, z.month)
    span(2, 1, 9, "APTECH LEARNING - SCHEME 33 CENTER", 20); span(2, 10, last, fac.upper(), 20)
    span(3, 1, 3, "Daily Attendence Sheet", 20)
    span(3, 4, 5, f"{a:%b-%y} to {z:%b-%y}" if multi else f"{z:%b-%y}", 14)
    span(3, 6, 9, f"{course}({bt['id']}) {dy}({tl})", 14)
    try: st = f"{date.fromisoformat(bt.get('start', '')):%d-%b-%Y}"
    except Exception: st = bt.get("start", "")
    span(3, 10, last, f"STARTING DATE : {st}", 16)
    for r in (4, 5):
        for c in range(1, last + 1): put(r, c, "")
    put(4, 4, "DAYS ", 16); put(5, 4, "DATE", 16)
    for i, d in enumerate(days):
        put(4, 5 + i, f"{d:%a}", 14); put(5, 5 + i, f"{d:%d-%b}" if multi else f"{d:%d}", 14)
    for c, t in enumerate(("S.No", "Student ID", "NAME ", "COURSE"), 1): put(6, c, t, 18 if c == 3 else 16)
    span(6, 5, last, "")
    for i in range(nrows):
        r = 7 + i; sid, name, crs, marks = rows[i] if i < len(rows) else ("", "", "", [])
        put(r, 1, i + 1 if i < max(21, len(rows)) else "", 16); put(r, 2, sid); put(r, 3, name, 16); put(r, 4, crs)
        for j in range(n):
            m = marks[j] if j < len(marks) else ""
            m = m if m in ("P", "A") else ""
            put(r, 5 + j, m, 16, color="CC0000" if m == "A" else None)
    end = 7 + nrows
    for r in (end, end + 1):
        for c in range(1, last + 1): put(r, c, "")
    foot = ("Module:", "Session Covered as per CPC", "Actual Session Covered:", "Total Flow :", "Faculty Signature:", "Review by CAH Date/Signature_________________")
    for k, t in enumerate(foot):
        r = end + 2 + k
        span(r, 1, 4, t, 18 if k == 5 else 20, Alignment(horizontal="left" if k == 5 else "right", vertical="center"))
        for c in range(5, last + 1): put(r, c, "")
    ws.page_setup.orientation = "landscape"; ws.page_setup.paperSize = 9
    ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True); ws.page_setup.fitToWidth = 1; ws.page_setup.fitToHeight = 1 if len(rows) <= 30 else 0
    ws.print_options.horizontalCentered = True
    for k in ("left", "right", "top", "bottom"): setattr(ws.page_margins, k, 0.2)
    ws.sheet_view.zoomScale = 50
    out = io.BytesIO(); wb.save(out); return out.getvalue()

@app.get("/api/export")
def export(batch: str, start: date, end: date, u=Depends(user)):
    bt = own(u, batch); r = build(batch, start, end)
    fac = (get("staff", bt.get("faculty", "")) or {}).get("name", bt.get("faculty", ""))
    studs = table("students")
    days = [date.fromisoformat(d) for d in r["head"][5:]]
    sched = {"MWF": {0, 2, 4}, "TTS": {1, 3, 5}, "Daily": {0, 1, 2, 3, 4}}.get(bt.get("days"), set())
    keep = [i for i, d in enumerate(days) if d.weekday() in sched or any(row[5 + i] != "NC" for row in r["rows"])]
    rows = [(x[0], x[1], studs.get(x[0], {}).get("course", ""), [x[5 + i] for i in keep]) for x in r["rows"]]
    courses = [x[2] for x in rows if x[2]]
    course = max(set(courses), key=courses.count) if courses else ""
    data = attendance_sheet(bt, fac, course, rows, [days[i] for i in keep], start, end)
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

@app.get("/api/sar")
def sar(batch: str, generate: bool = False, u=Depends(user)):
    bt = own(u, batch, read=not generate)
    names = table("students")
    fn = (get("staff", bt.get("faculty", "")) or {}).get("name", bt.get("faculty", ""))
    who = lambda i: {"id": i, "name": names.get(i, {}).get("name", i), "phone": names.get(i, {}).get("phone", ""), "batch": batch, "faculty": fn}
    if not generate:
        return [{**who(i), **r} for i, r in table("sar:" + batch).items()]
    classes = int(bt.get("classes") or 12)
    ses = sessions(batch); pres = presence(list(ses)); rows = []
    for i, st in names.items():
        if st["batch"] != batch: continue
        flags = [i in pres[k] for k, s in ses.items() if i in pres[k] or (i in s["roster"] and time.time() >= s["end"])]
        conducted, att = len(flags), sum(flags)
        absent, rate = conducted - att, min(att / classes, 1)
        remark = "" if not conducted else "Below average" if absent >= 5 else "Needs to be regular" if absent else "Satisfied, keep up the good work"
        rows.append({**who(i), "assignment": round(rate * 100), "quiz": round(rate * 100),
                     "practical": round(rate * 20), "modular": round(rate * 20), "attended": att, "held": classes, "remarks": remark})
    return rows

@app.post("/api/sar")
def sar_save(batch: str, d: dict, u=Depends(user)):
    own(u, batch)
    for r in d.get("rows", []):
        s = get("students", str(r.get("id")))
        if not s or (s["batch"] != batch and not db.hexists("sar:" + batch, s["id"])): fail("Invalid student")
        row = {}
        for f, top in (("assignment", 100), ("quiz", 100), ("practical", 20), ("modular", 20), ("attended", 999), ("held", 999)):
            try: row[f] = int(r[f])
            except Exception: fail(f + " must be a number")
            if not 0 <= row[f] <= top: fail(f"{f} must be 0 to {top}")
        row["remarks"] = str(r.get("remarks", ""))[:200]
        db.hset("sar:" + batch, s["id"], json.dumps(row))
    return {"ok": True}

@app.delete("/api/sar")
def sar_delete(batch: str, id: str, u=Depends(user)):
    own(u, batch); db.hdel("sar:" + batch, id); return {"ok": True}

@app.get("/logo.png")
def logo(): return FileResponse(os.path.join(HERE, "static", "logo.png"), headers={"Cache-Control": "public, max-age=604800"})
_HTML = open(os.path.join(HERE, "static", "index.html"), encoding="utf-8").read()
@app.get("/students/attendance")
def page():
    n = secrets.token_urlsafe(16)
    csp = (f"default-src 'self'; script-src 'nonce-{n}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
           "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    return HTMLResponse(_HTML.replace("__N__", n), headers={"Content-Security-Policy": csp, "Cache-Control": "no-store"})
@app.get("/")
def home(): return page()
