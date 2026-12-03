import ipaddress
import os
import secrets
import socket
from urllib.parse import urlparse, urljoin
import httpx
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl

app = FastAPI(title="Authorized Bug Bounty Scanner")
app.mount("/static", StaticFiles(directory="static"), name="static")

class ScanRequest(BaseModel):
    url: HttpUrl

def validate_public_host(host: str):
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(400, "تعذر حل اسم النطاق.")
    ips = {ipaddress.ip_address(x[4][0].split("%")[0]) for x in records}
    if not ips or any(not ip.is_global for ip in ips):
        raise HTTPException(400, "يُسمح فقط بأهداف عامة على الإنترنت؛ العناوين الخاصة أو المحلية مرفوضة.")

def safe_url(url: str, expected_host: str):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise HTTPException(400, "رابط غير صالح.")
    if p.username or p.password or p.hostname.lower() != expected_host.lower():
        raise HTTPException(400, "التحويل إلى مضيف آخر ممنوع.")
    validate_public_host(p.hostname)
    return url

async def get_limited(client, url, host):
    return await client.get(safe_url(url, host), follow_redirects=False)

@app.get("/")
def home():
    return FileResponse("static/index.html")

@app.post("/api/scan")
async def scan(req: ScanRequest, x_scanner_key: str = Header(default="")):
    expected_key = os.environ.get("SCANNER_API_KEY", "")
    if not expected_key or not secrets.compare_digest(x_scanner_key, expected_key):
        raise HTTPException(401, "مفتاح الاستخدام غير صحيح.")
    target = str(req.url)
    parsed = urlparse(target)
    host = parsed.hostname
    if parsed.scheme not in ("http", "https") or not host:
        raise HTTPException(400, "استخدم رابط HTTP أو HTTPS صحيحًا.")
    if parsed.username or parsed.password:
        raise HTTPException(400, "لا تضع بيانات دخول في الرابط.")
    validate_public_host(host)
    findings = []
    timeout = httpx.Timeout(8.0, connect=5.0)
    limits = httpx.Limits(max_connections=2, max_keepalive_connections=1)
    async with httpx.AsyncClient(timeout=timeout, limits=limits, verify=True,
            headers={"User-Agent": "Authorized-Security-Review/1.0"}) as client:
        try:
            response = await get_limited(client, target, host)
            requests_made = 1
        except httpx.HTTPError as e:
            raise HTTPException(502, f"تعذر الاتصال: {type(e).__name__}")
        h = response.headers
        checks = [
            ("strict-transport-security","HSTS","راجع تفعيل HSTS على HTTPS."),
            ("content-security-policy","Content Security Policy","راجع إضافة CSP مناسبة."),
            ("x-content-type-options","X-Content-Type-Options","راجع ضبط nosniff."),
            ("referrer-policy","Referrer Policy","راجع تقليل تسريب معلومات الإحالة."),
            ("permissions-policy","Permissions Policy","قيّد واجهات المتصفح غير اللازمة."),
            ("x-frame-options","حماية التأطير","راجع CSP frame-ancestors أو X-Frame-Options.")
        ]
        for key, title, rec in checks:
            if key not in h:
                findings.append({"severity":"مراجعة","title":title,"detail":"لم تظهر الترويسة في استجابة هذا المسار العام؛ قد تكون مضبوطة في مكان آخر.","recommendation":rec})
            else:
                findings.append({"severity":"معلومة","title":title,"detail":f"الترويسة موجودة: {h.get(key)}","recommendation":"تحقق من ملاءمة القيمة."})
        if parsed.scheme == "http":
            findings.append({"severity":"مراجعة","title":"HTTP","detail":"الرابط لا يستخدم HTTPS.","recommendation":"استخدم HTTPS وحوّل HTTP إليه."})
        else:
            findings.append({"severity":"معلومة","title":"HTTPS","detail":"تم الاتصال عبر HTTPS والتحقق من شهادة TLS.","recommendation":"حافظ على تجديد الشهادة."})
        for path, title in [("/.well-known/security.txt","security.txt"),("/robots.txt","robots.txt")]:
            try:
                rr = await get_limited(client, urljoin(target.rstrip("/")+"/", path.lstrip("/")), host)
                requests_made += 1
                detail = "الملف موجود؛ راجع محتواه يدويًا." if rr.status_code == 200 else f"HTTP {rr.status_code}"
            except httpx.HTTPError:
                detail = "تعذر جلب الملف ضمن المهلة."
            findings.append({"severity":"معلومة","title":title,"detail":detail,"recommendation":"لا تضع أسرارًا في هذه الملفات."})
        cookies = h.get_list("set-cookie")
        for c in cookies[:10]:
            flags = c.lower()
            missing = [x for x in ("Secure","HttpOnly","SameSite") if x.lower() not in flags]
            findings.append({"severity":"مراجعة" if missing else "معلومة","title":"خصائص Cookie","detail":("قد تغيب: "+", ".join(missing)) if missing else "ظهرت الخصائص الأساسية.","recommendation":"راجع خصائص كل cookie حسب وظيفتها."})
        if not cookies:
            findings.append({"severity":"معلومة","title":"Cookies","detail":"لم ترسل الاستجابة العامة Set-Cookie في هذا الطلب.","recommendation":"راجع سلوك الجلسات يدويًا ضمن تصريح."})
    return {"target":f"{parsed.scheme}://{host}","requests_made":requests_made,"findings":findings,"notice":"فحص سلبي محدود؛ لا يستغل ثغرات ولا يختبر XSS أو SQLi أو صلاحيات الحسابات."}
