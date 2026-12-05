from fastapi import FastAPI, UploadFile, File, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import subprocess
import traceback

from scanner import scan_content, ALLOWED_EXTENSIONS

MAX_FILE_SIZE = 1 * 1024 * 1024  # 1 MB

app = FastAPI(title="Cloud IaC Security Scanner")
templates = Jinja2Templates(directory="templates")


def is_allowed(filename: str) -> bool:
    lower = filename.lower()
    return any(lower.endswith(ext.lower()) for ext in ALLOWED_EXTENSIONS)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
async def scan(file: UploadFile = File(...)):
    if not file.filename or not is_allowed(file.filename):
        raise HTTPException(status_code=400, detail="نوع الملف غير مدعوم")

    content = await file.read(MAX_FILE_SIZE + 1)
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="حجم الملف أكبر من 1 MB")
    if not content:
        raise HTTPException(status_code=400, detail="الملف فارغ")

    try:
        result = scan_content(file.filename, content)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="انتهت مهلة الفحص")
    except Exception:
        # مؤقت للتشخيص: يطبع السبب الحقيقي في الترمينال
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="حدث خطأ أثناء الفحص")

    return result