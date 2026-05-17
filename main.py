# main.py

from fastapi import FastAPI, UploadFile
from pipeline import run_pipeline
import shutil, uuid

app = FastAPI()

@app.post("/analyze")
async def analyze(file: UploadFile):
    apk_id = str(uuid.uuid4())
    apk_path = f"uploads/{apk_id}.apk"
    report_path = f"reports/{apk_id}.md"

    with open(apk_path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    risks = run_pipeline(apk_path, report_path)

    return {
        "report": report_path,
        "risk_count": len(risks),
        "critical": sum(1 for r in risks if r["severity"] == "CRITICAL")
    }