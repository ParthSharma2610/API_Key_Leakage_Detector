from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import subprocess, json, uuid, os
from datetime import datetime

app = FastAPI()

origins = ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    repo: str

@app.post("/scan")
def scan_repo(data: ScanRequest):
    repo = data.repo
    output = f"results_{uuid.uuid4().hex}.json"

    cmd = ["python", "scan_repo_raw.py", "--repo", repo, "--out", output]
    subprocess.run(cmd, capture_output=True, text=True)

    with open(output) as f:
        report = json.load(f)

    # store history
    history_entry = {
        "timestamp": datetime.now().isoformat(),
        "repo": repo,
        "findings": len(report.get("findings", [])),
        "file": output,
    }
    save_history(history_entry)

    return {"status": "ok", "report": report, "history": history_entry}

def save_history(entry):
    history_file = "history.json"
    try:
        data = json.load(open(history_file))
    except:
        data = []

    data.append(entry)
    json.dump(data, open(history_file, "w"), indent=2)

@app.get("/history")
def get_history():
    try:
        return json.load(open("history.json"))
    except:
        return []
