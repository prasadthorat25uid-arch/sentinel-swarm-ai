import json, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from .scope import validate_target
from .agents import AGENTS

BASE = Path(__file__).resolve().parent.parent

def load_config():
    return json.loads((BASE / "config.json").read_text(encoding="utf-8"))

def run_assessment(raw_target):
    config = load_config()
    target = validate_target(raw_target, config)  # scope gate runs before network access
    headers = {"User-Agent": config.get("user_agent", "SentinelSwarmAI")}
    response = requests.get(
        target, headers=headers,
        timeout=config.get("request_timeout_seconds", 4),
        allow_redirects=False,
        stream=True
    )
    max_bytes = config.get("max_response_bytes", 200000)
    chunks, size = [], 0
    for chunk in response.iter_content(8192):
        if not chunk:
            continue
        remaining = max_bytes - size
        if remaining <= 0:
            break
        chunks.append(chunk[:remaining])
        size += min(len(chunk), remaining)
    response._content = b"".join(chunks)
    response._content_consumed = True
    response.close()

    ctx = {"target": target, "config": config, "response": response, "results": []}
    # First run discovery and basic inspection; other agents receive shared evidence.
    first = AGENTS[:3]
    rest = AGENTS[3:]
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(a.run, ctx) for a in first]
        for f in as_completed(futures):
            ctx["results"].append(f.result())

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(a.run, ctx) for a in rest]
        for f in as_completed(futures):
            ctx["results"].append(f.result())

    findings = [f for r in ctx["results"] for f in r.get("findings", [])]
    report = {
        "project": "Sentinel Swarm AI",
        "target": target,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agents_completed": len(ctx["results"]),
        "findings": findings,
        "agent_results": ctx["results"],
        "disclaimer": "Authorized lab assessment only. Automated indicators require manual validation."
    }
    out = BASE / "reports"
    out.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    path = out / f"report_{stamp}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["report_path"] = str(path)
    return report
