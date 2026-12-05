# Sentinel Swarm AI

A Windows 11 starter project for a 12-agent, authorized cyber-range security assessment.

## What it does
- Enforces an explicit host and port allowlist before making a request.
- Runs bounded TCP connection checks against configured common ports.
- Makes one bounded HTTP(S) GET request without following redirects.
- Checks basic HTTP security headers, cookie flags, server banners, and possible directory listing.
- Produces a JSON report with findings and remediation suggestions.
- Uses a Streamlit dashboard.

## What it does NOT do
No exploitation, password guessing, phishing, persistence, stealth, destructive testing, denial-of-service, arbitrary internet scanning, or automatic modification of target systems. Findings are indicators and need manual validation.

## Windows 11 setup

1. Install Python 3.11 or newer from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ if you want a disposable local lab.
3. Extract this project ZIP.
4. Open PowerShell in the extracted `sentinel_swarm_ai` folder.
5. Create and activate a virtual environment:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run this once for the current terminal:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

6. Install dependencies:
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

7. Start the dashboard:
```powershell
streamlit run app.py
```
It should open in your browser at `http://localhost:8501`.

## Optional local practice target: OWASP Juice Shop

Use Docker Desktop. Start the intentionally vulnerable app locally:

```powershell
docker run --rm -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

In the dashboard, assess:
`http://127.0.0.1:3000`

Stop the lab when finished:
```powershell
docker stop juice-shop
```

The container is bound to the local loopback interface, so it is not intentionally exposed on your LAN.

## Scope configuration

Edit `config.json` to add another lab host you control. Add its exact hostname/IP to `allowed_hosts` and its exact port to `allowed_ports`. The application rejects targets not in this list. Do not add public or third-party targets.

Example for a private lab VM you own:
```json
{
  "allowed_hosts": ["127.0.0.1", "localhost", "192.168.56.10"],
  "allowed_ports": [80, 443, 3000, 8080]
}
```

Use only a host-only/isolated lab network. Do not expose vulnerable practice machines to the public internet.

## Agent design

1. Commander / orchestration — run order and shared context.
2. Scope Guardian — allowlist and URL validation gate.
3. Recon — resolves the configured hostname.
4. Port Scanner — bounded TCP checks on configured common ports.
5. HTTP Inspector — records response metadata.
6. Header Auditor — checks baseline security headers.
7. TLS Auditor — observes negotiated TLS version.
8. Web Configuration Auditor — reviews banner and cookie flags.
9. Exposure Reviewer — checks for a basic directory-listing indicator and server errors.
10. Availability Agent — records bounded request outcome; does not load test.
11. Vulnerability Analyst — summarizes preliminary indicators.
12. Risk / Defense / Reporting agents — triage and produce recommendations/report.

This starter uses deterministic Python agents so it works immediately without an LLM API key. A later iteration can add a local LLM for explaining evidence, with tool permissions kept read-only and scope-gated.
