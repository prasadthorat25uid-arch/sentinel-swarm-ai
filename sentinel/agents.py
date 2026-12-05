import socket, ssl, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
import requests

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 8443, 9000]

def finding(agent, title, severity, evidence, recommendation):
    return {
        "agent": agent, "title": title, "severity": severity,
        "evidence": str(evidence)[:1000], "recommendation": recommendation
    }

class BaseAgent:
    name = "Base Agent"
    def run(self, ctx):
        return {"agent": self.name, "status": "completed", "findings": [], "notes": []}

class ReconAgent(BaseAgent):
    name = "Recon Agent"
    def run(self, ctx):
        host = urlparse(ctx["target"]).hostname
        ip = socket.gethostbyname(host)
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"Resolved allowlisted host {host} to {ip}."]}

class PortAgent(BaseAgent):
    name = "Port Scanner Agent"
    def run(self, ctx):
        p = urlparse(ctx["target"])
        host = p.hostname
        ports = sorted(set(ctx["config"].get("allowed_ports", [])) & set(COMMON_PORTS))
        open_ports = []
        def check(port):
            try:
                with socket.create_connection((host, port), timeout=0.6):
                    return port
            except OSError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            for result in pool.map(check, ports):
                if result:
                    open_ports.append(result)
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"Open allowlisted ports detected: {open_ports or 'none'}"]}

class HttpAgent(BaseAgent):
    name = "HTTP Inspector Agent"
    def run(self, ctx):
        r = ctx["response"]
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"HTTP {r.status_code}; content-type={r.headers.get('Content-Type', 'not supplied')}; "
                          f"response bytes={len(r.content)}"]}

class HeaderAgent(BaseAgent):
    name = "Security Header Agent"
    def run(self, ctx):
        h = ctx["response"].headers
        checks = {
            "Content-Security-Policy": "Define a restrictive Content Security Policy.",
            "X-Content-Type-Options": "Set X-Content-Type-Options: nosniff.",
            "Referrer-Policy": "Set a privacy-conscious Referrer-Policy.",
            "Permissions-Policy": "Restrict browser features with Permissions-Policy."
        }
        out = []
        for header, fix in checks.items():
            if header not in h:
                out.append(finding(self.name, f"Missing {header}", "Low",
                                   f"{header} response header was not present.", fix))
        if ctx["target"].startswith("http://"):
            out.append(finding(self.name, "HTTP rather than HTTPS", "Medium",
                               "The supplied lab origin uses plain HTTP.",
                               "Use HTTPS with a trusted certificate outside isolated local testing."))
        return {"agent": self.name, "status": "completed", "findings": out, "notes": []}

class TlsAgent(BaseAgent):
    name = "TLS Auditor Agent"
    def run(self, ctx):
        if not ctx["target"].startswith("https://"):
            return {"agent": self.name, "status": "completed", "findings": [],
                    "notes": ["TLS checks skipped because target uses HTTP."]}
        host = urlparse(ctx["target"]).hostname
        port = urlparse(ctx["target"]).port or 443
        notes = []
        try:
            with socket.create_connection((host, port), timeout=3) as sock:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as ssock:
                    notes.append(f"Negotiated TLS version: {ssock.version()}")
        except Exception as e:
            notes.append(f"TLS handshake could not be completed: {type(e).__name__}")
        return {"agent": self.name, "status": "completed", "findings": [], "notes": notes}

class WebAgent(BaseAgent):
    name = "Web Configuration Agent"
    def run(self, ctx):
        r = ctx["response"]
        out = []
        server = r.headers.get("Server")
        if server:
            out.append(finding(self.name, "Server banner disclosed", "Info", server,
                               "Consider minimizing detailed server/version banners."))
        for c in r.cookies:
            if not c.secure and ctx["target"].startswith("https://"):
                out.append(finding(self.name, "Cookie missing Secure flag", "Low", c.name,
                                   "Set the Secure attribute on cookies served over HTTPS."))
            if not c.has_nonstandard_attr("HttpOnly") and "httponly" not in c._rest:
                out.append(finding(self.name, "Cookie may lack HttpOnly", "Low", c.name,
                                   "Set HttpOnly on session cookies where JavaScript access is unnecessary."))
        return {"agent": self.name, "status": "completed", "findings": out, "notes": []}

class ExposureAgent(BaseAgent):
    name = "Exposure Review Agent"
    def run(self, ctx):
        r = ctx["response"]
        out = []
        if r.status_code >= 500:
            out.append(finding(self.name, "Server returned an error", "Low",
                               f"HTTP status {r.status_code}.",
                               "Review application logs and error handling; avoid exposing stack traces."))
        if "index of /" in r.text[:5000].lower():
            out.append(finding(self.name, "Possible directory listing", "Medium",
                               "The page title/body appears to contain 'Index of /'.",
                               "Disable directory listing unless explicitly required."))
        return {"agent": self.name, "status": "completed", "findings": out, "notes": []}

class AvailabilityAgent(BaseAgent):
    name = "Availability Agent"
    def run(self, ctx):
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": ["A single bounded HTTP request completed; no load or stress test was performed."]}

class VulnAgent(BaseAgent):
    name = "Vulnerability Analyst Agent"
    def run(self, ctx):
        all_findings = [f for result in ctx["results"] for f in result.get("findings", [])]
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"Reviewed {len(all_findings)} preliminary findings; these are indicators, not proof of exploitability."]}

class RiskAgent(BaseAgent):
    name = "Risk Analyst Agent"
    def run(self, ctx):
        scores = {"Critical": 10, "High": 7, "Medium": 4, "Low": 2, "Info": 0}
        fs = [f for result in ctx["results"] for f in result.get("findings", [])]
        score = sum(scores.get(f["severity"], 0) for f in fs)
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"Preliminary risk points: {score}. This simple score is a triage aid, not a CVSS score."]}

class DefenseAgent(BaseAgent):
    name = "Defense Recommendation Agent"
    def run(self, ctx):
        fs = [f for result in ctx["results"] for f in result.get("findings", [])]
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": [f"Prepared {len(fs)} remediation recommendations. Prioritize Medium findings, then Low findings."]}

class ReportAgent(BaseAgent):
    name = "Report Agent"
    def run(self, ctx):
        return {"agent": self.name, "status": "completed", "findings": [],
                "notes": ["Report assembled by the dashboard after all agents finish."]}

AGENTS = [ReconAgent(), PortAgent(), HttpAgent(), HeaderAgent(), TlsAgent(),
          WebAgent(), ExposureAgent(), AvailabilityAgent(), VulnAgent(),
          RiskAgent(), DefenseAgent(), ReportAgent()]
