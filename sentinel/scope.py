from urllib.parse import urlparse
import ipaddress

class ScopeError(ValueError):
    pass

def validate_target(target: str, config: dict) -> str:
    """Allow only explicitly configured hostnames/IPs and HTTP(S) URLs."""
    target = target.strip()
    if "://" not in target:
        target = "http://" + target
    parsed = urlparse(target)

    if parsed.scheme not in ("http", "https"):
        raise ScopeError("Only HTTP and HTTPS targets are supported.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ScopeError("Invalid target URL.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ScopeError("Enter only the lab origin, e.g. http://127.0.0.1:3000")

    host = parsed.hostname.lower().rstrip(".")
    allowed = {h.lower().rstrip(".") for h in config.get("allowed_hosts", [])}
    if host not in allowed:
        raise ScopeError(
            f"'{host}' is not allowlisted. Add your own lab host to config.json "
            "only after confirming you control it."
        )

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise ScopeError("Invalid port.")
    if port not in config.get("allowed_ports", []):
        raise ScopeError(f"Port {port} is not in config.json allowed_ports.")

    # Guard against unexpected DNS resolution for configured hostnames.
    if host == "localhost":
        pass
    else:
        try:
            ip = ipaddress.ip_address(host)
            if not (ip.is_loopback or ip.is_private):
                raise ScopeError("Only loopback/private lab IPs are permitted.")
        except ValueError:
            # Hostname must be explicitly allowlisted above.
            pass
    return target.rstrip("/")
