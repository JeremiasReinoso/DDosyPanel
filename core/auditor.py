"""
Auditoría de seguridad web (uso defensivo, sobre sitios propios o autorizados).

Comprueba: cabeceras HTTP de seguridad, TLS (versión y caducidad del
certificado), cookies sin flags, contenido mixto, divulgación de banners,
rutas sensibles expuestas y (opcional) puertos comunes abiertos.
Devuelve puntuación 0-100, grado (A-F) y recomendaciones priorizadas.
"""

import asyncio
import re
import socket
import ssl
from urllib.parse import urlparse

import httpx

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389,
                5432, 6379, 8080, 8443, 27017]

SENSITIVE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/wp-login.php",
    "/wp-admin/",
    "/admin",
    "/phpinfo.php",
    "/server-status",
    "/.well-known/security.txt",
]

SECURE_HEADERS = {
    "content-security-policy": ("CSP configurada", 14,
        "Define una Content-Security-Policy para reducir el impacto de XSS."),
    "strict-transport-security": ("HSTS activo", 12,
        "Activa HTTP Strict Transport Security (max-age >= 15552000)."),
    "x-frame-options": ("Protección contra clickjacking", 8,
        "Añade X-Frame-Options (o frame-ancestors en la CSP)."),
    "x-content-type-options": ("Anti-MIME-sniffing", 6,
        "Añade X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Referrer-Policy definida", 5,
        "Define una Referrer-Policy (p. ej. strict-origin-when-cross-origin)."),
    "permissions-policy": ("Permissions-Policy definida", 5,
        "Restringe APIs del navegador con Permissions-Policy."),
}


class SecurityAuditor:
    def __init__(self):
        self.history = {}

    async def run(self, url: str, scan_ports: bool = True) -> dict:
        target = self._normalize(url)
        parsed = urlparse(target)
        host = parsed.hostname
        findings, checks = [], []
        score = 100

        async with httpx.AsyncClient(
            follow_redirects=True, timeout=10.0,
            headers={"User-Agent": "ShieldAudit/1.0 (+defensive audit)"},
        ) as client:
            # ---- petición principal
            try:
                resp = await client.get(target)
            except httpx.HTTPError as exc:
                raise ValueError(f"No se pudo alcanzar {target}: {exc}")

            headers = {k.lower(): v for k, v in resp.headers.items()}
            checks.append(self._check("Respuesta HTTP", True,
                f"{resp.status_code} en {round(resp.elapsed.total_seconds() * 1000)} ms"))

            # ---- cabeceras de seguridad
            for h, (label, weight, tip) in SECURE_HEADERS.items():
                present = h in headers
                checks.append(self._check(label, present))
                if not present:
                    score -= weight
                    findings.append({"severity": "alta" if weight >= 10 else "media",
                                     "title": f"Falta la cabecera {h}",
                                     "fix": tip})

            # CSP con unsafe-inline / *
            csp = headers.get("content-security-policy", "")
            if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
                score -= 6
                findings.append({"severity": "media",
                                 "title": "La CSP permite 'unsafe-inline'/'unsafe-eval'",
                                 "fix": "Usa nonces o hashes y elimina unsafe-* de la CSP."})

            # ---- banners
            server = headers.get("server", "")
            powered = headers.get("x-powered-by", "")
            if server or powered:
                score -= 4
                findings.append({"severity": "baja",
                                 "title": "El servidor divulga información",
                                 "fix": f"Oculta los banners (Server: {server or '-'}, "
                                        f"X-Powered-By: {powered or '-'})."})

            # ---- cookies
            for cookie in resp.cookies.jar:
                flags = []
                if not cookie.secure:
                    flags.append("sin Secure")
                if "httponly" not in (cookie.has_nonstandard_attr("HttpOnly") and ["httponly"] or []):
                    pass
                if not cookie.has_nonstandard_attr("HttpOnly"):
                    flags.append("sin HttpOnly")
                if flags:
                    score -= 3
                    findings.append({"severity": "media",
                                     "title": f"Cookie '{cookie.name}' {', '.join(flags)}",
                                     "fix": "Añade Secure y HttpOnly a las cookies de sesión."})

            # ---- contenido mixto
            body = resp.text[:400_000]
            mixed = re.findall(r'(?:src|href)=["\']http://', body)
            if parsed.scheme == "https" and mixed:
                score -= 6
                findings.append({"severity": "alta",
                                 "title": f"Contenido mixto detectado ({len(mixed)} referencias http://)",
                                 "fix": "Sirve todos los recursos por HTTPS."})

        # ---- TLS
        tls_info = await self._tls_info(host, parsed.port)
        checks.append(self._check("Certificado TLS válido", tls_info["valid_cert"]))
        if not tls_info["valid_cert"]:
            score -= 12
            findings.append({"severity": "alta", "title": tls_info["cert_issue"],
                             "fix": "Renueva el certificado TLS y verifica la cadena."})
        if tls_info["version"]:
            weak = tls_info["version"] in ("TLSv1", "TLSv1.1", "SSLv3")
            checks.append(self._check(f"Versión TLS moderna ({tls_info['version']})", not weak))
            if weak:
                score -= 10
                findings.append({"severity": "alta",
                                 "title": f"Protocolo {tls_info['version']} obsoleto",
                                 "fix": "Desactiva TLS < 1.2 y negocia TLS 1.3."})

        # ---- rutas sensibles (solo rutas benignas, GET)
        exposed = await self._probe_paths(client_host=host, scheme=parsed.scheme,
                                          port=parsed.port)
        if exposed:
            score -= 5 * min(len(exposed), 3)
            for path in exposed:
                findings.append({"severity": "alta",
                                 "title": f"Ruta potencialmente expuesta: {path}",
                                 "fix": "Restringe el acceso o elimina el recurso expuesto."})
        checks.append(self._check("Rutas sensibles protegidas", not exposed))

        # ---- puertos
        ports = []
        if scan_ports:
            ports = await self._scan_ports(host)
            unexpected = [p for p in ports if p["port"] not in (80, 443)]
            if unexpected:
                score -= min(3 * len(unexpected), 9)
                for p in unexpected:
                    findings.append({"severity": "media",
                                     "title": f"Puerto abierto inusual: {p['port']}",
                                     "fix": "Cierra el puerto o restríngelo con firewall si no es necesario."})
        checks.append(self._check("Superficie de puertos reducida",
                                  all(p["port"] in (80, 443) for p in ports)))

        score = max(0, min(100, score))
        grade = ("A" if score >= 90 else "B" if score >= 80 else "C"
                 if score >= 65 else "D" if score >= 50 else "F")
        sev_rank = {"alta": 0, "media": 1, "baja": 2}
        findings.sort(key=lambda f: sev_rank[f["severity"]])

        return {
            "url": target,
            "host": host,
            "finished_at": __import__("time").strftime("%Y-%m-%d %H:%M:%S"),
            "score": score,
            "grade": grade,
            "checks": checks,
            "findings": findings,
            "ports": ports,
            "tls": tls_info,
        }

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _normalize(url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("URL no válida. Usa http:// o https://")
        return url

    @staticmethod
    def _check(label: str, ok: bool, detail: str = "") -> dict:
        return {"label": label, "ok": ok, "detail": detail}

    async def _tls_info(self, host: str, port: int | None) -> dict:
        info = {"version": None, "valid_cert": False, "cert_issue": "",
                "expires": None, "issuer": None}
        port = port or 443
        loop = asyncio.get_event_loop()

        def probe():
            ctx = ssl.create_default_context()
            try:
                with socket.create_connection((host, port), timeout=6) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        info["version"] = ssock.version()
                        info["valid_cert"] = True
                        info["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
                        info["expires"] = cert.get("notAfter")
            except ssl.SSLError as exc:
                info["cert_issue"] = f"Error de certificado TLS: {exc}"
            except OSError as exc:
                info["cert_issue"] = f"No se pudo negociar TLS: {exc}"
            return info

        return await loop.run_in_executor(None, probe)

    async def _probe_paths(self, client_host, scheme, port) -> list[str]:
        exposed = []

        async def one(path):
            url = f"{scheme}://{client_host}{':' + str(port) if port else ''}{path}"
            try:
                async with httpx.AsyncClient(follow_redirects=False, timeout=5.0) as c:
                    r = await c.get(url)
                if r.status_code == 200 and len(r.text) > 0:
                    exposed.append(path)
            except httpx.HTTPError:
                pass

        await asyncio.gather(*(one(p) for p in SENSITIVE_PATHS))
        return exposed

    async def _scan_ports(self, host: str) -> list[dict]:
        loop = asyncio.get_event_loop()

        def probe(port):
            try:
                with socket.create_connection((host, port), timeout=0.5):
                    return {"port": port, "open": True}
            except OSError:
                return {"port": port, "open": False}

        results = await asyncio.gather(*(loop.run_in_executor(None, probe, p)
                                         for p in COMMON_PORTS))
        return [r for r in results if r["open"]]
