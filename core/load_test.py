"""Pruebas HTTP de carga muy limitadas para hosts autorizados."""

import asyncio
import ipaddress
import os
import time
import uuid
from urllib.parse import urlparse

import httpx

MAX_REQUESTS = 1000000
REQUEST_INTERVAL = 1.0
REQUEST_TIMEOUT = 3.0
DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


def normalize_host(host: str) -> str:
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            return host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"Host no válido: {host}") from exc


def configured_hosts() -> set[str]:
    hosts = set(DEFAULT_ALLOWED_HOSTS)
    configured = os.getenv("SHIELD_LOAD_TEST_ALLOWLIST", "")
    for item in configured.split(","):
        host = item.strip()
        if host:
            hosts.add(normalize_host(host))
    return hosts


def validate_target(url: str, allowed_hosts: set[str]) -> str:
    target = url.strip()
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Usa una URL http:// o https:// de un host autorizado.")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("La URL no debe incluir credenciales ni fragmentos.")
    try:
        parsed.port
        host = normalize_host(parsed.hostname)
    except ValueError as exc:
        raise ValueError("La URL o el puerto no son válidos.") from exc
    if host not in allowed_hosts:
        raise ValueError(
            "Host no autorizado. Añádelo a SHIELD_LOAD_TEST_ALLOWLIST "
            "si es tuyo o tienes permiso para probarlo."
        )
    return target


class LoadTestManager:
    def __init__(self, allowed_hosts: set[str]):
        self.allowed_hosts = allowed_hosts
        self.jobs: dict[str, dict] = {}
        self._task: asyncio.Task | None = None

    def start(self, url: str, requests: int) -> dict:
        if self._task and not self._task.done():
            raise RuntimeError("Ya hay una prueba de carga en curso.")

        job_id = uuid.uuid4().hex[:12]
        job = {
            "id": job_id,
            "url": url,
            "requested": requests,
            "attempted": 0,
            "responses": 0,
            "errors": 0,
            "last_status": None,
            "last_error": None,
            "status": "running",
            "started_at": time.time(),
            "finished_at": None,
        }
        self.jobs[job_id] = job
        self._prune()
        self._task = asyncio.create_task(self._run(job))
        return dict(job)

    def get(self, job_id: str) -> dict | None:
        job = self.jobs.get(job_id)
        return dict(job) if job else None

    async def stop(self, job_id: str) -> dict | None:
        job = self.jobs.get(job_id)
        if not job:
            return None
        if job["status"] == "running" and self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        return dict(job)

    async def shutdown(self):
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _run(self, job: dict):
        try:
            timeout = httpx.Timeout(REQUEST_TIMEOUT)
            limits = httpx.Limits(max_connections=1, max_keepalive_connections=1)
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=timeout,
                limits=limits,
                trust_env=False,
                headers={"User-Agent": "HyperglassShield-AuthorizedLoadTest/1.0"},
            ) as client:
                for index in range(job["requested"]):
                    if index:
                        await asyncio.sleep(REQUEST_INTERVAL)
                    job["attempted"] += 1
                    try:
                        async with client.stream("GET", job["url"]) as response:
                            job["responses"] += 1
                            job["last_status"] = response.status_code
                    except httpx.HTTPError as exc:
                        job["errors"] += 1
                        job["last_error"] = type(exc).__name__
            job["status"] = "completed"
        except asyncio.CancelledError:
            job["status"] = "cancelled"
            raise
        except httpx.HTTPError as exc:
            job["status"] = "failed"
            job["last_error"] = type(exc).__name__
        finally:
            job["finished_at"] = time.time()

    def _prune(self):
        finished = [job_id for job_id, job in self.jobs.items()
                    if job["status"] != "running"]
        while len(self.jobs) > 20 and finished:
            del self.jobs[finished.pop(0)]
