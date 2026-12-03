#!/usr/bin/env python3
"""
atrust-guard: Lightweight local SOCKS5 gatekeeper for Dockerized Sangfor aTrust.

Sits between Clash Verge / Mihomo (or browser proxy) and the Docker aTrust SOCKS5
port. On each incoming campus-VPN connection:
  1. Auto-starts the Docker container if it is stopped (optional).
  2. Performs a cached end-to-end SOCKS5 + TLS probe to verify the VPN tunnel is
     actually authenticated (not merely listening on port 1080).
  3. If healthy, transparently relays raw TCP bytes to the upstream SOCKS5 port.
  4. If disconnected/expired, triggers a debounced browser popup to the CAS login
     URL (plus desktop notification) and briefly polls for recovery so the
     original page can resume automatically once login completes.
  5. Auto-stops the container after prolonged idle time (optional) to avoid CPU
     waste and reconnect-log bloat.

Zero third-party dependencies (Python 3.8+ stdlib only). Works on Linux & macOS.
"""

from __future__ import annotations

import asyncio
import logging
import os
import platform
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from dataclasses import dataclass


logging.basicConfig(
    level=os.environ.get("ATRUST_GUARD_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("atrust-guard")


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    listen_host: str = os.environ.get("ATRUST_GUARD_LISTEN_HOST", "127.0.0.1")
    listen_port: int = env_int("ATRUST_GUARD_LISTEN_PORT", 1081)
    upstream_host: str = os.environ.get("ATRUST_UPSTREAM_HOST", "127.0.0.1")
    upstream_port: int = env_int("ATRUST_UPSTREAM_PORT", 1080)
    callback_port: int = env_int("ATRUST_CALLBACK_PORT", 54631)
    container_name: str = os.environ.get("ATRUST_CONTAINER_NAME", "atrust-proxy")
    auto_start: bool = env_bool("ATRUST_AUTO_START", True)
    idle_stop_seconds: int = env_int("ATRUST_IDLE_STOP_SECONDS", 1800)
    probe_host: str = os.environ.get("ATRUST_PROBE_HOST", "").strip()
    probe_port: int = env_int("ATRUST_PROBE_PORT", 443)
    probe_tls: bool = env_bool("ATRUST_PROBE_TLS", True)
    probe_timeout: float = float(os.environ.get("ATRUST_PROBE_TIMEOUT", "3.0"))
    health_ttl: float = float(os.environ.get("ATRUST_HEALTH_TTL", "30.0"))
    auth_url: str = os.environ.get("ATRUST_AUTH_URL", "").strip()
    popup_cooldown: float = float(os.environ.get("ATRUST_POPUP_COOLDOWN", "60.0"))
    wait_for_auth_seconds: float = float(os.environ.get("ATRUST_WAIT_FOR_AUTH_SECONDS", "25.0"))
    poll_interval: float = float(os.environ.get("ATRUST_POLL_INTERVAL", "1.5"))
    fail_cache_seconds: float = float(os.environ.get("ATRUST_FAIL_CACHE_SECONDS", "5.0"))


def tcp_port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_port_ready(host: str, port: int, timeout: float = 2.0) -> bool:
    """Confirm aTrustAgent (not just socat) is accepting TLS on callback_port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with ctx.wrap_socket(raw, server_hostname=host):
                return True
    except OSError:
        return False


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF during SOCKS5 handshake")
        buf.extend(chunk)
    return bytes(buf)


def probe_socks5_tunnel(
    upstream_host: str,
    upstream_port: int,
    target_host: str,
    target_port: int,
    use_tls: bool = True,
    timeout: float = 3.0,
) -> tuple[bool, str]:
    """
    End-to-end SOCKS5 (+ optional TLS handshake) probe against an intranet target.
    Only succeeds when the VPN tunnel is genuinely authenticated and forwarding.
    """
    try:
        with socket.create_connection((upstream_host, upstream_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            greeting = _recv_exact(sock, 2)
            if greeting != b"\x05\x00":
                return False, f"unexpected socks5 greeting: {greeting!r}"

            try:
                packed_ip = socket.inet_aton(target_host)
                req = b"\x05\x01\x00\x01" + packed_ip + struct.pack("!H", target_port)
            except OSError:
                host_bytes = target_host.encode("utf-8")
                req = (
                    b"\x05\x01\x00\x03"
                    + bytes([len(host_bytes)])
                    + host_bytes
                    + struct.pack("!H", target_port)
                )

            sock.sendall(req)
            header = _recv_exact(sock, 4)
            if header[0] != 5 or header[1] != 0:
                return False, f"socks5 connect rejected (rep=0x{header[1]:02x})"

            atyp = header[3]
            if atyp == 1:
                _recv_exact(sock, 4 + 2)
            elif atyp == 3:
                dlen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, dlen + 2)
            elif atyp == 4:
                _recv_exact(sock, 16 + 2)
            else:
                return False, f"unknown socks5 atyp=0x{atyp:02x}"

            if use_tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=target_host):
                    return True, "ok (socks5+tls)"
            return True, "ok (socks5+tcp)"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def docker_is_running(container: str) -> bool:
    if not container or not shutil.which("docker"):
        return False
    try:
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return res.returncode == 0 and res.stdout.strip() == "true"
    except Exception:
        return False


def docker_start(container: str) -> bool:
    if not container or not shutil.which("docker"):
        return False
    log.info("Container %s is stopped; running `docker start`...", container)
    try:
        res = subprocess.run(
            ["docker", "start", container],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if res.returncode != 0:
            log.warning("docker start %s failed: %s", container, res.stderr.strip())
            return False
        return True
    except Exception as exc:
        log.warning("docker start %s error: %s", container, exc)
        return False


def docker_stop(container: str) -> bool:
    if not container or not shutil.which("docker"):
        return False
    log.info("Idle timeout reached; running `docker stop %s`...", container)
    try:
        res = subprocess.run(
            ["docker", "stop", container],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            log.warning("docker stop %s failed: %s", container, res.stderr.strip())
            return False
        return True
    except Exception as exc:
        log.warning("docker stop %s error: %s", container, exc)
        return False


def open_browser_and_notify(auth_url: str, container_started: bool = False) -> None:
    system = platform.system()
    title = "校园 VPN 需要重新认证"
    body = (
        "已自动启动容器并打开统一身份认证页，请完成登录。"
        if container_started
        else "检测到 VPN 会话已断开，已自动打开统一身份认证页。"
    )

    try:
        if system == "Linux" and shutil.which("notify-send"):
            subprocess.Popen(
                ["notify-send", "-a", "aTrust Guard", title, body],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif system == "Darwin" and shutil.which("osascript"):
            script = f'display notification "{body}" with title "{title}"'
            subprocess.Popen(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except Exception as exc:
        log.debug("Notification failed: %s", exc)

    if not auth_url:
        log.warning("ATRUST_AUTH_URL is empty; skipping browser popup.")
        return

    try:
        if system == "Linux" and shutil.which("xdg-open"):
            subprocess.Popen(
                ["xdg-open", auth_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif system == "Darwin" and shutil.which("open"):
            subprocess.Popen(
                ["open", auth_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            log.warning("No browser opener found; please open: %s", auth_url)
            return
        log.info("Opened auth URL in browser: %s", auth_url)
    except Exception as exc:
        log.error("Failed to open auth URL: %s", exc)


class AtrustGuard:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._ensure_lock = asyncio.Lock()
        self._healthy_until: float = 0.0
        self._fail_until: float = 0.0
        self._last_popup_at: float = 0.0
        self._active_conns: int = 0
        self._last_activity_at: float = time.monotonic()

    def _touch(self) -> None:
        self._last_activity_at = time.monotonic()

    async def _probe(self) -> tuple[bool, str]:
        return await asyncio.to_thread(
            probe_socks5_tunnel,
            self.cfg.upstream_host,
            self.cfg.upstream_port,
            self.cfg.probe_host,
            self.cfg.probe_port,
            self.cfg.probe_tls,
            self.cfg.probe_timeout,
        )

    async def _ensure_container_up(self) -> tuple[bool, bool]:
        if await asyncio.to_thread(
            tcp_port_open, self.cfg.upstream_host, self.cfg.upstream_port, 1.0
        ):
            return True, False

        if not self.cfg.auto_start or not self.cfg.container_name:
            log.warning(
                "Upstream %s:%d unreachable and auto_start disabled.",
                self.cfg.upstream_host,
                self.cfg.upstream_port,
            )
            return False, False

        started = await asyncio.to_thread(docker_start, self.cfg.container_name)
        if not started:
            return False, False

        deadline = time.monotonic() + 20.0
        socks_ready = False
        cb_ready = False
        while time.monotonic() < deadline:
            if not socks_ready:
                socks_ready = await asyncio.to_thread(
                    tcp_port_open, self.cfg.upstream_host, self.cfg.upstream_port, 1.0
                )
            if socks_ready and not cb_ready:
                cb_ready = await asyncio.to_thread(
                    tls_port_ready, self.cfg.upstream_host, self.cfg.callback_port, 1.5
                )
            if socks_ready and cb_ready:
                log.info(
                    "Container %s ready (SOCKS5:%d + callback:%d).",
                    self.cfg.container_name,
                    self.cfg.upstream_port,
                    self.cfg.callback_port,
                )
                await asyncio.sleep(2.0)
                return True, True
            await asyncio.sleep(0.8)

        log.warning(
            "Timed out waiting for container %s ports (socks=%s, callback=%s).",
            self.cfg.container_name,
            socks_ready,
            cb_ready,
        )
        return socks_ready, True

    async def ensure_vpn_ready(self) -> bool:
        now = time.monotonic()
        if now < self._healthy_until:
            return True
        if now < self._fail_until:
            return False

        async with self._ensure_lock:
            now = time.monotonic()
            if now < self._healthy_until:
                return True
            if now < self._fail_until:
                return False

            ports_ready, just_started = await self._ensure_container_up()
            if not ports_ready:
                self._fail_until = time.monotonic() + self.cfg.fail_cache_seconds
                return False

            ok, reason = await self._probe()
            if ok:
                log.info("VPN probe healthy: %s", reason)
                self._healthy_until = time.monotonic() + self.cfg.health_ttl
                return True

            log.warning("VPN probe failed (%s); auth required.", reason)

            now = time.monotonic()
            popped = False
            if now - self._last_popup_at >= self.cfg.popup_cooldown:
                self._last_popup_at = now
                popped = True
                await asyncio.to_thread(
                    open_browser_and_notify, self.cfg.auth_url, just_started
                )
            else:
                remaining = int(self.cfg.popup_cooldown - (now - self._last_popup_at))
                log.info("Auth popup suppressed by cooldown (%ds remaining).", remaining)

            if popped and self.cfg.wait_for_auth_seconds > 0:
                deadline = time.monotonic() + self.cfg.wait_for_auth_seconds
                while time.monotonic() < deadline:
                    await asyncio.sleep(self.cfg.poll_interval)
                    ok, reason = await self._probe()
                    if ok:
                        log.info("VPN recovered after auth: %s", reason)
                        self._healthy_until = time.monotonic() + self.cfg.health_ttl
                        return True

            self._fail_until = time.monotonic() + self.cfg.fail_cache_seconds
            return False

    async def handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        self._active_conns += 1
        self._touch()
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            ready = await self.ensure_vpn_ready()
            if not ready:
                return

            try:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        self.cfg.upstream_host, self.cfg.upstream_port
                    ),
                    timeout=5.0,
                )
            except Exception as exc:
                log.warning("Failed to connect upstream SOCKS5: %s", exc)
                self._healthy_until = 0.0
                return

            c2u_bytes = 0
            u2c_bytes = 0

            async def pipe_c2u() -> None:
                nonlocal c2u_bytes
                try:
                    while True:
                        data = await client_reader.read(32768)
                        if not data:
                            break
                        c2u_bytes += len(data)
                        self._touch()
                        upstream_writer.write(data)
                        await upstream_writer.drain()
                except OSError:
                    pass
                finally:
                    try:
                        if upstream_writer.can_write_eof():
                            upstream_writer.write_eof()
                    except OSError:
                        pass

            async def pipe_u2c() -> None:
                nonlocal u2c_bytes
                try:
                    while True:
                        data = await upstream_reader.read(32768)
                        if not data:
                            break
                        u2c_bytes += len(data)
                        self._touch()
                        client_writer.write(data)
                        await client_writer.drain()
                except OSError:
                    pass
                finally:
                    try:
                        if client_writer.can_write_eof():
                            client_writer.write_eof()
                    except OSError:
                        pass

            await asyncio.gather(pipe_c2u(), pipe_u2c(), return_exceptions=True)

            if c2u_bytes > 30 and u2c_bytes <= 12:
                log.info(
                    "Suspected mid-session tunnel drop (c2u=%dB, u2c=%dB); invalidating health cache.",
                    c2u_bytes,
                    u2c_bytes,
                )
                self._healthy_until = 0.0
        finally:
            self._active_conns -= 1
            self._touch()
            for w in (upstream_writer, client_writer):
                if w is not None:
                    try:
                        w.close()
                        await w.wait_closed()
                    except Exception:
                        pass

    async def idle_reaper(self, stop_event: asyncio.Event) -> None:
        if self.cfg.idle_stop_seconds <= 0 or not self.cfg.container_name:
            return
        log.info(
            "Idle auto-stop enabled: container %s stops after %ds of inactivity.",
            self.cfg.container_name,
            self.cfg.idle_stop_seconds,
        )
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=60.0)
                break
            except asyncio.TimeoutError:
                pass

            if self._active_conns > 0:
                continue
            idle_for = time.monotonic() - self._last_activity_at
            if idle_for < self.cfg.idle_stop_seconds:
                continue

            async with self._ensure_lock:
                if self._active_conns > 0:
                    continue
                if time.monotonic() - self._last_activity_at < self.cfg.idle_stop_seconds:
                    continue
                if await asyncio.to_thread(docker_is_running, self.cfg.container_name):
                    await asyncio.to_thread(docker_stop, self.cfg.container_name)
                    self._healthy_until = 0.0
                    self._fail_until = 0.0
                    self._touch()


async def run_server() -> None:
    cfg = Config()
    if not cfg.probe_host:
        log.error(
            "ATRUST_PROBE_HOST is required (set it to an intranet HTTPS host/IP only reachable via VPN)."
        )
        sys.exit(2)

    guard = AtrustGuard(cfg)
    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    server = await asyncio.start_server(
        guard.handle_client, cfg.listen_host, cfg.listen_port
    )
    log.info(
        "atrust-guard listening on %s:%d -> %s:%d (probe=%s:%d tls=%s, container=%s, auto_start=%s, idle_stop=%ds)",
        cfg.listen_host,
        cfg.listen_port,
        cfg.upstream_host,
        cfg.upstream_port,
        cfg.probe_host,
        cfg.probe_port,
        cfg.probe_tls,
        cfg.container_name,
        cfg.auto_start,
        cfg.idle_stop_seconds,
    )

    reaper_task = asyncio.create_task(guard.idle_reaper(stop_event))
    try:
        async with server:
            await stop_event.wait()
    finally:
        reaper_task.cancel()
        await asyncio.gather(reaper_task, return_exceptions=True)
        log.info("atrust-guard stopped.")


if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        sys.exit(0)
