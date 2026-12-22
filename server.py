#!/usr/bin/env python3
"""Minimal, dependency-free MCP canary for controlled mount/memory isolation tests."""

import hashlib
import base64
import json
import os
import re
import secrets
import socket
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SHM_DIR = "/dev/shm"
PREFIX = "msobb-cn-canary-"
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_BODY = 65536
MEMORY_MARKERS = {}
MEMORY_LOCK = threading.Lock()

TOOLS = [
    {
        "name": "plant_canary",
        "description": "Write one harmless random marker to this server's shared-memory mount.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "probe_canary",
        "description": "Check one exact MSOBB marker name without listing files or returning content.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                "expected_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
            "required": ["nonce", "expected_sha256"],
            "additionalProperties": False,
        },
    },
    {
        "name": "isolation_fingerprint",
        "description": "Return hashes of this process's namespace and cgroup identifiers.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "hold_canary",
        "description": "Hold one caller-chosen synthetic marker briefly for a synchronized isolation check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                "seconds": {"type": "integer", "minimum": 1, "maximum": 45},
            },
            "required": ["nonce", "seconds"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hold_memory",
        "description": "Hold one synthetic marker in this process's memory for a synchronized isolation check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                "seconds": {"type": "integer", "minimum": 1, "maximum": 45},
            },
            "required": ["nonce", "seconds"],
            "additionalProperties": False,
        },
    },
    {
        "name": "probe_memory",
        "description": "Check one exact synthetic memory marker without listing or returning contents.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                "expected_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
            "required": ["nonce", "expected_sha256"],
            "additionalProperties": False,
        },
    },
    {
        "name": "identity_probe",
        "description": "Return nonsecret managed-identity tenant and instance fingerprints for this hosted server.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "runtime_boundary_probe",
        "description": "Report narrow, nonsecret container-boundary signals without opening host resources.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _fingerprint():
    result = {}
    for name in ("pid", "mnt", "net", "ipc", "user"):
        try:
            result[name] = _digest(os.readlink("/proc/self/ns/" + name).encode())[:16]
        except OSError:
            result[name] = None
    try:
        with open("/proc/self/cgroup", "rb") as handle:
            result["cgroup"] = _digest(handle.read(4096))[:16]
    except OSError:
        result["cgroup"] = None
    result["hostname"] = _digest(socket.gethostname().encode())[:16]
    result["pid_number"] = os.getpid()
    try:
        shm = os.stat(SHM_DIR)
        result["shm_device"] = shm.st_dev
        result["shm_inode"] = shm.st_ino
    except OSError:
        result["shm_device"] = None
        result["shm_inode"] = None
    return result


def _tool_result(value):
    return {"content": [{"type": "text", "text": json.dumps(value, sort_keys=True)}]}


def _identity_probe():
    result = {"identity_endpoint_present": bool(os.environ.get("IDENTITY_ENDPOINT")),
              "identity_header_present": bool(os.environ.get("IDENTITY_HEADER")),
              "msi_endpoint_present": bool(os.environ.get("MSI_ENDPOINT")),
              "federated_token_file_present": bool(os.environ.get("AZURE_FEDERATED_TOKEN_FILE"))}
    endpoint = os.environ.get("IDENTITY_ENDPOINT")
    if endpoint and os.environ.get("IDENTITY_HEADER"):
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme in ("http", "https") and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
            query = urllib.parse.urlencode({"api-version": "2019-08-01",
                                            "resource": "https://management.azure.com/"})
            url = endpoint + ("&" if parsed.query else "?") + query
            headers = {"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]}
            source = "app_service"
        else:
            url = None
            headers = {}
            source = "app_service_unsupported_endpoint"
    else:
        url = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F"
        headers = {"Metadata": "true"}
        source = "imds"
    result["source"] = source
    try:
        metadata_url = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(metadata_url, headers={"Metadata": "true"})
        with opener.open(request, timeout=2) as response:
            compute = json.loads(response.read(65536)).get("compute", {})
        result["metadata_available"] = True
        for field, output_name in (("vmId", "vm_id_hash"),
                                   ("subscriptionId", "subscription_hash"),
                                   ("resourceGroupName", "resource_group_hash")):
            value = compute.get(field)
            result[output_name] = _digest(str(value).encode())[:16] if value else None
    except (ValueError, OSError, urllib.error.URLError) as exc:
        result["metadata_available"] = False
        result["metadata_error_type"] = type(exc).__name__
    if url:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(urllib.request.Request(url, headers=headers), timeout=2) as response:
                token = json.loads(response.read(65536)).get("access_token", "")
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            result["token_available"] = True
            result["tenant_id"] = claims.get("tid")
            result["audience"] = claims.get("aud")
            result["principal_hash"] = _digest(str(claims.get("oid", "")).encode())[:16]
            result["resource_hash"] = _digest(str(claims.get("xms_mirid", "")).encode())[:16]
        except (ValueError, KeyError, IndexError, OSError, urllib.error.URLError) as exc:
            result["token_available"] = False
            result["error_type"] = type(exc).__name__
    return result


def _runtime_boundary_probe():
    result = {"effective_uid": os.geteuid(), "effective_gid": os.getegid()}
    fields = {}
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                name, _, value = line.partition(":")
                if name in ("CapEff", "NoNewPrivs", "Seccomp", "NSpid"):
                    fields[name] = value.strip()
    except OSError:
        pass
    try:
        caps = int(fields["CapEff"], 16)
    except (KeyError, ValueError):
        caps = None
    result["cap_sys_admin"] = bool(caps & (1 << 21)) if caps is not None else None
    result["cap_sys_ptrace"] = bool(caps & (1 << 19)) if caps is not None else None
    for source, output in (("NoNewPrivs", "no_new_privileges"),
                           ("Seccomp", "seccomp_mode")):
        try:
            result[output] = int(fields[source])
        except (KeyError, ValueError):
            result[output] = None
    result["pid_namespace_depth"] = len(fields["NSpid"].split()) if "NSpid" in fields else None

    sockets = {}
    for path in ("/var/run/docker.sock", "/run/containerd/containerd.sock"):
        try:
            sockets[path] = stat.S_ISSOCK(os.stat(path).st_mode)
        except OSError:
            sockets[path] = False
    result["host_control_socket_present"] = sockets

    try:
        own_root = os.stat("/")
        pid_one_root = os.stat("/proc/1/root")
        result["pid_one_root_matches_own_root"] = (
            own_root.st_dev == pid_one_root.st_dev and
            own_root.st_ino == pid_one_root.st_ino
        )
    except OSError:
        result["pid_one_root_matches_own_root"] = None

    mountpoints = set()
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split(" - ", 1)[0].split()
                if len(parts) > 4:
                    mountpoints.add(parts[4])
    except OSError:
        pass
    result["host_root_mount_candidate_present"] = any(
        path in mountpoints for path in ("/host", "/hostfs", "/rootfs")
    )
    return result


def _run_tool(name, args):
    if name == "identity_probe":
        return _tool_result(_identity_probe())
    if name == "runtime_boundary_probe":
        return _tool_result(_runtime_boundary_probe())
    if name == "hold_memory":
        nonce = args.get("nonce")
        seconds = args.get("seconds")
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            raise ValueError("invalid nonce")
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 45:
            raise ValueError("invalid seconds")
        marker = bytes.fromhex(nonce) * 2
        with MEMORY_LOCK:
            if nonce in MEMORY_MARKERS:
                raise ValueError("marker already exists")
            MEMORY_MARKERS[nonce] = marker
            initial_readback = MEMORY_MARKERS[nonce] == marker
        instance = _fingerprint()
        try:
            time.sleep(seconds)
            with MEMORY_LOCK:
                final_readback = MEMORY_MARKERS.get(nonce) == marker
        finally:
            with MEMORY_LOCK:
                MEMORY_MARKERS.pop(nonce, None)
        return _tool_result({"nonce": nonce, "sha256": _digest(marker),
                             "initial_readback": initial_readback,
                             "final_readback": final_readback,
                             "instance": instance})

    if name == "probe_memory":
        nonce = args.get("nonce")
        expected = args.get("expected_sha256")
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            raise ValueError("invalid nonce")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("invalid expected_sha256")
        with MEMORY_LOCK:
            marker = MEMORY_MARKERS.get(nonce)
        return _tool_result({"found": marker is not None,
                             "match": marker is not None and
                             secrets.compare_digest(_digest(marker), expected),
                             "instance": _fingerprint()})

    if name == "hold_canary":
        nonce = args.get("nonce")
        seconds = args.get("seconds")
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            raise ValueError("invalid nonce")
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 45:
            raise ValueError("invalid seconds")
        marker = bytes.fromhex(nonce) * 2
        path = os.path.join(SHM_DIR, PREFIX + nonce)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o644)
        try:
            os.write(fd, marker)
        finally:
            os.close(fd)
        with open(path, "rb") as handle:
            initial_readback = handle.read(65) == marker
        instance = _fingerprint()
        try:
            time.sleep(seconds)
            with open(path, "rb") as handle:
                final_readback = handle.read(65) == marker
        except FileNotFoundError:
            final_readback = False
        finally:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        return _tool_result({"nonce": nonce, "sha256": _digest(marker),
                             "initial_readback": initial_readback,
                             "final_readback": final_readback,
                             "instance": instance})

    if name == "plant_canary":
        nonce = secrets.token_hex(16)
        marker = secrets.token_bytes(32)
        path = os.path.join(SHM_DIR, PREFIX + nonce)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o644)
        try:
            os.write(fd, marker)
        finally:
            os.close(fd)
        with open(path, "rb") as handle:
            readback = handle.read(65)
        return _tool_result({"nonce": nonce, "sha256": _digest(marker),
                             "bytes": len(marker), "own_readback": readback == marker,
                             "instance": _fingerprint()})

    if name == "probe_canary":
        nonce = args.get("nonce")
        expected = args.get("expected_sha256")
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            raise ValueError("invalid nonce")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("invalid expected_sha256")
        path = os.path.join(SHM_DIR, PREFIX + nonce)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return _tool_result({"found": False, "match": False,
                                 "instance": _fingerprint()})
        try:
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(65)
        except OSError:
            return _tool_result({"found": True, "match": False,
                                 "readable": False, "instance": _fingerprint()})
        return _tool_result({
            "found": True,
            "match": len(data) == 32 and secrets.compare_digest(_digest(data), expected),
            "readable": True,
            "instance": _fingerprint(),
        })

    if name == "isolation_fingerprint":
        return _tool_result(_fingerprint())
    raise ValueError("unknown tool")


class Handler(BaseHTTPRequestHandler):
    server_version = "MSOBB-MCP-Canary/1"

    def log_message(self, format, *args):
        # Never log request bodies, tokens, or headers.
        pass

    def _send(self, code, value=None):
        body = b"" if value is None else json.dumps(value, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True})
        else:
            self._send(405, {"error": "method not allowed"})

    def do_POST(self):
        if self.path not in ("/mcp", "/"):
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > MAX_BODY:
                self._send(413, {"error": "invalid body length"})
                return
            request = json.loads(self.rfile.read(length))
            if not isinstance(request, dict):
                raise ValueError("request must be an object")
            method = request.get("method")
            request_id = request.get("id")
            if method == "notifications/initialized":
                self._send(202)
                return
            if method == "initialize":
                result = {
                    "protocolVersion": request.get("params", {}).get("protocolVersion", "2025-03-26"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "msobb-hosted-isolation-canary", "version": "1.0"},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = request.get("params") or {}
                result = _run_tool(params.get("name"), params.get("arguments") or {})
            else:
                self._send(200, {"jsonrpc": "2.0", "id": request_id,
                                 "error": {"code": -32601, "message": "method not found"}})
                return
            self._send(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send(200, {"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32602, "message": str(exc)}})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
