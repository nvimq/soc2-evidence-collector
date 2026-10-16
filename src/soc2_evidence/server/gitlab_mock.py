"""In-process mock GitLab API server replaying recorded JSON fixtures."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse


def _find_fixtures_dir() -> Path:
    """Locate tests/fixtures/gitlab directory."""
    candidates = [
        Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "gitlab",
        Path("tests/fixtures/gitlab"),
        Path.cwd() / "tests" / "fixtures" / "gitlab",
    ]
    for c in candidates:
        if c.exists() and (c / "compliant_project.json").exists():
            return c
    raise FileNotFoundError("Could not locate tests/fixtures/gitlab directory")


class GitLabFixtureHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving recorded GitLab REST API v4 responses."""

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default HTTP request logging to keep CLI/demo output clean."""
        pass

    def do_GET(self) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        fixtures_dir = _find_fixtures_dir()

        # Handle health check
        if path in ("/health", "/api/v4/version"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":"17.4.0-ee","revision":"mock"}')
            return

        # Route matching based on project ID or slug
        # Project 101 or platform-infrastructure -> compliant
        # Project 102 or legacy-unprotected-app -> non-compliant
        is_non_compliant = "102" in path or "legacy-unprotected-app" in path

        if path.endswith("/approvals"):
            fixture = (
                "non_compliant_approvals.json" if is_non_compliant else "compliant_approvals.json"
            )
        elif path.endswith("/protected_branches"):
            fixture = (
                "non_compliant_protected_branches.json"
                if is_non_compliant
                else "compliant_protected_branches.json"
            )
        elif path.endswith("/variables"):
            fixture = (
                "non_compliant_variables.json" if is_non_compliant else "compliant_variables.json"
            )
        elif path.endswith("/job_token_scope"):
            fixture = (
                "non_compliant_job_token_scope.json"
                if is_non_compliant
                else "compliant_job_token_scope.json"
            )
        elif "/projects/" in path:
            fixture = "non_compliant_project.json" if is_non_compliant else "compliant_project.json"
        else:
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"message":"404 Not Found"}')
            return

        file_path = fixtures_dir / fixture
        if not file_path.exists():
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": f"Fixture {fixture} missing"}).encode("utf-8"))
            return

        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class GitLabFixtureServer:
    """Threaded local HTTP server serving recorded GitLab v4 API fixtures."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.base_url: str = ""

    def start(self) -> str:
        """Start the mock server in a daemon thread and return the base URL."""
        self._server = HTTPServer((self.host, self.port), GitLabFixtureHandler)
        self.port = self._server.server_port
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        """Stop the mock HTTP server."""
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> GitLabFixtureServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
