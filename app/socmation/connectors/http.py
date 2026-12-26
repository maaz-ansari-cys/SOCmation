"""HTTPS client construction, read-only request guard and sanitized error classification (M6).

* TLS verification is on unless the profile says ``verify: false``. A
  configured ``ca_file`` is the only trust anchor; otherwise the bundled public
  CA store (certifi) is used. ``server_name`` sets the name the certificate must
  match (SNI and hostname check), so verification stays on when the endpoint is
  reached through a tunnel or port forward.
* Credentials are sent only as HTTP Basic auth (or a bearer token) and are
  registered with the redaction registry; every error message is truncated and
  redacted before it is logged, stored or printed.
* Each client accepts only an explicit allow-list of read-only requests.
"""

from __future__ import annotations

import errno
import re
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import certifi
import httpx
from pydantic import SecretStr

from socmation.config.logging_setup import redact
from socmation.config.secrets import MissingSecretError, RedactionRegistry, SecretResolver
from socmation.config.settings import HttpEndpointConfig

CONFIG_ERROR, TLS_ERROR, AUTH_FAILED, DISCONNECTED, BAD_RESPONSE = (
    "config_error", "tls_error", "auth_failed", "disconnected", "config_error",
)
_MAX_MESSAGE = 400


class ConnectorError(Exception):
    """A classified, sanitized failure. ``kind`` is a connector status value."""

    def __init__(self, kind: str, message: str) -> None:
        self.kind = kind
        self.message = message
        super().__init__(message)


class ReadOnlyViolation(RuntimeError):
    """A request outside the client's read-only allow-list. Indicates a defect; never sent."""


def endpoint_label(url: str) -> str:
    """scheme://host:port only, for status and logs."""
    parts = urlsplit(url)
    port = parts.port or 443
    host = f"[{parts.hostname}]" if parts.hostname and ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}:{port}"


def sanitize(text: str, registry: RedactionRegistry) -> str:
    text = re.sub(r"(?i)\b(authorization)\s*[:=]\s*\S+(\s+[A-Za-z0-9._~+/=-]+)?", r"\1: ***", text)
    text = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 ***", text)
    text = redact(text, registry)
    return text if len(text) <= _MAX_MESSAGE else text[: _MAX_MESSAGE - 3] + "..."


def ssl_context(endpoint: HttpEndpointConfig) -> ssl.SSLContext:
    tls = endpoint.tls
    if not tls.verify:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if tls.ca_file is not None:
        if not tls.ca_file.is_file():
            raise ConnectorError(CONFIG_ERROR, f"CA file {tls.ca_file} does not exist or is not a file")
        try:
            return ssl.create_default_context(cafile=str(tls.ca_file))
        except (ssl.SSLError, OSError) as exc:
            raise ConnectorError(CONFIG_ERROR, f"CA file {tls.ca_file} is not a valid PEM bundle: {exc}") from None
    return ssl.create_default_context(cafile=certifi.where())


def resolve_password(endpoint: HttpEndpointConfig, secrets: SecretResolver) -> SecretStr | None:
    if endpoint.password_secret is None:
        return None
    try:
        return secrets.require(endpoint.password_secret)
    except MissingSecretError:
        raise ConnectorError(
            CONFIG_ERROR,
            f"secret {endpoint.password_secret!r} is not set (environment variable SOCMATION_{endpoint.password_secret.upper()})",
        ) from None


@dataclass(frozen=True)
class Allowed:
    method: str
    path: Callable[[str], bool]


class GuardedClient:
    """httpx client restricted to an allow-list of read-only requests, with error classification."""

    def __init__(
        self, endpoint: HttpEndpointConfig, *, allowed: list[Allowed], registry: RedactionRegistry,
        auth: httpx.Auth | None, transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.registry = registry
        self._allowed = allowed
        self.label = endpoint_label(endpoint.url)
        self._extensions = {"sni_hostname": endpoint.tls.server_name} if endpoint.tls.server_name else {}
        timeout = httpx.Timeout(endpoint.read_timeout_seconds, connect=endpoint.connect_timeout_seconds)
        self._client = httpx.Client(
            base_url=endpoint.url, verify=ssl_context(endpoint), timeout=timeout, auth=auth, transport=transport,
            follow_redirects=False, trust_env=False, headers={"Accept": "application/json"},
        )

    def __enter__(self) -> "GuardedClient":
        return self

    def __exit__(self, *exc) -> None:
        self._client.close()

    def close(self) -> None:
        self._client.close()

    def request_json(self, method: str, path: str, *, json: dict | None = None, params: dict | None = None,
                     headers: dict | None = None, ok_statuses: tuple[int, ...] = (200,)) -> tuple[int, object]:
        if not any(a.method == method and a.path(path) for a in self._allowed):
            raise ReadOnlyViolation(f"{method} {path} is not an allowed read-only request")
        try:
            response = self._client.request(method, path, json=json, params=params, headers=headers,
                                            extensions=self._extensions)
        except httpx.TimeoutException as exc:
            phase = "connect" if isinstance(exc, httpx.ConnectTimeout) else "read"
            limit = self.endpoint.connect_timeout_seconds if phase == "connect" else self.endpoint.read_timeout_seconds
            raise ConnectorError(DISCONNECTED, f"{self.label}: {phase} timed out after {limit:g}s") from None
        except httpx.TransportError as exc:
            raise self._classify_transport(exc) from None
        if response.status_code not in ok_statuses:
            raise self._classify_status(response)
        try:
            return response.status_code, response.json()
        except ValueError:
            kind = response.headers.get("content-type", "unknown content type")
            raise ConnectorError(
                BAD_RESPONSE,
                f"{self.label}: response is not JSON ({kind}); check that the URL points at the right service and port",
            ) from None

    # ------------------------------------------------------------------ classification

    def _classify_transport(self, exc: Exception) -> ConnectorError:
        chain, cause = [], exc
        while cause is not None and len(chain) < 10:
            chain.append(cause)
            cause = cause.__cause__ or cause.__context__
        for item in chain:
            if isinstance(item, ssl.SSLCertVerificationError):
                hint = ""
                reason = f"{item.verify_message or ''} {item}".lower()
                if "hostname" in reason or "ip address mismatch" in reason:
                    hint = "; the certificate does not name this host: set tls.server_name to a name in the certificate"
                elif "self-signed" in reason or "unable to get local issuer" in reason:
                    hint = "; set tls.ca_file to the CA that issued the server certificate"
                return ConnectorError(TLS_ERROR, sanitize(
                    f"{self.label}: TLS certificate verification failed: {item.verify_message or item}{hint}", self.registry))
            if isinstance(item, ssl.SSLError):
                return ConnectorError(TLS_ERROR, sanitize(f"{self.label}: TLS handshake failed: {item}", self.registry))
            if isinstance(item, socket.gaierror):
                return ConnectorError(DISCONNECTED, f"{self.label}: host name cannot be resolved")
            if isinstance(item, ConnectionRefusedError) or getattr(item, "errno", None) in (errno.ECONNREFUSED, 10061):
                return ConnectorError(DISCONNECTED, f"{self.label}: connection refused (service not listening on this "
                                                    "address, or blocked)")
        text = str(exc).lower()
        if "certificate verify failed" in text:
            return ConnectorError(TLS_ERROR, sanitize(f"{self.label}: TLS certificate verification failed: {exc}", self.registry))
        if "refused" in text:
            return ConnectorError(DISCONNECTED, f"{self.label}: connection refused (service not listening on this "
                                                "address, or blocked)")
        if "getaddrinfo" in text or "name or service not known" in text or "nodename" in text:
            return ConnectorError(DISCONNECTED, f"{self.label}: host name cannot be resolved")
        return ConnectorError(DISCONNECTED, sanitize(f"{self.label}: {type(exc).__name__}: {exc}", self.registry))

    def _classify_status(self, response: httpx.Response) -> ConnectorError:
        status = response.status_code
        reason = _error_reason(response)
        if status == 401:
            return ConnectorError(AUTH_FAILED, f"{self.label}: authentication failed (HTTP 401)")
        if status == 403:
            missing = re.findall(r"no permissions for \[([^\]]+)\]", reason)
            detail = f": missing permission {', '.join(missing)}" if missing else ""
            return ConnectorError(AUTH_FAILED, sanitize(f"{self.label}: permission denied (HTTP 403){detail}", self.registry))
        if status in (301, 302, 303, 307, 308):
            return ConnectorError(BAD_RESPONSE, f"{self.label}: unexpected redirect (HTTP {status}); "
                                                "is this the Dashboard instead of the Indexer or API?")
        if status >= 500 or status == 429:
            return ConnectorError(DISCONNECTED, sanitize(f"{self.label}: service unavailable (HTTP {status}) {reason}", self.registry))
        return ConnectorError(BAD_RESPONSE, sanitize(f"{self.label}: request rejected (HTTP {status}) {reason}", self.registry))


def _error_reason(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return ""
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            causes = error.get("root_cause")
            if isinstance(causes, list) and causes and isinstance(causes[0], dict):
                return str(causes[0].get("reason", ""))[:300]
            return str(error.get("reason", ""))[:300]
        if isinstance(error, str):
            return error[:300]
        for key in ("detail", "title", "message"):
            if isinstance(body.get(key), str):
                return body[key][:300]
    return ""


def basic_auth(endpoint: HttpEndpointConfig, password: SecretStr | None) -> httpx.Auth | None:
    if endpoint.username is None or password is None:
        return None
    return httpx.BasicAuth(endpoint.username, password.get_secret_value())
