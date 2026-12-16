import httpx

from app.core.config import get_settings


class ConnectorNotConfiguredError(RuntimeError):
    """Raised when an external network controller URL is not configured."""


class BaseConnector:
    """Shared async HTTP/2 client configuration for network vendor connectors."""

    def __init__(self, base_url: str, *, timeout: float = 10.0, verify: bool | str | None = None) -> None:
        if not base_url:
            raise ConnectorNotConfiguredError(f"{self.__class__.__name__} base URL is not configured.")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        if verify is not None:
            self.verify = verify
        else:
            ca_path = get_settings().CA_CERT_PATH
            self.verify = ca_path if ca_path else True

    def client(
        self,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers or {},
            cookies=cookies or {},
            timeout=self.timeout,
            verify=self.verify,
        )
