import os
import time
import urllib.error
import urllib.request
import json
from typing import Any


SANDBOX_BASE_URL = "https://cybqa.pesapal.com/pesapalv3"
LIVE_BASE_URL = "https://pay.pesapal.com/v3"


class PesapalSandboxClient:
    def __init__(self) -> None:
        env = (os.getenv("PESAPAL_ENV") or "sandbox").strip().lower()
        self.base_url = LIVE_BASE_URL if env == "live" else SANDBOX_BASE_URL
        self.consumer_key = (os.getenv("PESAPAL_CONSUMER_KEY") or "").strip()
        self.consumer_secret = (os.getenv("PESAPAL_CONSUMER_SECRET") or "").strip()
        self._token: str | None = None
        self._token_expires_at: float = 0.0

    def _request_json(self, method: str, path: str, payload: dict[str, Any] | None = None, token: str | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Pesapal HTTP {exc.code}: {body}") from exc

    def get_token(self) -> str:
        now = time.time()
        if self._token and now < self._token_expires_at:
            return self._token
        if not self.consumer_key or not self.consumer_secret:
            raise RuntimeError("PESAPAL_CONSUMER_KEY and PESAPAL_CONSUMER_SECRET are required.")

        res = self._request_json(
            "POST",
            "/api/Auth/RequestToken",
            {"consumer_key": self.consumer_key, "consumer_secret": self.consumer_secret},
        )
        token = res.get("token")
        if not token:
            raise RuntimeError(f"Pesapal token missing: {res}")
        # Pesapal bearer tokens last up to 5 minutes; refresh early.
        self._token = token
        self._token_expires_at = now + 240
        return token

    def register_ipn(self, url: str, ipn_notification_type: str = "GET") -> dict[str, Any]:
        token = self.get_token()
        return self._request_json(
            "POST",
            "/api/URLSetup/RegisterIPN",
            {"url": url, "ipn_notification_type": ipn_notification_type},
            token=token,
        )

    def submit_order(self, order_payload: dict[str, Any]) -> dict[str, Any]:
        token = self.get_token()
        return self._request_json("POST", "/api/Transactions/SubmitOrderRequest", order_payload, token=token)

    def get_transaction_status(self, order_tracking_id: str) -> dict[str, Any]:
        token = self.get_token()
        return self._request_json(
            "GET",
            f"/api/Transactions/GetTransactionStatus?orderTrackingId={order_tracking_id}",
            token=token,
        )


def map_pesapal_status(status_code: int | str | None) -> str:
    code = str(status_code).strip() if status_code is not None else ""
    if code == "1":
        return "completed"
    if code == "3":
        return "reversed"
    return "payment_failed"
