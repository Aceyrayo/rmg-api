from fastapi import APIRouter, HTTPException, Header, Request
from pydantic import BaseModel

from .auth_gate import recent_audit_events, verify_gate_password
from .pesapal_service import PesapalSandboxClient, map_pesapal_status

router = APIRouter(prefix="/api/savannah", tags=["Savannah Bank"])


class GateUnlockRequest(BaseModel):
    password: str


@router.get("/health")
def savannah_health() -> dict:
    return {
        "module": "savannah_bank",
        "status": "ready",
        "db_mode": "supabase_postgresql_only",
        "ddl_allowed": False,
    }


@router.post("/gate/unlock")
def unlock_gate(
    payload: GateUnlockRequest,
    x_actor_id: str | None = Header(default="session-user"),
) -> dict:
    ok, message = verify_gate_password(x_actor_id or "session-user", payload.password)
    if not ok:
        raise HTTPException(status_code=401, detail=message)
    return {"unlocked": True, "message": message}


@router.get("/audit/recent")
def get_recent_audit(limit: int = 25) -> dict:
    return {"events": recent_audit_events(limit=limit)}


# ======================= PESAPAL API 3.0 Sandbox =======================
_pesapal_client: PesapalSandboxClient | None = None


def _get_pesapal_client() -> PesapalSandboxClient:
    global _pesapal_client
    if _pesapal_client is None:
        _pesapal_client = PesapalSandboxClient()
    return _pesapal_client


@router.post("/pesapal/register-ipn")
async def register_ipn(url: str, request: Request) -> dict:
    """Register an IPN (Instant Payment Notification) endpoint URL."""
    client = _get_pesapal_client()
    # Use the request's host to build the full callback URL
    host = request.headers.get("Host", "")
    full_url = f"https://{host}{url}"
    result = client.register_ipn(url, ipn_notification_type="GET")
    return {"status": "registered", "ipn_url": full_url, "pesapal_response": result}


@router.post("/pesapal/initiate")
async def initiate_pesapal(order_payload: dict) -> dict:
    """Submit a payment order to Pesapal."""
    client = _get_pesapal_client()
    result = client.submit_order(order_payload)
    return {"status": "order_submitted", "pesapal_response": result}


@router.get("/pesapal/ipn")
@router.post("/pesapal/ipn")
async def pesapal_ipn(request: Request) -> dict:
    """Handle Pesapal IPN callback - re-query transaction status and map it."""
    client = _get_pesapal_client()

    order_tracking_id = ""
    for key in ("orderTrackingId", "OrderTrackingId", "order_tracking_id"):
        value = request.query_params.get(key)
        if value and value.strip():
            order_tracking_id = value.strip()
            break

    if not order_tracking_id and request.method == "POST":
        content_type = request.headers.get("content-type", "")
        try:
            if "application/json" in content_type:
                body = await request.json()
                if isinstance(body, dict):
                    for key in ("orderTrackingId", "OrderTrackingId", "order_tracking_id", "order_id", "OrderTrackingID"):
                        value = body.get(key)
                        if value and str(value).strip():
                            order_tracking_id = str(value).strip()
                            break
            elif "form" in content_type:
                form = await request.form()
                for key in ("orderTrackingId", "OrderTrackingId", "order_tracking_id", "order_id", "OrderTrackingID"):
                    value = form.get(key)
                    if value and str(value).strip():
                        order_tracking_id = str(value).strip()
                        break
        except Exception:
            pass

    if not order_tracking_id:
        raise HTTPException(status_code=400, detail="Missing orderTrackingId in IPN callback")

    status = client.get_transaction_status(order_tracking_id)
    mapped = map_pesapal_status(status.get("status_code"))
    return {
        "order_tracking_id": order_tracking_id,
        "status_code": status.get("status_code"),
        "status": mapped,
        "pesapal_raw": status,
    }


@router.get("/pesapal/status/{order_tracking_id}")
async def pesapal_status(order_tracking_id: str) -> dict:
    """Check the status of a Pesapal transaction by order tracking ID."""
    client = _get_pesapal_client()
    status = client.get_transaction_status(order_tracking_id)
    mapped = map_pesapal_status(status.get("status_code"))
    return {
        "order_tracking_id": order_tracking_id,
        "status_code": status.get("status_code"),
        "status": mapped,
        "pesapal_raw": status,
    }
