import os
import uuid
from decimal import Decimal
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

    # Extract fields from the incoming payload
    account_id = order_payload.get("account_id")
    amount = order_payload.get("amount")
    currency = order_payload.get("currency", "KES")
    phone = order_payload.get("phone", "")
    email = order_payload.get("email", "")
    description = order_payload.get("description", "SavannaBank Top-Up")
    idempotency_key = order_payload.get("idempotency_key")

    # Generate a unique merchant_reference if not provided
    merchant_reference = order_payload.get("merchant_reference")
    if not merchant_reference:
        merchant_reference = f"SVB-{uuid.uuid4().hex[:12]}"

    # Validate required fields
    if not amount:
        raise HTTPException(status_code=400, detail="Amount is required.")
    if not currency:
        raise HTTPException(status_code=400, detail="Currency is required.")

    # Use Decimal for monetary math (never floats)
    try:
        amount_decimal = Decimal(str(amount))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid amount format.")

    # Persist pending top-up record using RecordDB (existing table, no new schema)
    try:
        from main import RecordDB, SessionLocal
        db = SessionLocal()
        try:
            import json
            db.add(RecordDB(
                kind="pesapal_pending_topup",
                data=json.dumps({
                    "merchant_reference": merchant_reference,
                    "account_id": account_id,
                    "amount": str(amount_decimal),
                    "currency": currency,
                    "status": "pending",
                    "phone": phone,
                    "email": email,
                }),
                created_at=__import__("datetime").datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            ))
            db.commit()
        finally:
            db.close()
    except Exception:
        pass  # Non-fatal; top-up still proceeds

    # Build callback_url from environment or request host
    callback_url = order_payload.get("callback_url") or os.getenv("PESAPAL_CALLBACK_URL", "")
    if not callback_url:
        # Fallback: build from FRONTEND_URL
        frontend_url = os.getenv("FRONTEND_URL", "https://rmg-site.vercel.app")
        callback_url = f"{frontend_url}/bank/accounts"

    # Get IPN ID from environment
    ipn_id = os.getenv("PESAPAL_IPN_ID", "").strip()

    # Build the Pesapal SubmitOrderRequest payload
    pesapal_payload = {
        "id": merchant_reference,
        "currency": currency,
        "amount": float(amount_decimal),  # Pesapal expects a number
        "description": description,
        "callback_url": callback_url,
        "notification_id": ipn_id,
        "billing_address": {
            "phone_number": phone,
            "email_address": email,
            "country_code": "KE",
            "first_name": "",
            "middle_name": "",
            "last_name": "",
            "line_1": "",
            "line_2": "",
            "city": "",
            "state": "",
            "postal_code": "",
            "zip_code": "",
        },
    }

    # Add merchant_reference to the payload if Pesapal supports it
    pesapal_payload["merchant_reference"] = merchant_reference

    try:
        result = client.submit_order(pesapal_payload)
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=f"Pesapal API error: {str(e)}")

    # Check for error or missing redirect_url/order_tracking_id
    if not result or isinstance(result, dict) and result.get("error"):
        error_msg = result.get("message") or result.get("error") or "Pesapal returned an error"
        raise HTTPException(status_code=502, detail=f"Pesapal error: {error_msg}")

    redirect_url = result.get("redirect_url") or result.get("redirectUrl") or ""
    order_tracking_id = result.get("order_tracking_id") or result.get("orderTrackingId") or result.get("orderTrackingID") or ""

    if not redirect_url:
        raise HTTPException(
            status_code=502,
            detail=f"Pesapal did not return a redirect URL. Response keys: {', '.join(result.keys()) if isinstance(result, dict) else 'unknown'}"
        )

    if not order_tracking_id:
        raise HTTPException(
            status_code=502,
            detail=f"Pesapal did not return an order tracking ID. Response keys: {', '.join(result.keys()) if isinstance(result, dict) else 'unknown'}"
        )

    return {
        "status": "ok",
        "order_tracking_id": order_tracking_id,
        "merchant_reference": merchant_reference,
        "redirect_url": redirect_url,
        "pesapal_raw": result,
    }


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
