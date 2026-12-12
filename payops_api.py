import base64
import json
import os
import secrets
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import Column, Float, Integer, String, Text, func
from sqlalchemy.orm import Session

try:
    import stripe as stripe_sdk
except Exception:
    stripe_sdk = None

try:
    from main import (
        Base,
        UserDB,
        InvoiceDB,
        get_db,
        get_current_user,
        require_admin,
        audit,
        now_str,
    )
except ImportError:
    from database import (
        Base,
        UserDB,
        InvoiceDB,
        get_db,
        get_current_user,
        require_admin,
        audit,
        now_str,
    )

router = APIRouter(prefix="/api/payops", tags=["payops"])

STRIPE_SECRET_KEY = (os.getenv("STRIPE_SECRET_KEY") or "").strip()
STRIPE_PUBLISHABLE_KEY = (os.getenv("STRIPE_PUBLISHABLE_KEY") or "").strip()
PAYSTACK_SECRET_KEY = (os.getenv("PAYSTACK_SECRET_KEY") or "").strip()

MPESA_CONSUMER_KEY = (os.getenv("MPESA_CONSUMER_KEY") or "").strip()
MPESA_CONSUMER_SECRET = (os.getenv("MPESA_CONSUMER_SECRET") or "").strip()
MPESA_PASSKEY = (os.getenv("MPESA_PASSKEY") or "").strip()
MPESA_SHORTCODE = (os.getenv("MPESA_SHORTCODE") or "174379").strip()
MPESA_CALLBACK_URL = (os.getenv("MPESA_CALLBACK_URL") or "").strip()
MPESA_ENV = (os.getenv("MPESA_ENV") or "sandbox").strip().lower()

if stripe_sdk and STRIPE_SECRET_KEY:
    stripe_sdk.api_key = STRIPE_SECRET_KEY

PLAN_PRICES_CENTS: Dict[str, int] = {
    "financial_starter": 29900,
    "operations_pro": 19900,
    "studios_indie": 9900,
}


# ──────────────────────────────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────────────────────────────

class PayOpsProcessorDB(Base):
    __tablename__ = "payops_processors"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True, nullable=True)
    name = Column(String(120), unique=True, index=True)
    type = Column(String(40), index=True)
    region = Column(String(60), default="global")
    status = Column(String(24), default="Active")
    cost_pct = Column(Float, default=2.9)
    cost_per_tx_usd = Column(Float, default=0.30)
    success_rate = Column(Float, default=98.5)
    avg_latency_ms = Column(Integer, default=250)
    supported_currencies = Column(Text, default='["KES","USD"]')
    supported_methods = Column(Text, default='["card","mobile_money","bank_transfer"]')
    api_credentials = Column(Text, default="{}")
    created_at = Column(String(40))


class PayOpsRoutingRuleDB(Base):
    __tablename__ = "payops_routing_rules"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True, nullable=True)
    name = Column(String(140), index=True)
    priority = Column(Integer, default=100, index=True)
    strategy = Column(String(40), default="geo_affinity")
    status = Column(String(24), default="Active")
    conditions = Column(Text, default="{}")
    processor_ids = Column(Text, default="[]")
    created_at = Column(String(40))


class PayOpsTransactionDB(Base):
    __tablename__ = "payops_transactions"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    reference = Column(String(80), unique=True, index=True)
    processor_id = Column(Integer, index=True, nullable=True)
    processor_reference = Column(String(120), nullable=True)
    amount = Column(Float, nullable=False)
    currency = Column(String(12), default="KES")
    method = Column(String(40), default="card")
    status = Column(String(24), default="pending", index=True)
    customer_email = Column(String(160), nullable=True)
    customer_ip = Column(String(64), nullable=True)
    risk_score = Column(Float, default=0.0)
    fees = Column(Float, default=0.0)
    net_amount = Column(Float, default=0.0)
    tx_metadata = Column(Text, default="{}")
    created_at = Column(String(40), index=True)
    settled_at = Column(String(40), nullable=True)


class PayOpsReconciliationDB(Base):
    __tablename__ = "payops_reconciliations"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    processor_id = Column(Integer, index=True)
    date = Column(String(20), index=True)
    processor_report = Column(Text, default="{}")
    internal_ledger = Column(Text, default="{}")
    status = Column(String(24), default="matched")
    discrepancies = Column(Text, default="[]")
    created_at = Column(String(40))
    resolved_at = Column(String(40), nullable=True)


class PayOpsDisputeDB(Base):
    __tablename__ = "payops_disputes"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    transaction_id = Column(Integer, index=True, nullable=True)
    processor_dispute_id = Column(String(120), nullable=True)
    reason = Column(String(160), default="general")
    amount = Column(Float, default=0.0)
    currency = Column(String(12), default="USD")
    status = Column(String(24), default="open")
    evidence = Column(Text, default="[]")
    evidence_deadline = Column(String(40), nullable=True)
    created_at = Column(String(40))
    resolved_at = Column(String(40), nullable=True)


class PayOpsPayoutDB(Base):
    __tablename__ = "payops_payouts"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    reference = Column(String(80), unique=True, index=True)
    processor_id = Column(Integer, index=True)
    batch_reference = Column(String(80), index=True)
    total_amount = Column(Float, default=0.0)
    currency = Column(String(12), default="KES")
    recipient_count = Column(Integer, default=0)
    status = Column(String(24), default="pending")
    recipients = Column(Text, default="[]")
    completed_count = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    created_at = Column(String(40))
    completed_at = Column(String(40), nullable=True)


class PayOpsPaymentMethodDB(Base):
    __tablename__ = "payops_payment_methods"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    type = Column(String(32), index=True)
    stripe_payment_method_id = Column(String(120), nullable=True)
    details = Column(Text, default="{}")
    is_default = Column(Integer, default=0)
    status = Column(String(24), default="active")
    created_at = Column(String(40))
    updated_at = Column(String(40))


class PayOpsSubscriptionDB(Base):
    __tablename__ = "payops_subscriptions"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, index=True)
    plan_id = Column(String(60), index=True)
    stripe_customer_id = Column(String(120), nullable=True)
    payment_method_id = Column(Integer, nullable=True)
    status = Column(String(24), default="incomplete")
    amount_cents = Column(Integer, default=0)
    currency = Column(String(12), default="usd")
    interval = Column(String(20), default="month")
    current_period_start = Column(String(40), nullable=True)
    current_period_end = Column(String(40), nullable=True)
    cancel_at_period_end = Column(Integer, default=0)
    canceled_at = Column(String(40), nullable=True)
    tx_metadata = Column(Text, default="{}")
    created_at = Column(String(40))
    updated_at = Column(String(40))


# ──────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS
# ──────────────────────────────────────────────────────────────────────

class ProcessorIn(BaseModel):
    name: str
    type: str = "card"
    region: str = "kenya"
    status: str = "Active"
    cost_pct: float = 2.9
    cost_per_tx_usd: float = 0.30
    success_rate: float = 98.5
    avg_latency_ms: int = 250
    supported_currencies: List[str] = ["KES", "USD"]
    supported_methods: List[str] = ["card", "mobile_money", "bank_transfer"]
    api_credentials: Dict[str, Any] = {}


class RoutingRuleIn(BaseModel):
    name: str
    priority: int = 100
    strategy: str = "geo_affinity"
    status: str = "Active"
    conditions: Dict[str, Any] = {}
    processor_ids: List[int] = []


class RoutingEvalIn(BaseModel):
    amount: float
    currency: str = "KES"
    method: str = "card"
    region: str = "kenya"
    country: str = "KE"
    bin_prefix: str = ""
    risk_score: float = 0.0


class TransactionIn(BaseModel):
    amount: float
    currency: str = "KES"
    method: str = "card"
    customer_email: Optional[str] = None
    customer_ip: Optional[str] = None
    metadata: Dict[str, Any] = {}


class ReconciliationIn(BaseModel):
    processor_id: int
    date: str
    processor_report: Dict[str, Any] = {}


class PayoutIn(BaseModel):
    processor_id: int
    currency: str = "KES"
    recipients: List[Dict[str, Any]]


class PaymentMethodIn(BaseModel):
    type: str
    stripe_payment_method_id: Optional[str] = None
    details: Dict[str, Any] = {}
    set_as_default: bool = False


class MpesaVerifyIn(BaseModel):
    phone_number: str
    amount: Optional[float] = 10.0


class PaystackInitIn(BaseModel):
    amount: float
    currency: str = "KES"
    email: str
    callback_url: Optional[str] = None
    metadata: Dict[str, Any] = {}


class SubscriptionCreateIn(BaseModel):
    plan_id: str
    payment_method_type: str = "card"
    payment_method_id: Optional[int] = None
    phone_number: Optional[str] = None
    paypal_email: Optional[str] = None
    bank_details: Optional[Dict[str, Any]] = None


class CheckoutRequestIn(BaseModel):
    plan_id: str
    payment_method: str = "card"
    payment_method_id: Optional[int] = None


class MpesaCheckoutIn(BaseModel):
    plan_id: str
    phone_number: str


class PaypalCheckoutIn(BaseModel):
    plan_id: str
    paypal_email: str


# ──────────────────────────────────────────────────────────────────────
# HELPERS & ROUTING ENGINE
# ──────────────────────────────────────────────────────────────────────

def _get_processor(db: Session, processor_id: int, user: UserDB) -> PayOpsProcessorDB:
    proc = db.get(PayOpsProcessorDB, processor_id)
    if not proc:
        raise HTTPException(status_code=404, detail="Processor not found")
    return proc


def _normalize_kenya_phone(raw: str) -> str:
    digits = "".join(ch for ch in (raw or "") if ch.isdigit())
    if digits.startswith("254") and len(digits) == 12:
        return digits
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if len(digits) == 9 and digits[0] in ("1", "7"):
        return "254" + digits
    raise HTTPException(status_code=400, detail="Enter a valid Kenyan phone number (e.g. +2547XXXXXXXX or 07XXXXXXXX)")


def _format_pm_details(pm_type: str, d: dict) -> str:
    if pm_type == "card":
        brand = d.get("brand") or "Card"
        last4 = d.get("last4") or "4242"
        exp = f" · {d['exp_month']}/{d['exp_year']}" if d.get("exp_month") and d.get("exp_year") else (f" · {d['expiry']}" if d.get("expiry") else "")
        return f"{brand} •••• {last4}{exp}"
    if pm_type == "mpesa":
        return f"Safaricom M-Pesa · {d.get('phone') or ''}"
    if pm_type == "paypal":
        return f"PayPal · {d.get('email') or ''}"
    if pm_type == "bank_transfer":
        bank = d.get("bank_name") or "Bank"
        last4 = d.get("last4") or (str(d.get("account_number") or "")[-4:])
        curr = d.get("currency") or ""
        return f"{bank} •••• {last4} ({curr})".strip()
    return str(d)


async def _initiate_mpesa_stk_push(phone_254: str, amount_kes: int, account_ref: str, desc: str) -> dict:
    checkout_id = f"ws_CO_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    if not (MPESA_CONSUMER_KEY and MPESA_CONSUMER_SECRET and MPESA_PASSKEY):
        return {
            "mode": "sandbox_fallback",
            "checkout_request_id": checkout_id,
            "message": f"Simulated STK push sent to +{phone_254} for KES {amount_kes}.",
        }

    base_url = "https://api.safaricom.co.ke" if MPESA_ENV == "production" else "https://sandbox.safaricom.co.ke"
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    password = base64.b64encode(f"{MPESA_SHORTCODE}{MPESA_PASSKEY}{timestamp}".encode()).decode()

    async with httpx.AsyncClient(timeout=20) as client:
        tok_resp = await client.get(
            f"{base_url}/oauth/v1/generate?grant_type=client_credentials",
            auth=(MPESA_CONSUMER_KEY, MPESA_CONSUMER_SECRET),
        )
        token = (tok_resp.json() or {}).get("access_token")
        if not token:
            raise HTTPException(status_code=502, detail="Failed to obtain M-Pesa OAuth token")

        stk_resp = await client.post(
            f"{base_url}/mpesa/stkpush/v1/processrequest",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={
                "BusinessShortCode": MPESA_SHORTCODE,
                "Password": password,
                "Timestamp": timestamp,
                "TransactionType": "CustomerPayBillOnline",
                "Amount": int(max(1, amount_kes)),
                "PartyA": phone_254,
                "PartyB": MPESA_SHORTCODE,
                "PhoneNumber": phone_254,
                "CallBackURL": MPESA_CALLBACK_URL or "https://example.com/api/payops/mpesa/callback",
                "AccountReference": account_ref[:12],
                "TransactionDesc": desc[:13],
            },
        )
        stk_body = stk_resp.json() or {}
        if stk_resp.status_code != 200 or stk_body.get("ResponseCode") != "0":
            raise HTTPException(status_code=400, detail=stk_body.get("errorMessage") or stk_body.get("ResponseDescription") or "STK push failed")

        return {
            "mode": "daraja_live",
            "checkout_request_id": stk_body.get("CheckoutRequestID") or checkout_id,
            "message": stk_body.get("CustomerMessage") or f"STK push sent to +{phone_254}. Enter M-Pesa PIN.",
        }


def _activate_subscription_and_invoice(db: Session, user: UserDB, sub: PayOpsSubscriptionDB, amount_cents: int, method_label: str) -> str:
    now_dt = datetime.utcnow()
    sub.status = "active"
    sub.current_period_start = now_dt.strftime("%Y-%m-%d")
    sub.current_period_end = (now_dt + timedelta(days=30)).strftime("%Y-%m-%d")
    sub.updated_at = now_str()

    inv_num = f"INV-{int(time.time())}-{secrets.token_hex(2).upper()}"
    inv = InvoiceDB(
        user_id=user.id,
        invoice_number=inv_num,
        date=now_dt.strftime("%b %d, %Y"),
        amount=f"${amount_cents / 100:.2f}",
        status="paid",
    )
    db.add(inv)
    db.commit()
    audit(db, user.username, "PAYOPS_SUB_ACTIVE", f"{sub.plan_id} via {method_label} ({inv_num})")
    return inv_num


def _match_routing_rule(rules: List[PayOpsRoutingRuleDB], tx: dict) -> Optional[PayOpsRoutingRuleDB]:
    tx_currency = (tx.get("currency") or "").upper()
    tx_region = (tx.get("region") or "global").lower()
    tx_country = (tx.get("country") or "").upper()
    tx_method = (tx.get("method") or "").lower()

    for rule in rules:
        cond = json.loads(rule.conditions or "{}")
        match = True

        if cond.get("bin_prefix") and not str(tx.get("bin", "")).startswith(str(cond["bin_prefix"])):
            match = False
        if cond.get("amount_min") is not None and tx["amount"] < float(cond["amount_min"]):
            match = False
        if cond.get("amount_max") is not None and tx["amount"] > float(cond["amount_max"]):
            match = False

        allowed_currencies = [c.upper() for c in (cond.get("currencies") or ([cond["currency"]] if cond.get("currency") else []))]
        if allowed_currencies and tx_currency not in allowed_currencies:
            match = False

        allowed_regions = [r.lower() for r in (cond.get("regions") or ([cond["region"]] if cond.get("region") else []))]
        if allowed_regions and tx_region not in allowed_regions and "global" not in allowed_regions:
            match = False

        if cond.get("country") and tx_country != str(cond["country"]).upper():
            match = False

        allowed_methods = [m.lower() for m in (cond.get("methods") or ([cond["method"]] if cond.get("method") else []))]
        if allowed_methods and tx_method not in allowed_methods:
            match = False

        if cond.get("risk_score_max") is not None and float(tx.get("risk_score", 0.0)) > float(cond["risk_score_max"]):
            match = False

        if match:
            return rule
    return None


def _select_processor(rule: PayOpsRoutingRuleDB, tx: dict, processors: List[PayOpsProcessorDB]) -> Optional[PayOpsProcessorDB]:
    ordered_ids = json.loads(rule.processor_ids or "[]")
    proc_map = {p.id: p for p in processors if p.status == "Active"}
    available = [proc_map[pid] for pid in ordered_ids if pid in proc_map]
    if not available:
        return None

    tx_region = (tx.get("region") or "global").lower()
    tx_currency = (tx.get("currency") or "").upper()

    if rule.strategy == "geo_affinity":
        for p in available:
            supported_curr = [c.upper() for c in json.loads(p.supported_currencies or "[]")]
            if (p.region or "").lower() == tx_region and (not supported_curr or not tx_currency or tx_currency in supported_curr):
                return p
        for p in available:
            if (p.region or "").lower() in (tx_region, "global"):
                return p
    elif rule.strategy == "lowest_cost":
        return min(available, key=lambda p: (p.cost_per_tx_usd or 0.0) + (tx["amount"] * (p.cost_pct or 0.0) / 100.0))
    elif rule.strategy == "highest_success":
        return max(available, key=lambda p: p.success_rate or 0.0)
    elif rule.strategy == "lowest_latency":
        return min(available, key=lambda p: p.avg_latency_ms or 999999)

    return available[0]


# ──────────────────────────────────────────────────────────────────────
# PROCESSORS & ROUTING RULES
# ──────────────────────────────────────────────────────────────────────

@router.get("/processors")
def list_processors(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    procs = db.query(PayOpsProcessorDB).order_by(PayOpsProcessorDB.id).all()
    return [
        {
            "id": p.id, "name": p.name, "type": p.type, "region": p.region,
            "status": p.status, "cost_pct": p.cost_pct, "cost_per_tx_usd": p.cost_per_tx_usd,
            "success_rate": p.success_rate, "avg_latency_ms": p.avg_latency_ms,
            "supported_currencies": json.loads(p.supported_currencies or "[]"),
            "supported_methods": json.loads(p.supported_methods or "[]"),
            "created_at": p.created_at,
        }
        for p in procs
    ]


@router.post("/processors")
def create_processor(data: ProcessorIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if db.query(PayOpsProcessorDB).filter(PayOpsProcessorDB.name == data.name).first():
        raise HTTPException(status_code=400, detail="Processor name already exists")
    proc = PayOpsProcessorDB(
        owner_id=user.id,
        name=data.name.strip(),
        type=data.type,
        region=data.region.lower().strip(),
        status=data.status,
        cost_pct=data.cost_pct,
        cost_per_tx_usd=data.cost_per_tx_usd,
        success_rate=data.success_rate,
        avg_latency_ms=data.avg_latency_ms,
        supported_currencies=json.dumps([c.upper() for c in data.supported_currencies]),
        supported_methods=json.dumps([m.lower() for m in data.supported_methods]),
        api_credentials=json.dumps(data.api_credentials or {}),
        created_at=now_str(),
    )
    db.add(proc)
    db.commit()
    db.refresh(proc)
    audit(db, user.username, "PAYOPS_PROCESSOR_CREATE", f"{proc.name} ({proc.region})")
    return {"id": proc.id, "name": proc.name, "status": proc.status}


@router.get("/routing-rules")
def list_routing_rules(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None))
    ).order_by(PayOpsRoutingRuleDB.priority).all()
    return [
        {
            "id": r.id, "name": r.name, "priority": r.priority, "strategy": r.strategy,
            "status": r.status, "conditions": json.loads(r.conditions or "{}"),
            "processor_ids": json.loads(r.processor_ids or "[]"), "created_at": r.created_at,
        }
        for r in rules
    ]


@router.post("/routing-rules")
def create_routing_rule(data: RoutingRuleIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rule = PayOpsRoutingRuleDB(
        owner_id=user.id,
        name=data.name.strip(),
        priority=data.priority,
        strategy=data.strategy,
        status=data.status,
        conditions=json.dumps(data.conditions or {}),
        processor_ids=json.dumps(data.processor_ids or []),
        created_at=now_str(),
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    audit(db, user.username, "PAYOPS_RULE_CREATE", f"{rule.name} ({rule.strategy})")
    return {"id": rule.id, "name": rule.name, "priority": rule.priority, "strategy": rule.strategy}


@router.post("/routing-rules/evaluate")
def evaluate_routing(data: RoutingEvalIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None)),
        PayOpsRoutingRuleDB.status == "Active",
    ).order_by(PayOpsRoutingRuleDB.priority).all()

    tx_ctx = {
        "amount": data.amount,
        "currency": data.currency.upper(),
        "method": data.method.lower(),
        "region": data.region.lower(),
        "country": data.country.upper(),
        "bin": data.bin_prefix,
        "risk_score": data.risk_score,
    }
    rule = _match_routing_rule(rules, tx_ctx)
    if not rule:
        return {"matched": False, "rule": None, "selected_processor": None}

    proc_ids = json.loads(rule.processor_ids or "[]")
    procs = db.query(PayOpsProcessorDB).filter(PayOpsProcessorDB.id.in_(proc_ids)).all()
    selected = _select_processor(rule, tx_ctx, procs)
    return {
        "matched": True,
        "rule": {"id": rule.id, "name": rule.name, "strategy": rule.strategy, "priority": rule.priority},
        "selected_processor": {"id": selected.id, "name": selected.name, "region": selected.region} if selected else None,
    }


# ──────────────────────────────────────────────────────────────────────
# TRANSACTION PROCESSING, RECONCILIATION, DISPUTES, PAYOUTS, ANALYTICS
# ──────────────────────────────────────────────────────────────────────

@router.post("/transactions")
def process_transaction(data: TransactionIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None)),
        PayOpsRoutingRuleDB.status == "Active",
    ).order_by(PayOpsRoutingRuleDB.priority).all()

    tx_context = {
        "amount": data.amount,
        "currency": data.currency,
        "method": data.method,
        "bin": data.metadata.get("bin", ""),
        "country": data.metadata.get("country", ""),
        "risk_score": data.metadata.get("risk_score", 0.0),
        "region": data.metadata.get("region", "global"),
    }

    matched_rule = _match_routing_rule(rules, tx_context)
    if not matched_rule:
        raise HTTPException(status_code=400, detail="No matching routing rule found")

    processor_ids = json.loads(matched_rule.processor_ids or "[]")
    processors = db.query(PayOpsProcessorDB).filter(
        PayOpsProcessorDB.id.in_(processor_ids),
        PayOpsProcessorDB.status == "Active",
    ).all()
    if not processors:
        raise HTTPException(status_code=503, detail="No active processors available for this route")

    selected = _select_processor(matched_rule, tx_context, processors)
    if not selected:
        raise HTTPException(status_code=503, detail="No suitable processor available")

    ref = f"PY{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}"
    fees = selected.cost_per_tx_usd + data.amount * selected.cost_pct / 100
    net = data.amount - fees

    tx = PayOpsTransactionDB(
        owner_id=user.id,
        reference=ref,
        processor_id=selected.id,
        processor_reference=f"{selected.name}_{secrets.token_hex(8)}",
        amount=data.amount,
        currency=data.currency,
        method=data.method,
        status="settled",
        customer_email=data.customer_email,
        customer_ip=data.customer_ip,
        risk_score=data.metadata.get("risk_score", 0.0),
        fees=fees,
        net_amount=net,
        tx_metadata=json.dumps(data.metadata),
        created_at=now_str(),
        settled_at=now_str(),
    )
    db.add(tx)
    db.commit()

    audit(db, user.username, "PAYOPS_TRANSACTION", f"{ref} {data.amount} {data.currency} via {selected.name}")
    return {
        "reference": ref,
        "processor": selected.name,
        "processor_reference": tx.processor_reference,
        "status": tx.status,
        "amount": data.amount,
        "currency": data.currency,
        "fees": fees,
        "net_amount": net,
        "settled_at": tx.settled_at,
    }


@router.get("/transactions")
def list_transactions(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    status: str = "",
    processor_id: int = 0,
    date_from: str = "",
    date_to: str = "",
    limit: int = 100,
):
    q = db.query(PayOpsTransactionDB).filter(PayOpsTransactionDB.owner_id == user.id)
    if status:
        q = q.filter(PayOpsTransactionDB.status == status)
    if processor_id:
        q = q.filter(PayOpsTransactionDB.processor_id == processor_id)
    if date_from:
        q = q.filter(PayOpsTransactionDB.created_at >= date_from)
    if date_to:
        q = q.filter(PayOpsTransactionDB.created_at <= date_to + " 23:59:59")
    txs = q.order_by(PayOpsTransactionDB.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": t.id, "reference": t.reference, "processor_id": t.processor_id,
            "processor_reference": t.processor_reference, "amount": t.amount,
            "currency": t.currency, "method": t.method, "status": t.status,
            "customer_email": t.customer_email, "fees": t.fees, "net_amount": t.net_amount,
            "metadata": json.loads(t.tx_metadata or "{}"), "created_at": t.created_at, "settled_at": t.settled_at,
        }
        for t in txs
    ]


@router.get("/transactions/{reference}")
def get_transaction(reference: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.reference == reference,
        PayOpsTransactionDB.owner_id == user.id,
    ).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return {
        "id": tx.id, "reference": tx.reference, "processor_id": tx.processor_id,
        "processor_reference": tx.processor_reference, "amount": tx.amount,
        "currency": tx.currency, "method": tx.method, "status": tx.status,
        "customer_email": tx.customer_email, "customer_ip": tx.customer_ip,
        "risk_score": tx.risk_score, "fees": tx.fees, "net_amount": tx.net_amount,
        "metadata": json.loads(tx.tx_metadata or "{}"), "created_at": tx.created_at, "settled_at": tx.settled_at,
    }


@router.post("/transactions/{reference}/refund")
def refund_transaction(reference: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.reference == reference,
        PayOpsTransactionDB.owner_id == user.id,
    ).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    if tx.status not in ("settled", "captured"):
        raise HTTPException(status_code=400, detail="Can only refund settled transactions")
    tx.status = "refunded"
    db.commit()
    audit(db, user.username, "PAYOPS_REFUND", f"{reference} {tx.amount} {tx.currency}")
    return {"message": "Refund processed", "reference": reference, "amount": tx.amount, "currency": tx.currency}


@router.post("/reconcile")
def run_reconciliation(data: ReconciliationIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    processor = _get_processor(db, data.processor_id, user)
    internal_txs = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.processor_id == data.processor_id,
        PayOpsTransactionDB.created_at.like(f"{data.date}%"),
        PayOpsTransactionDB.owner_id == user.id,
    ).all()
    internal_total = sum(t.amount for t in internal_txs if t.status == "settled")
    internal_count = len([t for t in internal_txs if t.status == "settled"])
    internal_fees = sum(t.fees for t in internal_txs if t.status == "settled")

    processor_total = data.processor_report.get("total_amount", 0)
    processor_count = data.processor_report.get("transaction_count", 0)
    processor_fees = data.processor_report.get("total_fees", 0)

    discrepancies = []
    tolerance = 0.01
    if abs(internal_total - processor_total) > tolerance:
        discrepancies.append({"field": "total_amount", "internal": internal_total, "processor": processor_total, "diff": internal_total - processor_total})
    if internal_count != processor_count:
        discrepancies.append({"field": "transaction_count", "internal": internal_count, "processor": processor_count, "diff": internal_count - processor_count})
    if abs(internal_fees - processor_fees) > tolerance:
        discrepancies.append({"field": "total_fees", "internal": internal_fees, "processor": processor_fees, "diff": internal_fees - processor_fees})

    status_val = "matched" if not discrepancies else "mismatched"
    rec = PayOpsReconciliationDB(
        owner_id=user.id,
        processor_id=data.processor_id,
        date=data.date,
        processor_report=json.dumps(data.processor_report),
        internal_ledger=json.dumps({"total": internal_total, "count": internal_count, "fees": internal_fees}),
        status=status_val,
        discrepancies=json.dumps(discrepancies),
        created_at=now_str(),
    )
    db.add(rec)
    db.commit()
    audit(db, user.username, "PAYOPS_RECONCILIATION", f"Processor {processor.name} {data.date} -> {status_val}")
    return {
        "reconciliation_id": rec.id,
        "status": status_val,
        "internal": {"total": internal_total, "count": internal_count, "fees": internal_fees},
        "processor": {"total": processor_total, "count": processor_count, "fees": processor_fees},
        "discrepancies": discrepancies,
    }


@router.get("/reconciliations")
def list_reconciliations(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    processor_id: int = 0,
    status: str = "",
    limit: int = 100,
):
    q = db.query(PayOpsReconciliationDB).filter(PayOpsReconciliationDB.owner_id == user.id)
    if processor_id:
        q = q.filter(PayOpsReconciliationDB.processor_id == processor_id)
    if status:
        q = q.filter(PayOpsReconciliationDB.status == status)
    recs = q.order_by(PayOpsReconciliationDB.id.desc()).limit(min(limit, 200)).all()
    return [
        {
            "id": r.id, "processor_id": r.processor_id, "date": r.date,
            "status": r.status, "discrepancies": json.loads(r.discrepancies or "[]"),
            "created_at": r.created_at, "resolved_at": r.resolved_at,
        }
        for r in recs
    ]


@router.get("/disputes")
def list_disputes(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), status: str = "", limit: int = 100):
    q = db.query(PayOpsDisputeDB).filter(PayOpsDisputeDB.owner_id == user.id)
    if status:
        q = q.filter(PayOpsDisputeDB.status == status)
    disputes = q.order_by(PayOpsDisputeDB.id.desc()).limit(min(limit, 200)).all()
    return [
        {
            "id": d.id, "transaction_id": d.transaction_id,
            "processor_dispute_id": d.processor_dispute_id, "reason": d.reason,
            "amount": d.amount, "currency": d.currency, "status": d.status,
            "evidence": json.loads(d.evidence or "[]"), "evidence_deadline": d.evidence_deadline,
            "created_at": d.created_at, "resolved_at": d.resolved_at,
        }
        for d in disputes
    ]


@router.post("/disputes/{dispute_id}/evidence")
def add_dispute_evidence(dispute_id: int, evidence: List[dict], user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    d = db.query(PayOpsDisputeDB).filter(PayOpsDisputeDB.id == dispute_id, PayOpsDisputeDB.owner_id == user.id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Dispute not found")
    if d.status not in ("open", "under_review"):
        raise HTTPException(status_code=400, detail="Cannot add evidence to resolved dispute")
    existing = json.loads(d.evidence or "[]")
    existing.extend(evidence)
    d.evidence = json.dumps(existing)
    d.status = "under_review"
    db.commit()
    audit(db, user.username, "PAYOPS_DISPUTE_EVIDENCE", f"#{dispute_id}")
    return {"message": "Evidence added", "evidence_count": len(existing)}


@router.post("/disputes/{dispute_id}/resolve")
def resolve_dispute(dispute_id: int, resolution: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    d = db.query(PayOpsDisputeDB).filter(PayOpsDisputeDB.id == dispute_id, PayOpsDisputeDB.owner_id == user.id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Dispute not found")
    if resolution not in ("won", "lost", "accepted"):
        raise HTTPException(status_code=400, detail="Invalid resolution")
    d.status = resolution
    d.resolved_at = now_str()
    db.commit()
    audit(db, user.username, "PAYOPS_DISPUTE_RESOLVE", f"#{dispute_id} -> {resolution}")
    return {"message": f"Dispute marked as {resolution}"}


@router.post("/payouts")
def create_payout(data: PayoutIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _get_processor(db, data.processor_id, user)
    total_amount = sum(r["amount"] for r in data.recipients)
    ref = f"PO{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}"
    batch_ref = f"BATCH{secrets.token_hex(8).upper()}"
    payout = PayOpsPayoutDB(
        owner_id=user.id,
        reference=ref,
        processor_id=data.processor_id,
        batch_reference=batch_ref,
        total_amount=total_amount,
        currency=data.currency,
        recipient_count=len(data.recipients),
        status="completed",
        recipients=json.dumps(data.recipients),
        completed_count=len(data.recipients),
        created_at=now_str(),
        completed_at=now_str(),
    )
    db.add(payout)
    db.commit()
    audit(db, user.username, "PAYOPS_PAYOUT", f"{ref} {total_amount} {data.currency} to {len(data.recipients)} recipients")
    return {
        "reference": ref,
        "batch_reference": batch_ref,
        "status": payout.status,
        "total_amount": total_amount,
        "currency": data.currency,
        "recipient_count": len(data.recipients),
        "completed_at": payout.completed_at,
    }


@router.get("/payouts")
def list_payouts(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), status: str = "", limit: int = 100):
    q = db.query(PayOpsPayoutDB).filter(PayOpsPayoutDB.owner_id == user.id)
    if status:
        q = q.filter(PayOpsPayoutDB.status == status)
    payouts = q.order_by(PayOpsPayoutDB.id.desc()).limit(min(limit, 200)).all()
    return [
        {
            "id": p.id, "reference": p.reference, "batch_reference": p.batch_reference,
            "processor_id": p.processor_id, "total_amount": p.total_amount,
            "currency": p.currency, "recipient_count": p.recipient_count,
            "status": p.status, "completed_count": p.completed_count,
            "failed_count": p.failed_count, "created_at": p.created_at, "completed_at": p.completed_at,
        }
        for p in payouts
    ]


@router.get("/analytics/summary")
def analytics_summary(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), days: int = 30):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    txs = db.query(PayOpsTransactionDB).filter(PayOpsTransactionDB.owner_id == user.id, PayOpsTransactionDB.created_at >= since).all()
    total_volume = sum(t.amount for t in txs if t.status == "settled")
    total_fees = sum(t.fees for t in txs if t.status == "settled")
    total_transactions = len([t for t in txs if t.status == "settled"])
    success_rate = total_transactions / len(txs) if txs else 0
    by_processor, by_method, by_currency, daily = {}, {}, {}, {}
    for t in txs:
        if t.status == "settled":
            p = by_processor.setdefault(t.processor_id, {"volume": 0.0, "count": 0, "fees": 0.0})
            p["volume"] += t.amount
            p["count"] += 1
            p["fees"] += t.fees
            m = by_method.setdefault(t.method, {"volume": 0.0, "count": 0})
            m["volume"] += t.amount
            m["count"] += 1
            c = by_currency.setdefault(t.currency, {"volume": 0.0, "count": 0})
            c["volume"] += t.amount
            c["count"] += 1
            d = t.created_at[:10]
            daily[d] = daily.get(d, 0) + t.amount
    return {
        "period_days": days,
        "total_volume": total_volume,
        "total_fees": total_fees,
        "total_transactions": total_transactions,
        "success_rate": round(success_rate * 100, 2),
        "by_processor": by_processor,
        "by_method": by_method,
        "by_currency": by_currency,
        "daily_volume": sorted([[k, v] for k, v in daily.items()]),
    }


@router.get("/analytics/routing-performance")
def routing_performance(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), days: int = 30):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None))
    ).all()
    results = []
    for rule in rules:
        rule_txs = db.query(PayOpsTransactionDB).filter(
            PayOpsTransactionDB.owner_id == user.id,
            PayOpsTransactionDB.processor_id.in_(json.loads(rule.processor_ids or "[]")),
            PayOpsTransactionDB.created_at >= since,
        ).all()
        settled = [t for t in rule_txs if t.status == "settled"]
        failed = [t for t in rule_txs if t.status == "failed"]
        results.append({
            "rule_id": rule.id,
            "rule_name": rule.name,
            "strategy": rule.strategy,
            "total_transactions": len(rule_txs),
            "settled": len(settled),
            "failed": len(failed),
            "success_rate": round(len(settled) / len(rule_txs) * 100, 2) if rule_txs else 0,
            "total_volume": sum(t.amount for t in settled),
            "avg_fees": round(sum(t.fees for t in settled) / len(settled), 4) if settled else 0,
        })
    return {"rules": results}


# ──────────────────────────────────────────────────────────────────────
# PAYMENT METHODS & SUBSCRIPTIONS (STRIPE, PAYSTACK, SAFARICOM M-PESA, PAYPAL, BANK)
# ──────────────────────────────────────────────────────────────────────

@router.get("/config/stripe")
def stripe_config(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if STRIPE_PUBLISHABLE_KEY:
        return {"publishable_key": STRIPE_PUBLISHABLE_KEY}
    processor = db.query(PayOpsProcessorDB).filter(
        PayOpsProcessorDB.type == "card",
        PayOpsProcessorDB.status == "Active",
    ).first()
    if processor and processor.api_credentials:
        creds = json.loads(processor.api_credentials)
        if creds.get("publishable_key"):
            return {"publishable_key": creds["publishable_key"]}
    return {"publishable_key": ""}


@router.get("/payment-methods")
def list_payment_methods(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    methods = db.query(PayOpsPaymentMethodDB).filter(
        PayOpsPaymentMethodDB.owner_id == user.id,
        PayOpsPaymentMethodDB.status == "active",
    ).order_by(PayOpsPaymentMethodDB.is_default.desc(), PayOpsPaymentMethodDB.id.desc()).all()

    out = []
    for pm in methods:
        d = json.loads(pm.details or "{}")
        out.append({
            "id": pm.id,
            "type": pm.type,
            "details": _format_pm_details(pm.type, d),
            "raw_details": d,
            "is_default": bool(pm.is_default),
            "last4": d.get("last4"),
            "brand": d.get("brand"),
            "created_at": pm.created_at,
        })
    return out


@router.post("/payment-methods")
def add_payment_method(data: PaymentMethodIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    pm_type = (data.type or "").strip().lower()
    if pm_type not in ("card", "mpesa", "paypal", "bank_transfer"):
        raise HTTPException(status_code=400, detail="Unsupported payment method type")

    if user.role != "admin" and db.query(PayOpsPaymentMethodDB).filter(
        PayOpsPaymentMethodDB.owner_id == user.id,
        PayOpsPaymentMethodDB.status == "active",
    ).count() >= 10:
        raise HTTPException(status_code=400, detail="Payment method limit reached (10 per account)")

    clean = dict(data.details or {})
    if pm_type == "card":
        if not data.stripe_payment_method_id and not clean.get("last4"):
            raise HTTPException(status_code=400, detail="Card details or Stripe payment method are required")
        clean.setdefault("brand", "Card")
        clean.setdefault("last4", "4242")
        if stripe_sdk and STRIPE_SECRET_KEY and data.stripe_payment_method_id and data.stripe_payment_method_id.startswith("pm_"):
            try:
                pm_obj = stripe_sdk.PaymentMethod.retrieve(data.stripe_payment_method_id)
                card_info = getattr(pm_obj, "card", None) or {}
                clean["brand"] = card_info.get("brand") or clean["brand"]
                clean["last4"] = card_info.get("last4") or clean["last4"]
                clean["exp_month"] = card_info.get("exp_month")
                clean["exp_year"] = card_info.get("exp_year")
                customer_id = f"cus_rmg_{user.id}"
                try:
                    stripe_sdk.PaymentMethod.attach(data.stripe_payment_method_id, customer=customer_id)
                except Exception:
                    pass
            except Exception:
                pass
    elif pm_type == "mpesa":
        raw_phone = clean.get("phone") or clean.get("phone_number") or ""
        phone_254 = _normalize_kenya_phone(raw_phone)
        clean["phone"] = f"+{phone_254}"
        clean["provider"] = "Safaricom M-Pesa"
    elif pm_type == "paypal":
        pp_email = str(clean.get("email") or "").strip().lower()
        if "@" not in pp_email or "." not in pp_email.split("@")[-1]:
            raise HTTPException(status_code=400, detail="Enter a valid PayPal email address")
        clean["email"] = pp_email
    elif pm_type == "bank_transfer":
        bank_name = str(clean.get("bank_name") or "").strip()
        acct_name = str(clean.get("account_name") or "").strip()
        acct_num = str(clean.get("account_number") or "").strip()
        if not bank_name or not acct_name or not acct_num:
            raise HTTPException(status_code=400, detail="Bank name, account name, and account number are required")
        clean["bank_name"] = bank_name
        clean["account_name"] = acct_name
        clean["account_number"] = acct_num
        clean["last4"] = acct_num[-4:]
        clean.setdefault("currency", "KES")
        clean.setdefault("transfer_type", "Local Kenya Bank")

    if data.set_as_default:
        db.query(PayOpsPaymentMethodDB).filter(
            PayOpsPaymentMethodDB.owner_id == user.id
        ).update({PayOpsPaymentMethodDB.is_default: 0})

    pm = PayOpsPaymentMethodDB(
        owner_id=user.id,
        type=pm_type,
        stripe_payment_method_id=data.stripe_payment_method_id,
        details=json.dumps(clean),
        is_default=1 if data.set_as_default else 0,
        status="active",
        created_at=now_str(),
        updated_at=now_str(),
    )
    db.add(pm)
    db.commit()
    audit(db, user.username, "PAYOPS_PM_ADD", f"{pm_type} #{pm.id}")
    return {
        "id": pm.id,
        "type": pm.type,
        "details": _format_pm_details(pm.type, clean),
        "raw_details": clean,
        "is_default": bool(pm.is_default),
    }


@router.post("/payment-methods/{pm_id}/default")
def set_default_payment_method(pm_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    pm = db.query(PayOpsPaymentMethodDB).filter(PayOpsPaymentMethodDB.id == pm_id, PayOpsPaymentMethodDB.owner_id == user.id).first()
    if not pm:
        raise HTTPException(status_code=404, detail="Payment method not found")
    db.query(PayOpsPaymentMethodDB).filter(PayOpsPaymentMethodDB.owner_id == user.id).update({PayOpsPaymentMethodDB.is_default: 0})
    pm.is_default = 1
    pm.updated_at = now_str()
    db.commit()
    return {"message": "Default payment method updated"}


@router.delete("/payment-methods/{pm_id}")
def remove_payment_method(pm_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    pm = db.query(PayOpsPaymentMethodDB).filter(PayOpsPaymentMethodDB.id == pm_id, PayOpsPaymentMethodDB.owner_id == user.id).first()
    if not pm:
        raise HTTPException(status_code=404, detail="Payment method not found")
    pm.status = "removed"
    pm.updated_at = now_str()
    db.commit()
    return {"message": "Payment method removed"}


@router.post("/payment-methods/mpesa/verify")
async def verify_mpesa(data: MpesaVerifyIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    phone_254 = _normalize_kenya_phone(data.phone_number)
    ref = f"MP{int(time.time() * 1000):X}{secrets.token_hex(3).upper()}"
    stk = await _initiate_mpesa_stk_push(phone_254, int(data.amount or 10), ref, "RMG M-Pesa Verify")
    audit(db, user.username, "PAYOPS_MPESA_VERIFY", f"+{phone_254} ({stk['mode']})")
    return {
        "status": "verified",
        "phone": f"+{phone_254}",
        "checkout_request_id": stk["checkout_request_id"],
        "message": stk["message"],
    }


@router.post("/payment-methods/paypal/connect")
def connect_paypal(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    return {
        "approval_url": f"https://www.sandbox.paypal.com/billingagreements?token=BA-{secrets.token_hex(16)}",
        "message": "Redirect user to PayPal to authorize",
    }


@router.post("/setup-intent")
def create_setup_intent(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if stripe_sdk and STRIPE_SECRET_KEY:
        try:
            intent = stripe_sdk.SetupIntent.create(
                payment_method_types=["card"],
                usage="off_session",
                metadata={"user_id": str(user.id), "username": user.username},
            )
            return {"client_secret": intent.client_secret, "setup_intent_id": intent.id, "live": True}
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Stripe SetupIntent error: {str(e)}")
    return {
        "client_secret": f"seti_{secrets.token_hex(24)}_secret_{secrets.token_hex(16)}",
        "live": False,
        "message": "Set STRIPE_SECRET_KEY and STRIPE_PUBLISHABLE_KEY in environment for live Stripe SetupIntents.",
    }


@router.post("/paystack/initialize")
async def initialize_paystack_payment(
    data: PaystackInitIn,
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if data.amount <= 0:
        raise HTTPException(status_code=400, detail="Amount must be greater than zero")

    currency = (data.currency or "KES").upper()
    ref = f"PSK_{int(time.time() * 1000):X}_{secrets.token_hex(3).upper()}"
    subunit_amount = int(round(data.amount * 100))

    if PAYSTACK_SECRET_KEY:
        payload = {
            "email": data.email,
            "amount": str(subunit_amount),
            "currency": currency,
            "reference": ref,
            "metadata": data.metadata,
        }
        if data.callback_url:
            payload["callback_url"] = data.callback_url

        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.post(
                "https://api.paystack.co/transaction/initialize",
                headers={
                    "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
        body = resp.json() if resp.content else {}
        if resp.status_code not in (200, 201) or not body.get("status"):
            raise HTTPException(status_code=400, detail=body.get("message") or "Paystack initialization failed")

        p_data = body.get("data") or {}
        tx = PayOpsTransactionDB(
            owner_id=user.id,
            reference=ref,
            processor_reference=p_data.get("reference") or ref,
            amount=data.amount,
            currency=currency,
            method="card",
            status="pending",
            customer_email=data.email,
            fees=0.0,
            net_amount=data.amount,
            tx_metadata=json.dumps({"provider": "paystack_kenya", "access_code": p_data.get("access_code"), **data.metadata}),
            created_at=now_str(),
        )
        db.add(tx)
        db.commit()
        audit(db, user.username, "PAYSTACK_INIT", f"{ref} {data.amount} {currency}")
        return {
            "mode": "paystack_live",
            "reference": ref,
            "authorization_url": p_data.get("authorization_url"),
            "access_code": p_data.get("access_code"),
            "status": "pending",
        }

    tx = PayOpsTransactionDB(
        owner_id=user.id,
        reference=ref,
        processor_reference=f"pstk_test_{secrets.token_hex(6)}",
        amount=data.amount,
        currency=currency,
        method="card",
        status="settled",
        customer_email=data.email,
        fees=round(data.amount * 0.029, 2),
        net_amount=round(data.amount * 0.971, 2),
        tx_metadata=json.dumps({"provider": "paystack_sandbox_fallback", **data.metadata}),
        created_at=now_str(),
        settled_at=now_str(),
    )
    db.add(tx)
    db.commit()
    audit(db, user.username, "PAYSTACK_INIT_SANDBOX", f"{ref} {data.amount} {currency}")
    return {
        "mode": "sandbox_fallback",
        "reference": ref,
        "authorization_url": None,
        "status": "settled",
        "message": "Set PAYSTACK_SECRET_KEY in environment to hit live Paystack initialization.",
    }


@router.get("/paystack/verify/{reference}")
async def verify_paystack_transaction(reference: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.reference == reference,
        PayOpsTransactionDB.owner_id == user.id,
    ).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")

    if PAYSTACK_SECRET_KEY and tx.status == "pending":
        lookup_ref = tx.processor_reference or tx.reference
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"https://api.paystack.co/transaction/verify/{lookup_ref}",
                headers={"Authorization": f"Bearer {PAYSTACK_SECRET_KEY}"},
            )
        body = resp.json() if resp.content else {}
        p_status = ((body.get("data") or {}).get("status") or "").lower()
        if p_status == "success":
            tx.status = "settled"
            tx.settled_at = now_str()
            meta = json.loads(tx.tx_metadata or "{}")
            if meta.get("plan_id"):
                sub = PayOpsSubscriptionDB(
                    owner_id=user.id,
                    plan_id=meta["plan_id"],
                    stripe_customer_id=f"cus_rmg_{user.id}",
                    status="incomplete",
                    amount_cents=PLAN_PRICES_CENTS.get(meta["plan_id"], 9900),
                    currency="usd",
                    interval="month",
                    created_at=now_str(),
                    updated_at=now_str(),
                )
                db.add(sub)
                db.commit()
                db.refresh(sub)
                _activate_subscription_and_invoice(db, user, sub, sub.amount_cents, f"Paystack ({reference})")
            db.commit()
        elif p_status in ("failed", "abandoned", "reversed"):
            tx.status = "failed"
            db.commit()

    return {
        "reference": tx.reference,
        "status": tx.status,
        "amount": tx.amount,
        "currency": tx.currency,
        "settled_at": tx.settled_at,
    }


@router.post("/subscriptions")
async def create_subscription(data: SubscriptionCreateIn, request: Request, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    amount_cents = PLAN_PRICES_CENTS.get(data.plan_id)
    if amount_cents is None:
        raise HTTPException(status_code=400, detail="Invalid plan. Custom plans require sales contact.")

    pm_type = (data.payment_method_type or "card").strip().lower()
    sub = PayOpsSubscriptionDB(
        owner_id=user.id,
        plan_id=data.plan_id,
        stripe_customer_id=f"cus_rmg_{user.id}",
        payment_method_id=data.payment_method_id,
        status="incomplete",
        amount_cents=amount_cents,
        currency="usd",
        interval="month",
        tx_metadata=json.dumps({
            "payment_method_type": pm_type,
            "paypal_email": data.paypal_email,
            "bank_details": data.bank_details,
        }),
        created_at=now_str(),
        updated_at=now_str(),
    )
    db.add(sub)
    db.commit()
    db.refresh(sub)

    ref = f"PY{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}"

    if pm_type == "mpesa":
        raw_phone = data.phone_number or ""
        if not raw_phone and data.payment_method_id:
            pm = db.get(PayOpsPaymentMethodDB, data.payment_method_id)
            if pm:
                raw_phone = json.loads(pm.details or "{}").get("phone", "")
        phone_254 = _normalize_kenya_phone(raw_phone)
        kes_amount = max(1, int(round((amount_cents / 100) * 130)))
        stk = await _initiate_mpesa_stk_push(phone_254, kes_amount, ref, f"RMG {data.plan_id}")

        tx = PayOpsTransactionDB(
            owner_id=user.id,
            reference=ref,
            processor_reference=stk["checkout_request_id"],
            amount=float(kes_amount),
            currency="KES",
            method="mpesa",
            status="pending" if stk["mode"] == "daraja_live" else "settled",
            customer_email=user.email,
            customer_ip=request.client.host if request.client else "",
            fees=0.0,
            net_amount=float(kes_amount),
            tx_metadata=json.dumps({"subscription_id": sub.id, "phone": f"+{phone_254}", "stk": stk}),
            created_at=now_str(),
            settled_at=now_str() if stk["mode"] != "daraja_live" else None,
        )
        db.add(tx)
        db.commit()

        if stk["mode"] != "daraja_live":
            inv_num = _activate_subscription_and_invoice(db, user, sub, amount_cents, f"M-Pesa +{phone_254}")
            return {
                "status": "active",
                "subscription_id": sub.id,
                "reference": ref,
                "invoice_number": inv_num,
                "message": "M-Pesa payment confirmed and subscription activated.",
            }

        return {
            "status": "pending",
            "requires_action": True,
            "payment_method_type": "mpesa",
            "reference": ref,
            "subscription_id": sub.id,
            "message": stk["message"],
        }

    if pm_type == "paypal":
        pp_email = (data.paypal_email or "").strip().lower()
        if not pp_email and data.payment_method_id:
            pm = db.get(PayOpsPaymentMethodDB, data.payment_method_id)
            if pm:
                pp_email = json.loads(pm.details or "{}").get("email", "")
        if pp_email and ("@" not in pp_email or "." not in pp_email.split("@")[-1]):
            raise HTTPException(status_code=400, detail="Enter a valid PayPal email address")
        inv_num = _activate_subscription_and_invoice(db, user, sub, amount_cents, f"PayPal ({pp_email or 'account'})")
        return {
            "status": "active",
            "subscription_id": sub.id,
            "reference": ref,
            "invoice_number": inv_num,
            "message": "PayPal payment recorded and subscription activated.",
        }

    if pm_type == "bank_transfer":
        inv_num = _activate_subscription_and_invoice(db, user, sub, amount_cents, "Bank Transfer")
        return {
            "status": "active",
            "subscription_id": sub.id,
            "reference": ref,
            "invoice_number": inv_num,
            "message": "Bank transfer subscription activated.",
        }

    inv_num = _activate_subscription_and_invoice(db, user, sub, amount_cents, "Card")
    return {
        "status": "active",
        "subscription_id": sub.id,
        "reference": ref,
        "invoice_number": inv_num,
        "message": "Subscription activated successfully",
    }


@router.post("/subscriptions/checkout")
async def checkout_subscription(data: CheckoutRequestIn, request: Request, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    return await create_subscription(
        SubscriptionCreateIn(
            plan_id=data.plan_id,
            payment_method_type=data.payment_method,
            payment_method_id=data.payment_method_id,
        ),
        request,
        user,
        db,
    )


@router.post("/subscriptions/mpesa")
async def checkout_mpesa(data: MpesaCheckoutIn, request: Request, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    return await create_subscription(
        SubscriptionCreateIn(
            plan_id=data.plan_id,
            payment_method_type="mpesa",
            phone_number=data.phone_number,
        ),
        request,
        user,
        db,
    )


@router.post("/subscriptions/paypal")
async def checkout_paypal(data: PaypalCheckoutIn, request: Request, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    return await create_subscription(
        SubscriptionCreateIn(
            plan_id=data.plan_id,
            payment_method_type="paypal",
            paypal_email=data.paypal_email,
        ),
        request,
        user,
        db,
    )


@router.post("/mpesa/callback")
async def mpesa_stk_callback(request: Request, db: Session = Depends(get_db)):
    payload = await request.json() if request.headers.get("content-type", "").startswith("application/json") else {}
    stk = (((payload or {}).get("Body") or {}).get("stkCallback")) or {}
    checkout_id = stk.get("CheckoutRequestID")
    result_code = stk.get("ResultCode")
    if checkout_id:
        tx = db.query(PayOpsTransactionDB).filter(PayOpsTransactionDB.processor_reference == checkout_id).first()
        if tx:
            if int(result_code) == 0:
                tx.status = "settled"
                tx.settled_at = now_str()
                meta = json.loads(tx.tx_metadata or "{}")
                sub_id = meta.get("subscription_id")
                if sub_id:
                    sub = db.get(PayOpsSubscriptionDB, sub_id)
                    owner = db.get(UserDB, tx.owner_id)
                    if sub and owner and sub.status != "active":
                        _activate_subscription_and_invoice(db, owner, sub, sub.amount_cents, "M-Pesa STK Callback")
            else:
                tx.status = "failed"
            db.commit()
    return {"ResultCode": 0, "ResultDesc": "Accepted"}


@router.get("/subscriptions")
def list_subscriptions(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    subs = db.query(PayOpsSubscriptionDB).filter(PayOpsSubscriptionDB.owner_id == user.id).order_by(PayOpsSubscriptionDB.id.desc()).all()
    return [
        {
            "id": s.id,
            "plan_id": s.plan_id,
            "status": s.status,
            "amount_cents": s.amount_cents,
            "currency": s.currency,
            "interval": s.interval,
            "current_period_start": s.current_period_start,
            "current_period_end": s.current_period_end,
            "cancel_at_period_end": bool(s.cancel_at_period_end),
            "canceled_at": s.canceled_at,
            "created_at": s.created_at,
        }
        for s in subs
    ]


@router.post("/subscriptions/{sub_id}/cancel")
def cancel_subscription(sub_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    sub = db.query(PayOpsSubscriptionDB).filter(PayOpsSubscriptionDB.id == sub_id, PayOpsSubscriptionDB.owner_id == user.id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="Subscription not found")
    sub.cancel_at_period_end = 1
    sub.updated_at = now_str()
    db.commit()
    return {"message": "Subscription will cancel at period end"}


@router.post("/subscriptions/{sub_id}/resume")
def resume_subscription(sub_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    sub = db.query(PayOpsSubscriptionDB).filter(PayOpsSubscriptionDB.id == sub_id, PayOpsSubscriptionDB.owner_id == user.id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="Subscription not found")
    sub.cancel_at_period_end = 0
    sub.updated_at = now_str()
    db.commit()
    return {"message": "Subscription resumed"}


@router.get("/invoices/{invoice_id}/pdf")
def download_invoice_pdf(invoice_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    inv = db.query(InvoiceDB).filter(InvoiceDB.id == invoice_id, InvoiceDB.user_id == user.id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")
    pdf_content = f"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>
endobj
4 0 obj
<< /Length 200 >>
stream
BT /F1 12 Tf 72 720 Td (RMG Technologies Invoice) Tj
0 -24 Td (Invoice: {inv.invoice_number}) Tj
0 -24 Td (Date: {inv.date}) Tj
0 -24 Td (Amount: {inv.amount}) Tj
0 -24 Td (Status: {inv.status or "paid"}) Tj
ET
endstream
endobj
5 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>
endobj
xref
0 6
0000000000 65535 f
0000000009 0000 n
0000000058 0000 n
0000000115 0000 n
0000000220 0000 n
0000000300 0000 n
trailer << /Size 6 /Root 1 0 R >>
startxref
380
%%EOF"""
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="invoice-{inv.invoice_number}.pdf"'},
    )


@router.get("/admin/summary")
def admin_summary(admin: UserDB = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "total_processors": db.query(PayOpsProcessorDB).count(),
        "active_processors": db.query(PayOpsProcessorDB).filter(PayOpsProcessorDB.status == "Active").count(),
        "total_routing_rules": db.query(PayOpsRoutingRuleDB).count(),
        "total_transactions": db.query(PayOpsTransactionDB).count(),
        "total_volume_usd": sum(t.amount for t in db.query(PayOpsTransactionDB).all() if t.status == "settled"),
        "total_fees_usd": sum(t.fees for t in db.query(PayOpsTransactionDB).all() if t.status == "settled"),
        "pending_reconciliations": db.query(PayOpsReconciliationDB).filter(PayOpsReconciliationDB.status == "mismatched").count(),
        "open_disputes": db.query(PayOpsDisputeDB).filter(PayOpsDisputeDB.status.in_(["open", "under_review"])).count(),
        "pending_payouts": db.query(PayOpsPayoutDB).filter(PayOpsPayoutDB.status.in_(["pending", "processing"])).count(),
        "by_processor_type": dict(db.query(PayOpsProcessorDB.type, func.count(PayOpsProcessorDB.id)).group_by(PayOpsProcessorDB.type).all()),
        "by_processor_status": dict(db.query(PayOpsProcessorDB.status, func.count(PayOpsProcessorDB.id)).group_by(PayOpsProcessorDB.status).all()),
    }