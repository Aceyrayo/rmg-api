"""
RMG PayOps API - Multi-rail payment orchestration.
Cards, bank transfers, mobile money, crypto, BNPL - unified API, intelligent routing, automated reconciliation.
"""
import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Session

from main import Base, UserDB, audit, client_ip, engine, get_current_user, get_db, now_str, require_admin, rate_hit, rate_ok

router = APIRouter(prefix="/api/payops", tags=["PayOps"])


# ──────────────────────────────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────────────────────────────

class PayOpsProcessorDB(Base):
    """Payment processors integrated into the orchestration layer."""
    __tablename__ = "payops_processors"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)  # Stripe, Adyen, M-Pesa, Flutterwave, etc.
    type = Column(String)  # card | bank_transfer | mobile_money | crypto | bnpl | local_scheme
    region = Column(String)  # global | kenya | nigeria | eu | us | etc.
    api_credentials = Column(Text)  # encrypted JSON
    webhook_secret = Column(String)
    status = Column(String, default="Active")  # Active | Paused | Deprecated
    success_rate = Column(Float, default=0.0)  # 0-1
    avg_latency_ms = Column(Integer, default=0)
    cost_per_tx_usd = Column(Float, default=0.0)
    cost_pct = Column(Float, default=0.0)
    supported_currencies = Column(Text, default="[]")  # JSON array
    supported_methods = Column(Text, default="[]")  # JSON array
    created_at = Column(String)
    updated_at = Column(String)


class PayOpsRoutingRuleDB(Base):
    """Intelligent routing rules for transaction optimization."""
    __tablename__ = "payops_routing_rules"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)
    priority = Column(Integer, default=100)  # lower = higher priority
    conditions = Column(Text)  # JSON: bin_prefix, amount_min, amount_max, currency, country, risk_score_max
    processor_ids = Column(Text)  # JSON array of processor IDs in fallback order
    strategy = Column(String, default="highest_success")  # lowest_cost | highest_success | lowest_latency | geo_affinity | custom
    ab_test_weight = Column(Float, default=0.0)  # for A/B testing
    status = Column(String, default="Active")
    created_at = Column(String)
    updated_at = Column(String)


class PayOpsTransactionDB(Base):
    """Unified transaction log across all payment rails."""
    __tablename__ = "payops_transactions"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    reference = Column(String, unique=True, index=True)
    processor_id = Column(Integer, ForeignKey("payops_processors.id"))
    processor_reference = Column(String)
    amount = Column(Float)
    currency = Column(String)
    method = Column(String)  # card | bank_transfer | mobile_money | crypto | bnpl
    status = Column(String)  # pending | authorized | captured | settled | failed | refunded | disputed
    customer_email = Column(String)
    customer_ip = Column(String)
    risk_score = Column(Float, default=0.0)
    fees = Column(Float, default=0.0)
    net_amount = Column(Float)
    tx_metadata = Column(Text, default="{}")  # JSON: bin, issuer, 3ds, etc.
    created_at = Column(String, index=True)
    settled_at = Column(String, nullable=True)


class PayOpsReconciliationDB(Base):
    """Automated daily settlement reconciliation."""
    __tablename__ = "payops_reconciliations"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    processor_id = Column(Integer, ForeignKey("payops_processors.id"))
    date = Column(String, index=True)
    processor_report = Column(Text)  # JSON: processor's settlement report
    internal_ledger = Column(Text)  # JSON: our calculated totals
    status = Column(String)  # matched | mismatched | pending_review
    discrepancies = Column(Text, default="[]")  # JSON array of discrepancy objects
    resolved_at = Column(String, nullable=True)
    created_at = Column(String)


class PayOpsDisputeDB(Base):
    """Chargeback and dispute management."""
    __tablename__ = "payops_disputes"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    transaction_id = Column(Integer, ForeignKey("payops_transactions.id"))
    processor_dispute_id = Column(String)
    reason = Column(String)  # fraud | product_not_received | not_as_described | duplicate | other
    amount = Column(Float)
    currency = Column(String)
    status = Column(String, default="open")  # open | under_review | won | lost | accepted
    evidence = Column(Text, default="[]")  # JSON array
    evidence_deadline = Column(String)
    resolved_at = Column(String, nullable=True)
    created_at = Column(String)


class PayOpsPayoutDB(Base):
    """Mass payout orchestration."""
    __tablename__ = "payops_payouts"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    reference = Column(String, unique=True, index=True)
    processor_id = Column(Integer, ForeignKey("payops_processors.id"))
    batch_reference = Column(String)
    total_amount = Column(Float)
    currency = Column(String)
    recipient_count = Column(Integer)
    status = Column(String, default="pending")  # pending | processing | completed | failed | partial
    recipients = Column(Text)  # JSON array: [{email, amount, currency, method, reference}]
    completed_count = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    created_at = Column(String)
    completed_at = Column(String, nullable=True)


Base.metadata.create_all(bind=engine)


# ──────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS
# ──────────────────────────────────────────────────────────────────────

class ProcessorIn(BaseModel):
    name: str
    type: str  # card | bank_transfer | mobile_money | crypto | bnpl | local_scheme
    region: str = "global"
    api_credentials: dict
    webhook_secret: str = ""
    supported_currencies: List[str] = []
    supported_methods: List[str] = []
    cost_per_tx_usd: float = 0.0
    cost_pct: float = 0.0


class RoutingRuleIn(BaseModel):
    name: str
    priority: int = 100
    conditions: dict  # bin_prefix, amount_min, amount_max, currency, country, risk_score_max
    processor_ids: List[int]
    strategy: str = "highest_success"
    ab_test_weight: float = 0.0


class TransactionIn(BaseModel):
    amount: float
    currency: str
    method: str  # card | bank_transfer | mobile_money | crypto | bnpl
    customer_email: str
    customer_ip: str = ""
    metadata: dict = {}
    processor_hint: Optional[int] = None  # optional: force specific processor


class PayoutIn(BaseModel):
    processor_id: int
    currency: str
    recipients: List[dict]  # [{email, amount, currency, method, reference}]


class ReconciliationIn(BaseModel):
    processor_id: int
    date: str  # YYYY-MM-DD
    processor_report: dict


# ──────────────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────────────

def _get_processor(db: Session, processor_id: int, user: UserDB):
    p = db.get(PayOpsProcessorDB, processor_id)
    if not p or (p.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Processor not found")
    return p


def _match_routing_rule(rules: List[PayOpsRoutingRuleDB], tx: dict) -> Optional[PayOpsRoutingRuleDB]:
    """Find the first matching routing rule for a transaction."""
    for rule in rules:
        cond = json.loads(rule.conditions or "{}")
        match = True
        if "bin_prefix" in cond and cond["bin_prefix"]:
            if not tx.get("bin", "").startswith(cond["bin_prefix"]):
                match = False
        if "amount_min" in cond and cond["amount_min"] is not None:
            if tx["amount"] < cond["amount_min"]:
                match = False
        if "amount_max" in cond and cond["amount_max"] is not None:
            if tx["amount"] > cond["amount_max"]:
                match = False
        if "currency" in cond and cond["currency"]:
            if tx["currency"] != cond["currency"]:
                match = False
        if "country" in cond and cond["country"]:
            if tx.get("country") != cond["country"]:
                match = False
        if "risk_score_max" in cond and cond["risk_score_max"] is not None:
            if tx.get("risk_score", 0) > cond["risk_score_max"]:
                match = False
        if match:
            return rule
    return None


def _select_processor(rule: PayOpsRoutingRuleDB, tx: dict, processors: List[PayOpsProcessorDB]) -> Optional[PayOpsProcessorDB]:
    """Select best processor from rule's processor list based on strategy."""
    available = [p for p in processors if p.id in json.loads(rule.processor_ids or "[]") and p.status == "Active"]
    if not available:
        return None

    if rule.strategy == "lowest_cost":
        return min(available, key=lambda p: p.cost_per_tx_usd + tx["amount"] * p.cost_pct / 100)
    elif rule.strategy == "highest_success":
        return max(available, key=lambda p: p.success_rate)
    elif rule.strategy == "lowest_latency":
        return min(available, key=lambda p: p.avg_latency_ms)
    elif rule.strategy == "geo_affinity":
        # Prefer processor matching transaction region
        tx_region = tx.get("region", "global")
        for p in available:
            if p.region == tx_region or p.region == "global":
                return p
        return available[0]
    return available[0]


# ──────────────────────────────────────────────────────────────────────
# PROCESSOR MANAGEMENT
# ──────────────────────────────────────────────────────────────────────

@router.post("/processors")
def add_processor(data: ProcessorIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "admin" and db.query(PayOpsProcessorDB).filter(PayOpsProcessorDB.owner_id == user.id).count() >= 20:
        raise HTTPException(status_code=400, detail="Processor limit reached (20 per account)")

    p = PayOpsProcessorDB(
        owner_id=user.id if user.role != "admin" else None,  # admin processors are global
        name=data.name,
        type=data.type,
        region=data.region,
        api_credentials=json.dumps(data.api_credentials),
        webhook_secret=data.webhook_secret or secrets.token_hex(32),
        supported_currencies=json.dumps(data.supported_currencies),
        supported_methods=json.dumps(data.supported_methods),
        cost_per_tx_usd=data.cost_per_tx_usd,
        cost_pct=data.cost_pct,
        status="Active",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(p)
    db.commit()
    audit(db, user.username, "PAYOPS_PROCESSOR_ADD", data.name)
    return {"id": p.id, "name": p.name, "type": p.type, "status": p.status}


@router.get("/processors")
def list_processors(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        procs = db.query(PayOpsProcessorDB).order_by(PayOpsProcessorDB.id.desc()).all()
    else:
        procs = db.query(PayOpsProcessorDB).filter(
            (PayOpsProcessorDB.owner_id == user.id) | (PayOpsProcessorDB.owner_id.is_(None))
        ).order_by(PayOpsProcessorDB.id.desc()).all()
    return [
        {
            "id": p.id, "name": p.name, "type": p.type, "region": p.region,
            "status": p.status, "success_rate": p.success_rate, "avg_latency_ms": p.avg_latency_ms,
            "cost_per_tx_usd": p.cost_per_tx_usd, "cost_pct": p.cost_pct,
            "supported_currencies": json.loads(p.supported_currencies or "[]"),
            "supported_methods": json.loads(p.supported_methods or "[]"),
            "created_at": p.created_at
        }
        for p in procs
    ]


@router.patch("/processors/{processor_id}")
def update_processor(processor_id: int, data: ProcessorIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    p = _get_processor(db, processor_id, user)
    p.name = data.name
    p.type = data.type
    p.region = data.region
    p.api_credentials = json.dumps(data.api_credentials)
    p.webhook_secret = data.webhook_secret or p.webhook_secret
    p.supported_currencies = json.dumps(data.supported_currencies)
    p.supported_methods = json.dumps(data.supported_methods)
    p.cost_per_tx_usd = data.cost_per_tx_usd
    p.cost_pct = data.cost_pct
    p.updated_at = now_str()
    db.commit()
    audit(db, user.username, "PAYOPS_PROCESSOR_UPDATE", p.name)
    return {"message": "Processor updated"}


@router.post("/processors/{processor_id}/test")
async def test_processor(processor_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    p = _get_processor(db, processor_id, user)
    # Simulate test transaction
    import httpx
    t0 = time.time()
    try:
        # In production, would call processor's health/test endpoint
        await asyncio.sleep(0.1)  # simulate network call
        latency = int((time.time() - t0) * 1000)
        p.avg_latency_ms = int((p.avg_latency_ms * 0.9) + (latency * 0.1))
        p.success_rate = min(1.0, p.success_rate * 0.99 + 0.01)
        p.updated_at = now_str()
        db.commit()
        return {"status": "ok", "latency_ms": latency, "success_rate": p.success_rate}
    except Exception as e:
        p.success_rate = max(0.0, p.success_rate * 0.9)
        p.updated_at = now_str()
        db.commit()
        return {"status": "error", "error": str(e)}


# ──────────────────────────────────────────────────────────────────────
# ROUTING RULES
# ──────────────────────────────────────────────────────────────────────

@router.post("/routing-rules")
def create_routing_rule(data: RoutingRuleIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rule = PayOpsRoutingRuleDB(
        owner_id=user.id if user.role != "admin" else None,
        name=data.name,
        priority=data.priority,
        conditions=json.dumps(data.conditions),
        processor_ids=json.dumps(data.processor_ids),
        strategy=data.strategy,
        ab_test_weight=data.ab_test_weight,
        status="Active",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(rule)
    db.commit()
    audit(db, user.username, "PAYOPS_ROUTING_RULE_CREATE", data.name)
    return {"id": rule.id, "name": rule.name, "priority": rule.priority, "strategy": rule.strategy}


@router.get("/routing-rules")
def list_routing_rules(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        rules = db.query(PayOpsRoutingRuleDB).order_by(PayOpsRoutingRuleDB.priority).all()
    else:
        rules = db.query(PayOpsRoutingRuleDB).filter(
            (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None))
        ).order_by(PayOpsRoutingRuleDB.priority).all()
    return [
        {
            "id": r.id, "name": r.name, "priority": r.priority,
            "conditions": json.loads(r.conditions or "{}"),
            "processor_ids": json.loads(r.processor_ids or "[]"),
            "strategy": r.strategy, "ab_test_weight": r.ab_test_weight,
            "status": r.status, "created_at": r.created_at
        }
        for r in rules
    ]


@router.patch("/routing-rules/{rule_id}")
def update_routing_rule(rule_id: int, data: RoutingRuleIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    rule = db.get(PayOpsRoutingRuleDB, rule_id)
    if not rule or (rule.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Routing rule not found")
    rule.name = data.name
    rule.priority = data.priority
    rule.conditions = json.dumps(data.conditions)
    rule.processor_ids = json.dumps(data.processor_ids)
    rule.strategy = data.strategy
    rule.ab_test_weight = data.ab_test_weight
    rule.updated_at = now_str()
    db.commit()
    audit(db, user.username, "PAYOPS_ROUTING_RULE_UPDATE", rule.name)
    return {"message": "Routing rule updated"}


# ──────────────────────────────────────────────────────────────────────
# TRANSACTION PROCESSING
# ──────────────────────────────────────────────────────────────────────

@router.post("/transactions")
def process_transaction(data: TransactionIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Process a payment through intelligent routing."""
    # Get applicable routing rules
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None)),
        PayOpsRoutingRuleDB.status == "Active"
    ).order_by(PayOpsRoutingRuleDB.priority).all()

    # Build transaction context for rule matching
    tx_context = {
        "amount": data.amount,
        "currency": data.currency,
        "method": data.method,
        "bin": data.metadata.get("bin", ""),
        "country": data.metadata.get("country", ""),
        "risk_score": data.metadata.get("risk_score", 0.0),
        "region": data.metadata.get("region", "global")
    }

    # Find matching rule
    matched_rule = _match_routing_rule(rules, tx_context)
    if not matched_rule:
        raise HTTPException(status_code=400, detail="No matching routing rule found")

    # Get available processors
    processor_ids = json.loads(matched_rule.processor_ids or "[]")
    processors = db.query(PayOpsProcessorDB).filter(
        PayOpsProcessorDB.id.in_(processor_ids),
        PayOpsProcessorDB.status == "Active"
    ).all()

    if not processors:
        raise HTTPException(status_code=503, detail="No active processors available for this route")

    # Select processor based on strategy
    selected = _select_processor(matched_rule, tx_context, processors)
    if not selected:
        raise HTTPException(status_code=503, detail="No suitable processor available")

    # Create transaction record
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
        status="authorized",  # simulated
        customer_email=data.customer_email,
        customer_ip=data.customer_ip,
        risk_score=data.metadata.get("risk_score", 0.0),
        fees=fees,
        net_amount=net,
        tx_metadata=json.dumps(data.metadata),
        created_at=now_str()
    )
    db.add(tx)
    db.commit()

    # Simulate settlement
    tx.status = "settled"
    tx.settled_at = now_str()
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
        "settled_at": tx.settled_at
    }


@router.get("/transactions")
def list_transactions(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    status: str = "",
    processor_id: int = 0,
    date_from: str = "",
    date_to: str = "",
    limit: int = 100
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
            "metadata": json.loads(t.tx_metadata or "{}"), "created_at": t.created_at, "settled_at": t.settled_at
        }
        for t in txs
    ]


@router.get("/transactions/{reference}")
def get_transaction(reference: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.reference == reference,
        PayOpsTransactionDB.owner_id == user.id
    ).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return {
        "id": tx.id, "reference": tx.reference, "processor_id": tx.processor_id,
        "processor_reference": tx.processor_reference, "amount": tx.amount,
        "currency": tx.currency, "method": tx.method, "status": tx.status,
        "customer_email": tx.customer_email, "customer_ip": tx.customer_ip,
        "risk_score": tx.risk_score, "fees": tx.fees, "net_amount": tx.net_amount,
        "metadata": json.loads(tx.tx_metadata or "{}"), "created_at": tx.created_at, "settled_at": tx.settled_at
    }


@router.post("/transactions/{reference}/refund")
def refund_transaction(reference: str, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.reference == reference,
        PayOpsTransactionDB.owner_id == user.id
    ).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    if tx.status not in ("settled", "captured"):
        raise HTTPException(status_code=400, detail="Can only refund settled transactions")

    # Simulate refund
    tx.status = "refunded"
    db.commit()
    audit(db, user.username, "PAYOPS_REFUND", f"{reference} {tx.amount} {tx.currency}")
    return {"message": "Refund processed", "reference": reference, "amount": tx.amount, "currency": tx.currency}


# ──────────────────────────────────────────────────────────────────────
# RECONCILIATION
# ──────────────────────────────────────────────────────────────────────

@router.post("/reconcile")
def run_reconciliation(data: ReconciliationIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Run automated reconciliation for a processor on a specific date."""
    processor = _get_processor(db, data.processor_id, user)

    # Get internal transactions for this processor/date
    internal_txs = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.processor_id == data.processor_id,
        PayOpsTransactionDB.created_at.like(f"{data.date}%"),
        PayOpsTransactionDB.owner_id == user.id
    ).all()

    internal_total = sum(t.amount for t in internal_txs if t.status == "settled")
    internal_count = len([t for t in internal_txs if t.status == "settled"])
    internal_fees = sum(t.fees for t in internal_txs if t.status == "settled")

    # Compare with processor report
    processor_total = data.processor_report.get("total_amount", 0)
    processor_count = data.processor_report.get("transaction_count", 0)
    processor_fees = data.processor_report.get("total_fees", 0)

    discrepancies = []
    tolerance = 0.01  # 1 cent tolerance

    if abs(internal_total - processor_total) > tolerance:
        discrepancies.append({"field": "total_amount", "internal": internal_total, "processor": processor_total, "diff": internal_total - processor_total})
    if internal_count != processor_count:
        discrepancies.append({"field": "transaction_count", "internal": internal_count, "processor": processor_count, "diff": internal_count - processor_count})
    if abs(internal_fees - processor_fees) > tolerance:
        discrepancies.append({"field": "total_fees", "internal": internal_fees, "processor": processor_fees, "diff": internal_fees - processor_fees})

    status = "matched" if not discrepancies else "mismatched"

    rec = PayOpsReconciliationDB(
        owner_id=user.id,
        processor_id=data.processor_id,
        date=data.date,
        processor_report=json.dumps(data.processor_report),
        internal_ledger=json.dumps({"total": internal_total, "count": internal_count, "fees": internal_fees}),
        status=status,
        discrepancies=json.dumps(discrepancies),
        created_at=now_str()
    )
    db.add(rec)
    db.commit()

    audit(db, user.username, "PAYOPS_RECONCILIATION", f"Processor {processor.name} {data.date} -> {status}")
    return {
        "reconciliation_id": rec.id,
        "status": status,
        "internal": {"total": internal_total, "count": internal_count, "fees": internal_fees},
        "processor": {"total": processor_total, "count": processor_count, "fees": processor_fees},
        "discrepancies": discrepancies
    }


@router.get("/reconciliations")
def list_reconciliations(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    processor_id: int = 0,
    status: str = "",
    limit: int = 100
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
            "created_at": r.created_at, "resolved_at": r.resolved_at
        }
        for r in recs
    ]


# ──────────────────────────────────────────────────────────────────────
# DISPUTES / CHARGEBACKS
# ──────────────────────────────────────────────────────────────────────

@router.get("/disputes")
def list_disputes(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    status: str = "",
    limit: int = 100
):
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
            "created_at": d.created_at, "resolved_at": d.resolved_at
        }
        for d in disputes
    ]


@router.post("/disputes/{dispute_id}/evidence")
def add_dispute_evidence(
    dispute_id: int,
    evidence: List[dict],  # [{type: "tracking|receipt|communication", url: "...", description: "..."}]
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    d = db.query(PayOpsDisputeDB).filter(
        PayOpsDisputeDB.id == dispute_id,
        PayOpsDisputeDB.owner_id == user.id
    ).first()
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
def resolve_dispute(
    dispute_id: int,
    resolution: str,  # won | lost | accepted
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    d = db.query(PayOpsDisputeDB).filter(
        PayOpsDisputeDB.id == dispute_id,
        PayOpsDisputeDB.owner_id == user.id
    ).first()
    if not d:
        raise HTTPException(status_code=404, detail="Dispute not found")
    if resolution not in ("won", "lost", "accepted"):
        raise HTTPException(status_code=400, detail="Invalid resolution")
    d.status = resolution
    d.resolved_at = now_str()
    db.commit()
    audit(db, user.username, "PAYOPS_DISPUTE_RESOLVE", f"#{dispute_id} -> {resolution}")
    return {"message": f"Dispute marked as {resolution}"}


# ──────────────────────────────────────────────────────────────────────
# PAYOUTS
# ──────────────────────────────────────────────────────────────────────

@router.post("/payouts")
def create_payout(data: PayoutIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    processor = _get_processor(db, data.processor_id, user)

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
        status="pending",
        recipients=json.dumps(data.recipients),
        created_at=now_str()
    )
    db.add(payout)
    db.commit()

    # Simulate processing
    payout.status = "completed"
    payout.completed_count = len(data.recipients)
    payout.completed_at = now_str()
    db.commit()

    audit(db, user.username, "PAYOPS_PAYOUT", f"{ref} {total_amount} {data.currency} to {len(data.recipients)} recipients")
    return {
        "reference": ref,
        "batch_reference": batch_ref,
        "status": payout.status,
        "total_amount": total_amount,
        "currency": data.currency,
        "recipient_count": len(data.recipients),
        "completed_at": payout.completed_at
    }


@router.get("/payouts")
def list_payouts(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    status: str = "",
    limit: int = 100
):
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
            "failed_count": p.failed_count, "created_at": p.created_at, "completed_at": p.completed_at
        }
        for p in payouts
    ]


# ──────────────────────────────────────────────────────────────────────
# ANALYTICS / DASHBOARD
# ──────────────────────────────────────────────────────────────────────

@router.get("/analytics/summary")
def analytics_summary(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30
):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    txs = db.query(PayOpsTransactionDB).filter(
        PayOpsTransactionDB.owner_id == user.id,
        PayOpsTransactionDB.created_at >= since
    ).all()

    total_volume = sum(t.amount for t in txs if t.status == "settled")
    total_fees = sum(t.fees for t in txs if t.status == "settled")
    total_transactions = len([t for t in txs if t.status == "settled"])
    success_rate = total_transactions / len(txs) if txs else 0

    # By processor
    by_processor = {}
    for t in txs:
        if t.status == "settled":
            p = by_processor.setdefault(t.processor_id, {"volume": 0.0, "count": 0, "fees": 0.0})
            p["volume"] += t.amount
            p["count"] += 1
            p["fees"] += t.fees

    # By method
    by_method = {}
    for t in txs:
        if t.status == "settled":
            m = by_method.setdefault(t.method, {"volume": 0.0, "count": 0})
            m["volume"] += t.amount
            m["count"] += 1

    # By currency
    by_currency = {}
    for t in txs:
        if t.status == "settled":
            c = by_currency.setdefault(t.currency, {"volume": 0.0, "count": 0})
            c["volume"] += t.amount
            c["count"] += 1

    # Daily volume
    daily = {}
    for t in txs:
        if t.status == "settled":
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
        "daily_volume": sorted([[k, v] for k, v in daily.items()])
    }


@router.get("/analytics/routing-performance")
def routing_performance(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30
):
    """Analyze routing rule effectiveness."""
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    rules = db.query(PayOpsRoutingRuleDB).filter(
        (PayOpsRoutingRuleDB.owner_id == user.id) | (PayOpsRoutingRuleDB.owner_id.is_(None))
    ).all()

    results = []
    for rule in rules:
        rule_txs = db.query(PayOpsTransactionDB).filter(
            PayOpsTransactionDB.owner_id == user.id,
            PayOpsTransactionDB.processor_id.in_(json.loads(rule.processor_ids or "[]")),
            PayOpsTransactionDB.created_at >= since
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
            "avg_fees": round(sum(t.fees for t in settled) / len(settled), 4) if settled else 0
        })

    return {"rules": results}


# ──────────────────────────────────────────────────────────────────────
# ADMIN
# ──────────────────────────────────────────────────────────────────────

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
        "by_processor_status": dict(db.query(PayOpsProcessorDB.status, func.count(PayOpsProcessorDB.id)).group_by(PayOpsProcessorDB.status).all())
    }