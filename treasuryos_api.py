"""
RMG TreasuryOS API - Corporate treasury management.
Global cash visibility, FX hedging, liquidity planning, payment factory, investment management.
"""
import json
import secrets
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Session

from main import Base, UserDB, audit, engine, get_current_user, get_db, now_str, require_admin

router = APIRouter(prefix="/api/treasuryos", tags=["TreasuryOS"])


# ──────────────────────────────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────────────────────────────

class TreasuryEntityDB(Base):
    """Legal entities in the treasury hierarchy."""
    __tablename__ = "treasury_entities"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)
    legal_name = Column(String)
    tax_id = Column(String)
    country = Column(String)
    currency = Column(String)
    parent_id = Column(Integer, ForeignKey("treasury_entities.id"), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(String)


class TreasuryBankAccountDB(Base):
    """Bank accounts across all entities."""
    __tablename__ = "treasury_bank_accounts"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"), index=True)
    bank_name = Column(String)
    account_name = Column(String)
    account_number = Column(String)
    iban = Column(String)
    swift_bic = Column(String)
    currency = Column(String)
    account_type = Column(String)  # operating | savings | investment | escrow
    balance = Column(Float, default=0.0)
    available_balance = Column(Float, default=0.0)
    last_sync = Column(String)
    connection_type = Column(String)  # swift | open_banking | api | file | manual
    status = Column(String, default="Active")
    created_at = Column(String)


class TreasuryFXHedgeDB(Base):
    """FX hedge positions and programs."""
    __tablename__ = "treasury_fx_hedges"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    hedge_type = Column(String)  # forward | option | collar | ndf
    base_currency = Column(String)
    quote_currency = Column(String)
    notional = Column(Float)
    rate = Column(Float)
    maturity = Column(String)
    counterparty = Column(String)
    designation = Column(String)  # cash_flow | fair_value | net_investment
    effectiveness = Column(Float, default=0.0)
    mark_to_market = Column(Float, default=0.0)
    status = Column(String, default="Active")
    created_at = Column(String)


class TreasuryCashFlowDB(Base):
    """Cash flow forecast entries."""
    __tablename__ = "treasury_cashflows"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    category = Column(String)  # operating | investing | financing | intercompany
    direction = Column(String)  # inflow | outflow
    currency = Column(String)
    amount = Column(Float)
    probability = Column(Float, default=1.0)  # 0-1
    due_date = Column(String)
    description = Column(String)
    counterparty = Column(String)
    reference = Column(String)
    is_recurring = Column(Boolean, default=False)
    recurrence = Column(String, nullable=True)  # cron-like
    created_at = Column(String)


class TreasuryPaymentDB(Base):
    """Payment factory - centralized payment processing."""
    __tablename__ = "treasury_payments"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    reference = Column(String, unique=True, index=True)
    payment_type = Column(String)  # domestic | cross_border | salary | tax | intercompany
    rail = Column(String)  # swift | ach | rtps | local | book_transfer
    debit_account_id = Column(Integer, ForeignKey("treasury_bank_accounts.id"))
    credit_account_id = Column(Integer, ForeignKey("treasury_bank_accounts.id"), nullable=True)
    beneficiary_name = Column(String)
    beneficiary_iban = Column(String)
    beneficiary_bic = Column(String)
    amount = Column(Float)
    currency = Column(String)
    fx_rate = Column(Float, default=1.0)
    purpose = Column(String)
    status = Column(String, default="Draft")  # Draft | Pending Approval | Approved | Processing | Completed | Failed | Rejected
    approvals = Column(Text, default="[]")  # JSON array
    initiated_by = Column(Integer, ForeignKey("users.id"))
    initiated_at = Column(String)
    approved_at = Column(String, nullable=True)
    processed_at = Column(String, nullable=True)
    created_at = Column(String)


class TreasuryInvestmentDB(Base):
    """Investment portfolio management."""
    __tablename__ = "treasury_investments"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    instrument_type = Column(String)  # money_market | tbill | commercial_paper | term_deposit | bond | fund
    name = Column(String)
    isin = Column(String)
    currency = Column(String)
    quantity = Column(Float)
    unit_price = Column(Float)
    market_value = Column(Float)
    cost_basis = Column(Float)
    yield_to_maturity = Column(Float)
    maturity_date = Column(String, nullable=True)
    counterparty = Column(String)
    rating = Column(String)
    status = Column(String, default="Active")
    purchased_at = Column(String)
    created_at = Column(String)


class TreasuryDebtDB(Base):
    """Debt and facility management."""
    __tablename__ = "treasury_debt"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    facility_type = Column(String)  # revolver | term_loan | bond | cp_program | lease
    lender = Column(String)
    currency = Column(String)
    committed_amount = Column(Float)
    drawn_amount = Column(Float)
    interest_rate = Column(Float)
    rate_type = Column(String)  # fixed | floating
    margin = Column(Float, default=0.0)
    benchmark = Column(String, nullable=True)  # SOFR, EURIBOR, etc.
    maturity_date = Column(String)
    covenants = Column(Text, default="[]")  # JSON array
    status = Column(String, default="Active")
    created_at = Column(String)


class TreasuryInhouseBankDB(Base):
    """In-house bank / cash pooling."""
    __tablename__ = "treasury_inhouse_bank"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    entity_id = Column(Integer, ForeignKey("treasury_entities.id"))
    pool_currency = Column(String)
    pool_type = Column(String)  # notional | physical | hybrid
    interest_rate = Column(Float)
    participant_entities = Column(Text)  # JSON array of entity IDs
    balances = Column(Text, default="{}")  # JSON: entity_id -> balance
    last_calculated = Column(String)
    created_at = Column(String)


Base.metadata.create_all(bind=engine)


# ──────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS
# ──────────────────────────────────────────────────────────────────────

class EntityIn(BaseModel):
    name: str
    legal_name: str
    tax_id: str
    country: str
    currency: str
    parent_id: Optional[int] = None


class BankAccountIn(BaseModel):
    entity_id: int
    bank_name: str
    account_name: str
    account_number: str
    iban: str = ""
    swift_bic: str = ""
    currency: str
    account_type: str = "operating"
    connection_type: str = "manual"


class FXHedgeIn(BaseModel):
    entity_id: int
    hedge_type: str  # forward | option | collar | ndf
    base_currency: str
    quote_currency: str
    notional: float
    rate: float
    maturity: str
    counterparty: str
    designation: str = "cash_flow"


class CashFlowIn(BaseModel):
    entity_id: int
    category: str  # operating | investing | financing | intercompany
    direction: str  # inflow | outflow
    currency: str
    amount: float
    probability: float = 1.0
    due_date: str
    description: str
    counterparty: str = ""
    reference: str = ""
    is_recurring: bool = False
    recurrence: Optional[str] = None


class PaymentIn(BaseModel):
    entity_id: int
    payment_type: str
    rail: str
    debit_account_id: int
    credit_account_id: Optional[int] = None
    beneficiary_name: str
    beneficiary_iban: str
    beneficiary_bic: str
    amount: float
    currency: str
    fx_rate: float = 1.0
    purpose: str
    approvers: List[int] = []


class InvestmentIn(BaseModel):
    entity_id: int
    instrument_type: str
    name: str
    isin: str = ""
    currency: str
    quantity: float
    unit_price: float
    yield_to_maturity: float = 0.0
    maturity_date: Optional[str] = None
    counterparty: str = ""
    rating: str = ""


class DebtIn(BaseModel):
    entity_id: int
    facility_type: str
    lender: str
    currency: str
    committed_amount: float
    drawn_amount: float = 0.0
    interest_rate: float
    rate_type: str = "fixed"
    margin: float = 0.0
    benchmark: Optional[str] = None
    maturity_date: str
    covenants: List[dict] = []


# ──────────────────────────────────────────────────────────────────────
# ENTITIES
# ──────────────────────────────────────────────────────────────────────

@router.post("/entities")
def create_entity(data: EntityIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    e = TreasuryEntityDB(
        owner_id=user.id,
        name=data.name,
        legal_name=data.legal_name,
        tax_id=data.tax_id,
        country=data.country,
        currency=data.currency,
        parent_id=data.parent_id,
        created_at=now_str()
    )
    db.add(e)
    db.commit()
    audit(db, user.username, "TREASURY_ENTITY_CREATE", data.name)
    return {"id": e.id, "name": e.name, "currency": e.currency}


@router.get("/entities")
def list_entities(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entities = db.query(TreasuryEntityDB).filter(TreasuryEntityDB.owner_id == user.id).all()
    return [
        {
            "id": e.id, "name": e.name, "legal_name": e.legal_name,
            "tax_id": e.tax_id, "country": e.country, "currency": e.currency,
            "parent_id": e.parent_id, "is_active": e.is_active, "created_at": e.created_at
        }
        for e in entities
    ]


# ──────────────────────────────────────────────────────────────────────
# BANK ACCOUNTS & CONNECTIVITY
# ──────────────────────────────────────────────────────────────────────

@router.post("/bank-accounts")
def add_bank_account(data: BankAccountIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    acc = TreasuryBankAccountDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        bank_name=data.bank_name,
        account_name=data.account_name,
        account_number=data.account_number,
        iban=data.iban,
        swift_bic=data.swift_bic,
        currency=data.currency,
        account_type=data.account_type,
        connection_type=data.connection_type,
        status="Active",
        created_at=now_str()
    )
    db.add(acc)
    db.commit()
    audit(db, user.username, "TREASURY_BANK_ACCOUNT_ADD", f"{data.bank_name} {data.currency}")
    return {"id": acc.id, "bank": acc.bank_name, "currency": acc.currency, "iban": acc.iban}


@router.get("/bank-accounts")
def list_bank_accounts(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), entity_id: int = 0):
    q = db.query(TreasuryBankAccountDB).filter(TreasuryBankAccountDB.owner_id == user.id)
    if entity_id:
        q = q.filter(TreasuryBankAccountDB.entity_id == entity_id)
    accounts = q.all()
    return [
        {
            "id": a.id, "entity_id": a.entity_id, "bank_name": a.bank_name,
            "account_name": a.account_name, "currency": a.currency,
            "account_type": a.account_type, "balance": a.balance,
            "available_balance": a.available_balance, "last_sync": a.last_sync,
            "connection_type": a.connection_type, "status": a.status
        }
        for a in accounts
    ]


@router.post("/bank-accounts/{account_id}/sync")
async def sync_bank_account(account_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Sync balance from bank via configured connection."""
    acc = db.get(TreasuryBankAccountDB, account_id)
    if not acc or acc.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Account not found")

    # Simulate bank connectivity
    import random
    new_balance = acc.balance + random.uniform(-10000, 10000)
    acc.balance = max(0, new_balance)
    acc.available_balance = acc.balance * 0.95
    acc.last_sync = now_str()
    db.commit()

    return {"account_id": acc.id, "balance": acc.balance, "available_balance": acc.available_balance, "synced_at": acc.last_sync}


# ──────────────────────────────────────────────────────────────────────
# CASH POSITIONING & VISIBILITY
# ──────────────────────────────────────────────────────────────────────

@router.get("/cash-position")
def cash_position(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Global real-time cash position across all entities and currencies."""
    accounts = db.query(TreasuryBankAccountDB).filter(
        TreasuryBankAccountDB.owner_id == user.id,
        TreasuryBankAccountDB.status == "Active"
    ).all()

    by_currency = {}
    by_entity = {}
    total_usd = 0.0

    # Mock FX rates (in production, use real rates)
    fx_rates = {"USD": 1.0, "EUR": 1.08, "GBP": 1.27, "KES": 0.0077, "NGN": 0.00065}

    for acc in accounts:
        usd_val = acc.balance * fx_rates.get(acc.currency, 1.0)
        total_usd += usd_val

        by_currency[acc.currency] = by_currency.get(acc.currency, 0) + acc.balance
        by_entity[acc.entity_id] = by_entity.get(acc.entity_id, {"name": "", "usd": 0})
        by_entity[acc.entity_id]["usd"] += usd_val
        ent = db.get(TreasuryEntityDB, acc.entity_id)
        if ent:
            by_entity[acc.entity_id]["name"] = ent.name

    return {
        "total_usd": round(total_usd, 2),
        "by_currency": {k: {"balance": v, "usd": round(v * fx_rates.get(k, 1), 2)} for k, v in by_currency.items()},
        "by_entity": by_entity,
        "account_count": len(accounts),
        "as_of": now_str()
    }


@router.get("/cash-forecast")
def cash_forecast(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30,
    entity_id: int = 0
):
    """Rolling cash flow forecast."""
    end_date = datetime.utcnow() + timedelta(days=days)
    q = db.query(TreasuryCashFlowDB).filter(
        TreasuryCashFlowDB.owner_id == user.id,
        TreasuryCashFlowDB.due_date <= end_date.strftime("%Y-%m-%d")
    )
    if entity_id:
        q = q.filter(TreasuryCashFlowDB.entity_id == entity_id)

    flows = q.all()
    by_date = {}
    for f in flows:
        d = f.due_date
        if d not in by_date:
            by_date[d] = {"inflow": 0, "outflow": 0, "net": 0, "by_currency": {}}
        cur = f.currency
        if cur not in by_date[d]["by_currency"]:
            by_date[d]["by_currency"][cur] = {"inflow": 0, "outflow": 0}
        if f.direction == "inflow":
            by_date[d]["inflow"] += f.amount * f.probability
            by_date[d]["by_currency"][cur]["inflow"] += f.amount * f.probability
        else:
            by_date[d]["outflow"] += f.amount * f.probability
            by_date[d]["by_currency"][cur]["outflow"] += f.amount * f.probability
        by_date[d]["net"] = by_date[d]["inflow"] - by_date[d]["outflow"]

    # Fill missing dates
    start = datetime.utcnow()
    for i in range(days + 1):
        d = (start + timedelta(days=i)).strftime("%Y-%m-%d")
        if d not in by_date:
            by_date[d] = {"inflow": 0, "outflow": 0, "net": 0, "by_currency": {}}

    return {
        "forecast": sorted([{"date": k, **v} for k, v in by_date.items()]),
        "summary": {
            "total_inflow": round(sum(v["inflow"] for v in by_date.values()), 2),
            "total_outflow": round(sum(v["outflow"] for v in by_date.values()), 2),
            "net_position": round(sum(v["net"] for v in by_date.values()), 2)
        }
    }


# ──────────────────────────────────────────────────────────────────────
# FX HEDGING
# ──────────────────────────────────────────────────────────────────────

@router.post("/fx-hedges")
def create_fx_hedge(data: FXHedgeIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    h = TreasuryFXHedgeDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        hedge_type=data.hedge_type,
        base_currency=data.base_currency,
        quote_currency=data.quote_currency,
        notional=data.notional,
        rate=data.rate,
        maturity=data.maturity,
        counterparty=data.counterparty,
        designation=data.designation,
        status="Active",
        created_at=now_str()
    )
    db.add(h)
    db.commit()
    audit(db, user.username, "TREASURY_FX_HEDGE_CREATE", f"{data.base_currency}/{data.quote_currency} {data.notional}")
    return {"id": h.id, "hedge_type": h.hedge_type, "notional": h.notional, "rate": h.rate}


@router.get("/fx-hedges")
def list_fx_hedges(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), entity_id: int = 0):
    q = db.query(TreasuryFXHedgeDB).filter(TreasuryFXHedgeDB.owner_id == user.id)
    if entity_id:
        q = q.filter(TreasuryFXHedgeDB.entity_id == entity_id)
    hedges = q.all()

    # Calculate MTM
    fx_spot = {"EUR/USD": 1.08, "GBP/USD": 1.27, "USD/KES": 130, "USD/NGN": 1538}
    for h in hedges:
        pair = f"{h.base_currency}/{h.quote_currency}"
        spot = fx_spot.get(pair, h.rate)
        if h.hedge_type == "forward":
            h.mark_to_market = h.notional * (spot - h.rate)
        h.effectiveness = 0.95  # Simplified

    db.commit()
    return [
        {
            "id": h.id, "entity_id": h.entity_id, "hedge_type": h.hedge_type,
            "pair": f"{h.base_currency}/{h.quote_currency}", "notional": h.notional,
            "rate": h.rate, "maturity": h.maturity, "counterparty": h.counterparty,
            "designation": h.designation, "mtm": round(h.mark_to_market, 2),
            "effectiveness": h.effectiveness, "status": h.status
        }
        for h in hedges
    ]


# ──────────────────────────────────────────────────────────────────────
# LIQUIDITY PLANNING
# ──────────────────────────────────────────────────────────────────────

@router.post("/cashflows")
def add_cashflow(data: CashFlowIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    cf = TreasuryCashFlowDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        category=data.category,
        direction=data.direction,
        currency=data.currency,
        amount=data.amount,
        probability=data.probability,
        due_date=data.due_date,
        description=data.description,
        counterparty=data.counterparty,
        reference=data.reference,
        is_recurring=data.is_recurring,
        recurrence=data.recurrence,
        created_at=now_str()
    )
    db.add(cf)
    db.commit()
    audit(db, user.username, "TREASURY_CASHFLOW_ADD", f"{data.category} {data.direction} {data.amount} {data.currency}")
    return {"id": cf.id, "category": cf.category, "amount": cf.amount, "due_date": cf.due_date}


@router.get("/liquidity-stress")
def liquidity_stress_test(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    scenario: str = "base"  # base | adverse | severe
):
    """Run liquidity stress test scenarios."""
    accounts = db.query(TreasuryBankAccountDB).filter(
        TreasuryBankAccountDB.owner_id == user.id,
        TreasuryBankAccountDB.status == "Active"
    ).all()

    # Shock factors by scenario
    shocks = {
        "base": {"inflow_reduction": 0.0, "outflow_increase": 0.0, "fx_shock": 0.0},
        "adverse": {"inflow_reduction": 0.2, "outflow_increase": 0.15, "fx_shock": 0.1},
        "severe": {"inflow_reduction": 0.4, "outflow_increase": 0.3, "fx_shock": 0.2}
    }
    shock = shocks.get(scenario, shocks["base"])

    # Get cash flows for next 90 days
    end = datetime.utcnow() + timedelta(days=90)
    flows = db.query(TreasuryCashFlowDB).filter(
        TreasuryCashFlowDB.owner_id == user.id,
        TreasuryCashFlowDB.due_date <= end.strftime("%Y-%m-%d")
    ).all()

    fx_rates = {"USD": 1.0, "EUR": 1.08, "GBP": 1.27, "KES": 0.0077, "NGN": 0.00065}

    # Starting liquidity
    liquidity = sum(a.available_balance * fx_rates.get(a.currency, 1) for a in accounts)

    daily = {}
    for f in flows:
        d = f.due_date
        if d not in daily:
            daily[d] = {"inflow": 0, "outflow": 0}
        amt = f.amount * f.probability
        if f.direction == "inflow":
            daily[d]["inflow"] += amt * (1 - shock["inflow_reduction"])
        else:
            daily[d]["outflow"] += amt * (1 + shock["outflow_increase"])

    # Apply FX shock to foreign currency balances
    for a in accounts:
        if a.currency != "USD":
            rate = fx_rates.get(a.currency, 1)
            shocked_rate = rate * (1 + shock["fx_shock"])
            # This would affect USD value

    results = []
    running = liquidity
    for i in range(91):
        d = (datetime.utcnow() + timedelta(days=i)).strftime("%Y-%m-%d")
        day = daily.get(d, {"inflow": 0, "outflow": 0})
        running += day["inflow"] - day["outflow"]
        results.append({"date": d, "liquidity_usd": round(running, 2), "inflow": round(day["inflow"], 2), "outflow": round(day["outflow"], 2)})

    min_liq = min(r["liquidity_usd"] for r in results)
    survival_days = next((i for i, r in enumerate(results) if r["liquidity_usd"] < 0), 91)

    return {
        "scenario": scenario,
        "starting_liquidity_usd": round(liquidity, 2),
        "minimum_liquidity_usd": round(min_liq, 2),
        "survival_days": survival_days,
        "daily": results[:30],  # First 30 days
        "passes": min_liq >= 0
    }


# ──────────────────────────────────────────────────────────────────────
# PAYMENT FACTORY
# ──────────────────────────────────────────────────────────────────────

@router.post("/payments")
def create_payment(data: PaymentIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    debit_acc = db.get(TreasuryBankAccountDB, data.debit_account_id)
    if not debit_acc or debit_acc.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Debit account not found")

    ref = f"PAY{int(datetime.utcnow().timestamp() * 1000):X}{secrets.token_hex(4).upper()}"

    pay = TreasuryPaymentDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        reference=ref,
        payment_type=data.payment_type,
        rail=data.rail,
        debit_account_id=data.debit_account_id,
        credit_account_id=data.credit_account_id,
        beneficiary_name=data.beneficiary_name,
        beneficiary_iban=data.beneficiary_iban,
        beneficiary_bic=data.beneficiary_bic,
        amount=data.amount,
        currency=data.currency,
        fx_rate=data.fx_rate,
        purpose=data.purpose,
        status="Pending Approval" if data.approvers else "Draft",
        approvals=json.dumps([{"user_id": u, "status": "pending", "at": None} for u in data.approvers]),
        initiated_by=user.id,
        initiated_at=now_str(),
        created_at=now_str()
    )
    db.add(pay)
    db.commit()
    audit(db, user.username, "TREASURY_PAYMENT_CREATE", f"{ref} {data.amount} {data.currency}")
    return {"id": pay.id, "reference": pay.reference, "status": pay.status}


@router.get("/payments")
def list_payments(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    entity_id: int = 0,
    status: str = "",
    limit: int = 100
):
    q = db.query(TreasuryPaymentDB).filter(TreasuryPaymentDB.owner_id == user.id)
    if entity_id:
        q = q.filter(TreasuryPaymentDB.entity_id == entity_id)
    if status:
        q = q.filter(TreasuryPaymentDB.status == status)
    payments = q.order_by(TreasuryPaymentDB.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": p.id, "reference": p.reference, "entity_id": p.entity_id,
            "payment_type": p.payment_type, "rail": p.rail,
            "amount": p.amount, "currency": p.currency, "fx_rate": p.fx_rate,
            "beneficiary": p.beneficiary_name, "status": p.status,
            "approvals": json.loads(p.approvals or "[]"),
            "initiated_at": p.initiated_at, "approved_at": p.approved_at, "processed_at": p.processed_at
        }
        for p in payments
    ]


@router.post("/payments/{payment_id}/approve")
def approve_payment(payment_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    pay = db.get(TreasuryPaymentDB, payment_id)
    if not pay or pay.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Payment not found")

    approvals = json.loads(pay.approvals or "[]")
    for a in approvals:
        if a["user_id"] == user.id and a["status"] == "pending":
            a["status"] = "approved"
            a["at"] = now_str()
            break

    if all(a["status"] == "approved" for a in approvals):
        pay.status = "Approved"
        pay.approved_at = now_str()

    pay.approvals = json.dumps(approvals)
    db.commit()
    audit(db, user.username, "TREASURY_PAYMENT_APPROVE", pay.reference)
    return {"payment_id": pay.id, "status": pay.status}


@router.post("/payments/{payment_id}/execute")
async def execute_payment(payment_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    pay = db.get(TreasuryPaymentDB, payment_id)
    if not pay or pay.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Payment not found")
    if pay.status != "Approved":
        raise HTTPException(status_code=400, detail="Payment not approved")

    # Simulate execution via rail
    pay.status = "Processing"
    db.commit()

    # In production: call banking API, SWIFT, ACH, etc.
    import asyncio
    await asyncio.sleep(0.5)

    pay.status = "Completed"
    pay.processed_at = now_str()
    db.commit()
    audit(db, user.username, "TREASURY_PAYMENT_EXECUTE", pay.reference)
    return {"payment_id": pay.id, "status": pay.status, "processed_at": pay.processed_at}


# ──────────────────────────────────────────────────────────────────────
# INVESTMENTS
# ──────────────────────────────────────────────────────────────────────

@router.post("/investments")
def add_investment(data: InvestmentIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    inv = TreasuryInvestmentDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        instrument_type=data.instrument_type,
        name=data.name,
        isin=data.isin,
        currency=data.currency,
        quantity=data.quantity,
        unit_price=data.unit_price,
        market_value=data.quantity * data.unit_price,
        cost_basis=data.quantity * data.unit_price,
        yield_to_maturity=data.yield_to_maturity,
        maturity_date=data.maturity_date,
        counterparty=data.counterparty,
        rating=data.rating,
        status="Active",
        purchased_at=now_str()[:10],
        created_at=now_str()
    )
    db.add(inv)
    db.commit()
    audit(db, user.username, "TREASURY_INVESTMENT_ADD", f"{data.name} {data.currency}")
    return {"id": inv.id, "name": inv.name, "market_value": inv.market_value}


@router.get("/investments")
def list_investments(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), entity_id: int = 0):
    q = db.query(TreasuryInvestmentDB).filter(TreasuryInvestmentDB.owner_id == user.id)
    if entity_id:
        q = q.filter(TreasuryInvestmentDB.entity_id == entity_id)
    investments = q.all()
    return [
        {
            "id": i.id, "entity_id": i.entity_id, "type": i.instrument_type,
            "name": i.name, "isin": i.isin, "currency": i.currency,
            "quantity": i.quantity, "unit_price": i.unit_price,
            "market_value": i.market_value, "cost_basis": i.cost_basis,
            "unrealized_pnl": round(i.market_value - i.cost_basis, 2),
            "yield": i.yield_to_maturity, "maturity": i.maturity_date,
            "counterparty": i.counterparty, "rating": i.rating, "status": i.status
        }
        for i in investments
    ]


# ──────────────────────────────────────────────────────────────────────
# DEBT & FACILITIES
# ──────────────────────────────────────────────────────────────────────

@router.post("/debt")
def add_debt(data: DebtIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entity = db.get(TreasuryEntityDB, data.entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    d = TreasuryDebtDB(
        owner_id=user.id,
        entity_id=data.entity_id,
        facility_type=data.facility_type,
        lender=data.lender,
        currency=data.currency,
        committed_amount=data.committed_amount,
        drawn_amount=data.drawn_amount,
        interest_rate=data.interest_rate,
        rate_type=data.rate_type,
        margin=data.margin,
        benchmark=data.benchmark,
        maturity_date=data.maturity_date,
        covenants=json.dumps(data.covenants),
        status="Active",
        created_at=now_str()
    )
    db.add(d)
    db.commit()
    audit(db, user.username, "TREASURY_DEBT_ADD", f"{data.facility_type} {data.lender}")
    return {"id": d.id, "facility": d.facility_type, "committed": d.committed_amount, "drawn": d.drawn_amount}


@router.get("/debt")
def list_debt(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), entity_id: int = 0):
    q = db.query(TreasuryDebtDB).filter(TreasuryDebtDB.owner_id == user.id)
    if entity_id:
        q = q.filter(TreasuryDebtDB.entity_id == entity_id)
    debts = q.all()
    return [
        {
            "id": d.id, "entity_id": d.entity_id, "type": d.facility_type,
            "lender": d.lender, "currency": d.currency,
            "committed": d.committed_amount, "drawn": d.drawn_amount,
            "available": round(d.committed_amount - d.drawn_amount, 2),
            "rate": d.interest_rate, "rate_type": d.rate_type,
            "maturity": d.maturity_date, "covenants": json.loads(d.covenants or "[]"),
            "status": d.status
        }
        for d in debts
    ]


# ──────────────────────────────────────────────────────────────────────
# IN-HOUSE BANK / CASH POOLING
# ──────────────────────────────────────────────────────────────────────

@router.post("/inhouse-bank")
def setup_inhouse_bank(
    entity_id: int,
    pool_currency: str,
    pool_type: str,
    interest_rate: float,
    participant_ids: List[int],
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    entity = db.get(TreasuryEntityDB, entity_id)
    if not entity or entity.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Entity not found")

    # Validate participants
    for pid in participant_ids:
        p = db.get(TreasuryEntityDB, pid)
        if not p or p.owner_id != user.id:
            raise HTTPException(status_code=400, detail=f"Invalid participant entity: {pid}")

    ihb = TreasuryInhouseBankDB(
        owner_id=user.id,
        entity_id=entity_id,
        pool_currency=pool_currency,
        pool_type=pool_type,
        interest_rate=interest_rate,
        participant_entities=json.dumps(participant_ids),
        balances=json.dumps({str(pid): 0.0 for pid in participant_ids}),
        last_calculated=now_str(),
        created_at=now_str()
    )
    db.add(ihb)
    db.commit()
    audit(db, user.username, "TREASURY_INHOUSE_BANK_CREATE", f"{pool_currency} {pool_type}")
    return {"id": ihb.id, "currency": ihb.pool_currency, "type": ihb.pool_type, "participants": len(participant_ids)}


@router.get("/inhouse-bank")
def list_inhouse_banks(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    banks = db.query(TreasuryInhouseBankDB).filter(TreasuryInhouseBankDB.owner_id == user.id).all()
    return [
        {
            "id": b.id, "entity_id": b.entity_id, "currency": b.pool_currency,
            "type": b.pool_type, "rate": b.interest_rate,
            "participants": json.loads(b.participant_entities or "[]"),
            "balances": json.loads(b.balances or "{}"),
            "last_calculated": b.last_calculated
        }
        for b in banks
    ]


# ──────────────────────────────────────────────────────────────────────
# COMPLIANCE & REPORTING
# ──────────────────────────────────────────────────────────────────────

@router.get("/compliance/fbar")
def fbar_report(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), year: int = 2024):
    """Generate FBAR-compatible foreign account report."""
    accounts = db.query(TreasuryBankAccountDB).filter(
        TreasuryBankAccountDB.owner_id == user.id,
        TreasuryBankAccountDB.status == "Active"
    ).all()

    foreign_accounts = []
    for a in accounts:
        ent = db.get(TreasuryEntityDB, a.entity_id)
        if ent and ent.country != "US":  # Simplified: non-US = foreign
            foreign_accounts.append({
                "bank_name": a.bank_name,
                "account_number": a.account_number,
                "iban": a.iban,
                "country": ent.country,
                "currency": a.currency,
                "max_value": a.balance,
                "account_type": a.account_type,
                "entity_name": ent.legal_name
            })

    return {"year": year, "foreign_accounts": foreign_accounts, "count": len(foreign_accounts)}


@router.get("/compliance/crs")
def crs_report(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), year: int = 2024):
    """Generate CRS (Common Reporting Standard) report."""
    # Similar to FBAR but for OECD CRS
    accounts = db.query(TreasuryBankAccountDB).filter(
        TreasuryBankAccountDB.owner_id == user.id,
        TreasuryBankAccountDB.status == "Active"
    ).all()

    reportable = []
    for a in accounts:
        ent = db.get(TreasuryEntityDB, a.entity_id)
        if ent:
            reportable.append({
                "account_holder": ent.legal_name,
                "tax_residence": ent.country,
                "tax_id": ent.tax_id,
                "account_number": a.account_number,
                "balance": a.balance,
                "currency": a.currency,
                "income": 0  # Would need investment income tracking
            })

    return {"year": year, "reportable_accounts": reportable, "count": len(reportable)}


# ──────────────────────────────────────────────────────────────────────
# ANALYTICS
# ──────────────────────────────────────────────────────────────────────

@router.get("/analytics/summary")
def analytics_summary(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    entities = db.query(TreasuryEntityDB).filter(TreasuryEntityDB.owner_id == user.id).all()
    accounts = db.query(TreasuryBankAccountDB).filter(TreasuryBankAccountDB.owner_id == user.id).all()
    hedges = db.query(TreasuryFXHedgeDB).filter(TreasuryFXHedgeDB.owner_id == user.id).all()
    payments = db.query(TreasuryPaymentDB).filter(TreasuryPaymentDB.owner_id == user.id).all()
    investments = db.query(TreasuryInvestmentDB).filter(TreasuryInvestmentDB.owner_id == user.id).all()
    debts = db.query(TreasuryDebtDB).filter(TreasuryDebtDB.owner_id == user.id).all()

    fx = {"USD": 1.0, "EUR": 1.08, "GBP": 1.27, "KES": 0.0077, "NGN": 0.00065}

    total_cash = sum(a.balance * fx.get(a.currency, 1) for a in accounts)
    total_investments = sum(i.market_value * fx.get(i.currency, 1) for i in investments)
    total_debt = sum(d.drawn_amount * fx.get(d.currency, 1) for d in debts)
    hedge_notional = sum(h.notional * fx.get(h.base_currency, 1) for h in hedges)

    return {
        "entities": len(entities),
        "bank_accounts": len(accounts),
        "total_cash_usd": round(total_cash, 2),
        "total_investments_usd": round(total_investments, 2),
        "total_debt_usd": round(total_debt, 2),
        "net_debt_usd": round(total_debt - total_cash - total_investments, 2),
        "fx_hedge_notional_usd": round(hedge_notional, 2),
        "pending_payments": len([p for p in payments if p.status in ("Pending Approval", "Approved", "Processing")]),
        "completed_payments_30d": len([p for p in payments if p.status == "Completed" and p.processed_at and p.processed_at >= (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d")]),
        "by_currency": {}
    }


@router.get("/admin/summary")
def admin_summary(admin: UserDB = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "total_entities": db.query(TreasuryEntityDB).count(),
        "total_accounts": db.query(TreasuryBankAccountDB).count(),
        "total_cash_usd": 0,  # Would aggregate
        "active_hedges": db.query(TreasuryFXHedgeDB).filter(TreasuryFXHedgeDB.status == "Active").count(),
        "pending_payments": db.query(TreasuryPaymentDB).filter(TreasuryPaymentDB.status.in_(["Pending Approval", "Approved", "Processing"])).count(),
        "total_investments": db.query(TreasuryInvestmentDB).filter(TreasuryInvestmentDB.status == "Active").count(),
        "active_debt_facilities": db.query(TreasuryDebtDB).filter(TreasuryDebtDB.status == "Active").count(),
        "inhouse_banks": db.query(TreasuryInhouseBankDB).count()
    }