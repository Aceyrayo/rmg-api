"""
RMG SavannaBank API  -  a double-entry core-banking ledger: multi-currency accounts, transfers, crypto, loans, insights.

Money rules (read these first):
  * Every amount is stored as an INTEGER in minor units (cents / 1e-8 crypto) - never floats.
  * Every movement is a set of ledger legs that sum to ZERO per currency. Customer balances are mirrored by system accounts
    (SETTLEMENT, FEES, pools...), so the whole bank always reconciles: sum(all balances) == 0 per currency.
  * BANK_MODE=sandbox (default): deposits and external payouts are simulated instantly with demo funds.
    BANK_MODE=live: deposits/payouts/KYC go to the back-office queue (/admin/bank) and are completed by staff.
  * Crypto accounts are an internal ledger (no blockchain node). On-chain deposits/withdrawals need a custody integration.
main.py loads this with:   from bank_api import router as bank_router ; app.include_router(bank_router)
"""
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, getcontext
from typing import List, Optional, Union

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import BigInteger, Boolean, Column, Float, Integer, String, Text

from main import (AuditDB, Base, UserDB, audit, client_ip, engine, get_current_user, get_db, get_password_hash, now_str, rate_hit, rate_ok,
                  require_admin, send_email, verify_password)

router = APIRouter(prefix="/api/bank", tags=["savannabank"])
getcontext().prec = 40
LOCK = threading.RLock()

# ------------------------------------------------------------------ configuration
SANDBOX = os.getenv("BANK_MODE", "sandbox").lower() != "live"
LOAN_AUTO = os.getenv("BANK_LOAN_AUTO", "1") == "1"
FIAT = {"KES": "Kenyan Shilling", "USD": "US Dollar", "EUR": "Euro", "GBP": "British Pound", "NGN": "Nigerian Naira",
        "ZAR": "South African Rand", "UGX": "Ugandan Shilling", "TZS": "Tanzanian Shilling"}
CRYPTO = {"BTC": ("bitcoin", "Bitcoin"), "ETH": ("ethereum", "Ethereum"), "USDT": ("tether", "Tether USD"),
          "USDC": ("usd-coin", "USD Coin"), "SOL": ("solana", "Solana"), "BNB": ("binancecoin", "BNB")}
DECIMALS = {**{c: 2 for c in FIAT}, **{c: 8 for c in CRYPTO}}
TIERS = {1: {"name": "Basic", "daily_usd": 500, "per_tx_usd": 300}, 2: {"name": "Verified", "daily_usd": 5000, "per_tx_usd": 3000},
         3: {"name": "Premium", "daily_usd": 50000, "per_tx_usd": 25000}}
FX_SPREAD, CRYPTO_SPREAD = Decimal("0.005"), Decimal("0.008")
CHANNELS = {"M-Pesa": {"cur": ["KES"], "pct": "0.01", "min_usd": "0.10"}, "Airtel Money": {"cur": ["KES", "UGX", "TZS"], "pct": "0.01", "min_usd": "0.10"},
            "Bank Transfer": {"cur": list(FIAT), "pct": "0.005", "min_usd": "0.50"}, "PayPal": {"cur": ["USD", "EUR", "GBP"], "pct": "0.025", "min_usd": "0.30"},
            "Card": {"cur": ["USD", "EUR", "GBP", "KES"], "pct": "0.03", "min_usd": "0.30"}}
CATEGORIES = ["Bills & Utilities", "Shopping", "Food & Dining", "Transport", "Family & Friends", "Business", "Health", "Education", "Entertainment", "Savings", "Other"]
CRYPTO_NET_FEE_USD = {"BTC": "2.50", "ETH": "1.50", "USDT": "1.00", "USDC": "1.00", "SOL": "0.10", "BNB": "0.20"}
LOAN_PRODUCTS = {
    "micro": {"name": "Quick Micro-Loan", "tagline": "Small, fast cash for everyday needs", "rate": 24.0, "min_usd": 5, "max_usd": 400, "min_term": 1, "max_term": 6, "fee_pct": 2.0, "min_tier": 1},
    "business": {"name": "Business Growth Loan", "tagline": "Stock, expansion and working capital", "rate": 16.0, "min_usd": 100, "max_usd": 15000, "min_term": 3, "max_term": 24, "fee_pct": 1.5, "min_tier": 2},
    "asset": {"name": "Asset & Equipment Loan", "tagline": "Machinery, vehicles and equipment", "rate": 14.0, "min_usd": 500, "max_usd": 50000, "min_term": 6, "max_term": 36, "fee_pct": 1.0, "min_tier": 2},
}
OUT_TYPES = {"Transfer sent", "Payout", "Crypto sent", "Crypto withdrawal"}
INCOME_TYPES = {"Deposit", "Transfer received", "Crypto received"}
SPEND_TYPES = {"Payout", "Transfer sent", "Fee", "Loan repayment", "Crypto sent", "Crypto withdrawal"}

# ------------------------------------------------------------------ tables
class BankProfile(Base):
    __tablename__ = "bank_profiles"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    pin_hash = Column(String)
    anti_phish = Column(String, default="")
    kyc_tier = Column(Integer, default=1)
    status = Column(String, default="Active")  # Active | Frozen
    home_currency = Column(String, default="KES")
    daily_limit_usd = Column(Float, nullable=True)
    per_tx_limit_usd = Column(Float, nullable=True)
    whitelist_only = Column(Boolean, default=False)
    created_at = Column(String)

class BankAccount(Base):
    __tablename__ = "bank_accounts"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)  # 0 = system account
    kind = Column(String)  # fiat | crypto | system
    currency = Column(String, index=True)
    label = Column(String)
    wallet_type = Column(String)  # Current | Savings | Goal | Vault | Crypto | SETTLEMENT | FEES ...
    account_number = Column(String, index=True)
    balance = Column(BigInteger, default=0)
    status = Column(String, default="Active")  # Active | Frozen | Closed
    target = Column(BigInteger, nullable=True)
    deadline = Column(String, nullable=True)
    created_at = Column(String)

class BankTx(Base):
    __tablename__ = "bank_tx"
    id = Column(Integer, primary_key=True, index=True)
    ref = Column(String, index=True)
    account_id = Column(Integer, index=True)
    user_id = Column(Integer, index=True)
    currency = Column(String)
    amount = Column(BigInteger)  # signed, minor units
    balance_after = Column(BigInteger)
    tx_type = Column(String)
    channel = Column(String, default="")
    counterparty = Column(String, default="")
    description = Column(String, default="")
    category = Column(String, default="")
    status = Column(String, default="Completed")
    usd_value = Column(Float, default=0.0)
    created_at = Column(String, index=True)

class BankRequest(Base):
    __tablename__ = "bank_requests"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    kind = Column(String)  # deposit | payout | crypto_withdrawal | kyc
    account_id = Column(Integer, nullable=True)
    currency = Column(String, default="")
    amount = Column(BigInteger, default=0)
    fee = Column(BigInteger, default=0)
    channel = Column(String, default="")
    destination = Column(String, default="")
    status = Column(String, default="Pending")  # Pending | Completed | Rejected | Failed
    ref = Column(String, default="")
    note = Column(String, default="")
    admin_note = Column(String, default="")
    created_at = Column(String)
    processed_at = Column(String, nullable=True)

class BankLoan(Base):
    __tablename__ = "bank_loans"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    product = Column(String)
    currency = Column(String)
    principal = Column(BigInteger)
    rate = Column(Float)
    term = Column(Integer)
    installment = Column(BigInteger, default=0)
    fee = Column(BigInteger, default=0)
    outstanding = Column(BigInteger, default=0)
    status = Column(String, default="Pending")  # Pending | Active | Overdue | Repaid | Rejected
    account_id = Column(Integer)
    purpose = Column(String, default="")
    score = Column(Integer, default=0)
    usd_value = Column(Float, default=0.0)
    start_date = Column(String, nullable=True)
    note = Column(String, default="")
    created_at = Column(String)

class BankInstallment(Base):
    __tablename__ = "bank_installments"
    id = Column(Integer, primary_key=True, index=True)
    loan_id = Column(Integer, index=True)
    no = Column(Integer)
    due_date = Column(String)
    principal = Column(BigInteger)
    interest = Column(BigInteger)
    paid_principal = Column(BigInteger, default=0)
    paid_interest = Column(BigInteger, default=0)
    penalty = Column(BigInteger, default=0)
    paid_penalty = Column(BigInteger, default=0)
    status = Column(String, default="Due")  # Due | Partial | Paid | Overdue

class BankBeneficiary(Base):
    __tablename__ = "bank_beneficiaries"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    name = Column(String)
    channel = Column(String)
    destination = Column(String)
    currency = Column(String, default="")
    created_at = Column(String)

class BankBudget(Base):
    __tablename__ = "bank_budgets"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    category = Column(String)
    limit = Column(BigInteger)  # home-currency minor units

Base.metadata.create_all(bind=engine)

# ------------------------------------------------------------------ money helpers
def bad(msg: str, code: int = 400):
    raise HTTPException(status_code=code, detail=msg)

def D(v) -> Decimal:
    try:
        d = Decimal(str(v).strip())
    except Exception:
        bad("Enter a valid amount.")
    if not d.is_finite():
        bad("Enter a valid amount.")
    return d

def to_minor(v, cur: str) -> int:
    return int((D(v) * (Decimal(10) ** DECIMALS[cur])).quantize(Decimal(1), rounding=ROUND_HALF_UP))

def from_minor(n: int, cur: str) -> Decimal:
    return Decimal(int(n or 0)) / (Decimal(10) ** DECIMALS[cur])

def S(n, cur: str) -> str:
    """Exact, fixed-precision string for an amount (e.g. '50.00', '0.00635930')."""
    return format(from_minor(n, cur).quantize(Decimal(1).scaleb(-DECIMALS[cur])), "f")

def pos_amount(v, cur: str) -> Decimal:
    d = D(v)
    if d <= 0:
        bad("Amount must be greater than zero.")
    if d != d.quantize(Decimal(1).scaleb(-DECIMALS[cur])):
        bad(f"{cur} supports up to {DECIMALS[cur]} decimal places.")
    return d

def today() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d")

# ------------------------------------------------------------------ exchange rates (cached; refreshed from public APIs)
RATES = {"ts": 0.0, "fx": {}, "crypto": {}, "stale": False}

def refresh_rates():
    if RATES["fx"] and time.time() - RATES["ts"] < 60:
        return
    try:
        with httpx.Client(timeout=8) as c:
            try:
                fx = c.get("https://open.er-api.com/v6/latest/USD").json()["rates"]
                RATES["fx"] = {k: float(fx[k]) for k in FIAT if k in fx}
            except Exception:
                RATES["stale"] = True
            try:
                ids = ",".join(v[0] for v in CRYPTO.values())
                cg = c.get("https://api.coingecko.com/api/v3/simple/price", params={"ids": ids, "vs_currencies": "usd", "include_24hr_change": "true"}).json()
                RATES["crypto"] = {s: {"usd": float(cg[i[0]]["usd"]), "chg": float(cg[i[0]].get("usd_24h_change") or 0)} for s, i in CRYPTO.items() if i[0] in cg}
            except Exception:
                RATES["stale"] = True
        if RATES["fx"] and RATES["crypto"]:
            RATES["stale"] = False
        RATES["ts"] = time.time()
    except Exception:
        pass
    if not RATES["fx"]:
        bad("Exchange rates are unavailable right now. Please try again shortly.", 503)

def usd_per(cur: str) -> Decimal:
    """USD value of ONE unit of the currency."""
    if cur in FIAT:
        if cur == "USD":
            return Decimal(1)
        r = RATES["fx"].get(cur)
        if not r:
            bad(f"No exchange rate for {cur} right now.", 503)
        return Decimal(1) / Decimal(str(r))
    c = RATES["crypto"].get(cur)
    if not c:
        bad(f"No price for {cur} right now.", 503)
    return Decimal(str(c["usd"]))

def to_usd(amount: Decimal, cur: str) -> Decimal:
    return amount * usd_per(cur)

def convert(amount: Decimal, a: str, b: str) -> Decimal:
    return amount * usd_per(a) / usd_per(b)

def quant(amount: Decimal, cur: str) -> Decimal:
    return amount.quantize(Decimal(1).scaleb(-DECIMALS[cur]), rounding=ROUND_HALF_UP)

def home_of(usd: float, home: str) -> float:
    try:
        return float(Decimal(str(usd)) / usd_per(home))
    except Exception:
        return float(usd)

# ------------------------------------------------------------------ ledger core
@contextmanager
def ledger(db):
    """One atomic money operation: serialised, committed on success, fully rolled back on any error."""
    with LOCK:
        try:
            yield
            db.commit()
        except BaseException:
            db.rollback()
            raise

def luhn_check_digit(digits: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 == 0 else 1)
        total += n - 9 if n > 9 else n
    return str((10 - total % 10) % 10)

def new_account_number(db) -> str:
    while True:
        body = "".join(secrets.choice("0123456789") for _ in range(9))
        num = "SB" + body + luhn_check_digit(body)
        if not db.query(BankAccount).filter(BankAccount.account_number == num).first():
            return num

def valid_account_number(num: str) -> bool:
    return bool(re.fullmatch(r"SB\d{10}", num)) and luhn_check_digit(num[2:-1]) == num[-1]

def ref_code(prefix: str = "TX") -> str:
    return f"{prefix}{int(time.time() * 1000):X}{secrets.token_hex(2).upper()}"

def sys_acct(db, code: str, cur: str):
    a = db.query(BankAccount).filter(BankAccount.user_id == 0, BankAccount.wallet_type == code, BankAccount.currency == cur).first()
    if not a:
        a = BankAccount(user_id=0, kind="system", currency=cur, label=code.title(), wallet_type=code, account_number=f"SYS-{code}-{cur}", balance=0, status="Active", created_at=now_str())
        db.add(a); db.flush()
    return a

def post_legs(db, ref, legs, *, channel="", description="", category="", status="Completed"):
    """legs = [(account, signed_minor_delta, tx_type, counterparty)]. Must balance to zero per currency."""
    sums = defaultdict(int)
    for a, d, _, _ in legs:
        sums[a.currency] += d
    if any(v != 0 for v in sums.values()):
        raise RuntimeError("Unbalanced ledger entry")
    for a, d, tx_type, cp in legs:
        a.balance = (a.balance or 0) + d
        if a.kind != "system" and a.balance < 0:
            bad("Insufficient funds.")
        try:
            usd = float(to_usd(from_minor(abs(d), a.currency), a.currency)) if a.kind != "system" else 0.0
        except HTTPException:
            usd = 0.0
        db.add(BankTx(ref=ref, account_id=a.id, user_id=a.user_id, currency=a.currency, amount=d, balance_after=a.balance, tx_type=tx_type, channel=channel,
                      counterparty=cp, description=description, category=category, status=status, usd_value=round(usd, 4), created_at=now_str()))

def set_tx_status(db, ref, status):
    for t in db.query(BankTx).filter(BankTx.ref == ref).all():
        t.status = status

# ------------------------------------------------------------------ profile / account guards
def need_profile(db, user):
    p = db.query(BankProfile).filter(BankProfile.user_id == user.id).first()
    if not p:
        bad("Open your SavannaBank account first.", 409)
    return p

def my_account(db, user, aid: int, kind: Optional[str] = None):
    a = db.get(BankAccount, aid)
    if not a or a.user_id != user.id or a.status == "Closed" or (kind and a.kind != kind):
        bad("Account not found.", 404)
    return a

def can_send(prof, acct):
    if prof.status == "Frozen":
        bad("Your banking is frozen. Unfreeze it in Security to move money.", 403)
    if acct.status != "Active":
        bad("This account is frozen. Unfreeze it first.", 403)

def check_pin(prof, user, pin):
    if not prof.pin_hash:
        bad("Set your transaction PIN in Security first.")
    key = f"bankpin:{user.id}"
    if not rate_ok(key, 5, 900):
        bad("Too many wrong PIN attempts. Try again in 15 minutes.", 429)
    if not pin or not verify_password(str(pin), prof.pin_hash):
        rate_hit(key)
        bad("Incorrect PIN.")

def user_account_ids(db, user_id):
    return [a.id for a in db.query(BankAccount).filter(BankAccount.user_id == user_id).all()]

def out_usd_24h(db, user_id) -> float:
    since = (datetime.utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    ids = set(user_account_ids(db, user_id))
    return sum(t.usd_value or 0 for t in db.query(BankTx).filter(BankTx.user_id == user_id, BankTx.created_at >= since).all()
               if t.account_id in ids and t.amount < 0 and t.tx_type in OUT_TYPES and t.status != "Failed")

def limits_for(prof):
    t = TIERS.get(prof.kyc_tier or 1, TIERS[1])
    return {"per_tx_usd": min(t["per_tx_usd"], prof.per_tx_limit_usd or 1e18), "daily_usd": min(t["daily_usd"], prof.daily_limit_usd or 1e18), "tier_per_tx_usd": t["per_tx_usd"], "tier_daily_usd": t["daily_usd"]}

def check_limits(db, user, prof, usd: Decimal):
    lim = limits_for(prof)
    if float(usd) > lim["per_tx_usd"]:
        bad(f"This is above your per-transaction limit (about ${lim['per_tx_usd']:,.0f}). Raise it in Security or upgrade your verification level.")
    if out_usd_24h(db, user.id) + float(usd) > lim["daily_usd"]:
        bad(f"This would exceed your daily sending limit (about ${lim['daily_usd']:,.0f}).")

def mask_name(u) -> str:
    f, l = (u.first_name or "?").strip(), (u.last_name or "").strip()
    return f"{f[:1]}{'*' * 3} {l[:1]}{'*' * 3}".strip()

def short_name(u) -> str:
    return f"{(u.first_name or '').strip()} {(u.last_name or '').strip()[:1]}.".strip()

def acct_out(a):
    try:
        usd = float(to_usd(from_minor(a.balance, a.currency), a.currency))
    except Exception:
        usd = 0.0
    return {"id": a.id, "kind": a.kind, "currency": a.currency, "label": a.label, "wallet_type": a.wallet_type, "account_number": a.account_number,
            "balance": S(a.balance, a.currency), "status": a.status, "target": S(a.target, a.currency) if a.target else None, "deadline": a.deadline, "usd": round(usd, 2)}

def tx_out(t):
    return {"id": t.id, "ref": t.ref, "account_id": t.account_id, "currency": t.currency, "amount": S(t.amount, t.currency), "balance_after": S(t.balance_after, t.currency),
            "tx_type": t.tx_type, "channel": t.channel, "counterparty": t.counterparty, "description": t.description, "category": t.category,
            "status": t.status, "usd": t.usd_value, "created_at": t.created_at}

def fee_for(channel: str, amount: Decimal, cur: str) -> Decimal:
    ch = CHANNELS[channel]
    pct = amount * Decimal(ch["pct"])
    floor = Decimal(ch["min_usd"]) / usd_per(cur)
    return quant(max(pct, floor), cur)


# ================================================================== PROFILE, ONBOARDING, OVERVIEW
WORDS = ["acacia", "baobab", "cheetah", "kilimanjaro", "mara", "savanna", "serengeti", "tembo", "zebra", "sunrise", "river", "ember"]

def profile_out(user, p):
    return {"onboarded": True, "name": f"{user.first_name} {user.last_name}".strip(), "email": user.email, "anti_phish": p.anti_phish, "kyc_tier": p.kyc_tier,
            "tier_name": TIERS[p.kyc_tier or 1]["name"], "limits": limits_for(p), "home_currency": p.home_currency, "sandbox": SANDBOX, "pin_set": bool(p.pin_hash),
            "whitelist_only": bool(p.whitelist_only), "status": p.status, "fiat": FIAT, "crypto": {k: v[1] for k, v in CRYPTO.items()}, "channels": {k: v["cur"] for k, v in CHANNELS.items()},
            "categories": CATEGORIES, "tiers": TIERS}

class OnboardIn(BaseModel):
    currency: str = "KES"
    phrase: str = ""
    pin: str

@router.get("/profile")
def get_profile(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    p = db.query(BankProfile).filter(BankProfile.user_id == user.id).first()
    return profile_out(user, p) if p else {"onboarded": False, "sandbox": SANDBOX, "fiat": FIAT, "name": user.first_name}

@router.post("/onboard")
def onboard(data: OnboardIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        if db.query(BankProfile).filter(BankProfile.user_id == user.id).first():
            bad("You already have a SavannaBank account.")
        if data.currency not in FIAT:
            bad("Choose a supported currency.")
        if not re.fullmatch(r"\d{4,6}", data.pin or ""):
            bad("Your PIN must be 4 to 6 digits.")
        phrase = (data.phrase or "").strip()[:24] or f"{secrets.choice(WORDS)}-{secrets.choice(WORDS)}".upper()
        p = BankProfile(user_id=user.id, pin_hash=get_password_hash(data.pin), anti_phish=phrase, kyc_tier=1, status="Active", home_currency=data.currency, whitelist_only=False, created_at=now_str())
        db.add(p); db.flush()
        db.add(BankAccount(user_id=user.id, kind="fiat", currency=data.currency, label=f"{data.currency} Main Account", wallet_type="Current", account_number=new_account_number(db), balance=0, status="Active", created_at=now_str()))
    audit(db, user.username, "BANK_ONBOARD", data.currency)
    return profile_out(user, p)

def loans_of(db, uid, statuses=None):
    q = db.query(BankLoan).filter(BankLoan.user_id == uid).all()
    return [l for l in q if not statuses or l.status in statuses]

def debt_usd_of(loans) -> float:
    return float(sum(from_minor(l.outstanding, l.currency) * usd_per(l.currency) for l in loans if l.status in ("Active", "Overdue")))

@router.get("/overview")
def overview(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    prof = need_profile(db, user)
    refresh_rates()
    accts = db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").all()
    ids = {a.id for a in accts}
    assets = sum(acct_out(a)["usd"] for a in accts)
    loans = loans_of(db, user.id)
    for l in loans:
        if l.status in ("Active", "Overdue"):
            refresh_loan(db, l)
    db.commit()
    debt = debt_usd_of(loans)
    hpu = home_of(1, prof.home_currency)
    txs = sorted([t for t in db.query(BankTx).filter(BankTx.user_id == user.id).all() if t.account_id in ids], key=lambda t: -t.id)
    m0 = today()[:8] + "01"
    inc = sum(t.usd_value for t in txs if t.tx_type in INCOME_TYPES and t.amount > 0 and t.created_at[:10] >= m0 and t.status != "Failed")
    spend = sum(t.usd_value for t in txs if t.tx_type in SPEND_TYPES and t.amount < 0 and t.created_at[:10] >= m0 and t.status != "Failed")
    score, _ = credit_score(db, user, prof, accts)
    nxt = None
    for l in loans:
        if l.status in ("Active", "Overdue"):
            for i in db.query(BankInstallment).filter(BankInstallment.loan_id == l.id).all():
                if i.status != "Paid" and (nxt is None or i.due_date < nxt["due"]):
                    nxt = {"loan_id": l.id, "due": i.due_date, "amount": S(i.principal + i.interest + i.penalty - i.paid_principal - i.paid_interest - i.paid_penalty, l.currency), "currency": l.currency}
    return {"profile": profile_out(user, prof), "accounts": [acct_out(a) for a in accts], "assets_usd": round(assets, 2), "debt_usd": round(debt, 2), "net_usd": round(assets - debt, 2),
            "net_home": round((assets - debt) * hpu, 2), "home_currency": prof.home_currency, "recent": [tx_out(t) for t in txs[:12]],
            "month": {"income_home": round(inc * hpu, 2), "spend_home": round(spend * hpu, 2)}, "score": score, "next_due": nxt,
            "pending": db.query(BankRequest).filter(BankRequest.user_id == user.id, BankRequest.status == "Pending").count(),
            "active_loans": len([l for l in loans if l.status in ("Active", "Overdue")]), "rates_stale": RATES["stale"]}

# ================================================================== ACCOUNTS
class AccountIn(BaseModel):
    kind: str = "fiat"
    currency: str = "KES"
    label: str = ""
    wallet_type: str = "Current"
    target: Optional[Union[str, float, int]] = None
    deadline: Optional[str] = None

class AccountPatch(BaseModel):
    label: Optional[str] = None
    status: Optional[str] = None

@router.get("/accounts")
def accounts_list(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user); refresh_rates()
    return [acct_out(a) for a in db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").all()]

@router.post("/accounts")
def account_create(data: AccountIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        need_profile(db, user)
        if db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").count() >= 16:
            bad("You can have up to 16 accounts.")
        if data.kind == "crypto":
            if data.currency not in CRYPTO:
                bad("Choose a supported crypto asset.")
            number, wt = "rmg1" + secrets.token_hex(14), "Crypto"
        elif data.kind == "fiat":
            if data.currency not in FIAT:
                bad("Choose a supported currency.")
            if data.wallet_type not in ("Current", "Savings", "Goal", "Vault"):
                bad("Unknown account type.")
            number, wt = new_account_number(db), data.wallet_type
        else:
            bad("Unknown account kind.")
        target = None
        if wt == "Goal":
            target = to_minor(pos_amount(data.target, data.currency), data.currency) if data.target else None
            if not target:
                bad("Set a savings target for your goal.")
        label = (data.label or "").strip()[:40] or (f"{data.currency} {wt}" if wt != "Crypto" else f"{CRYPTO[data.currency][1]} Wallet")
        a = BankAccount(user_id=user.id, kind=data.kind, currency=data.currency, label=label, wallet_type=wt, account_number=number, balance=0, status="Active", target=target,
                        deadline=(data.deadline or None) if wt == "Goal" else None, created_at=now_str())
        db.add(a); db.flush()
    audit(db, user.username, "BANK_ACCOUNT", f"{a.currency} {a.wallet_type}")
    return acct_out(a)

@router.patch("/accounts/{aid}")
def account_update(aid: int, data: AccountPatch, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        a = my_account(db, user, aid)
        if data.label is not None:
            a.label = data.label.strip()[:40] or a.label
        if data.status is not None:
            if data.status not in ("Active", "Frozen", "Closed"):
                bad("Invalid status.")
            if data.status == "Closed" and a.balance != 0:
                bad("Move the remaining balance out before closing this account.")
            a.status = data.status
    audit(db, user.username, "BANK_ACCOUNT_STATUS", f"#{aid} {a.status}")
    return acct_out(a)

@router.get("/accounts/{aid}/statement")
def statement(aid: int, date_from: str = "", date_to: str = "", user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    a = my_account(db, user, aid)
    end = date_to or today(); start = date_from or end[:8] + "01"
    if start > end:
        bad("The start date is after the end date.")
    allt = sorted(db.query(BankTx).filter(BankTx.account_id == aid).all(), key=lambda t: t.id)
    before = [t for t in allt if t.created_at[:10] < start]
    inside = [t for t in allt if start <= t.created_at[:10] <= end]
    opening = before[-1].balance_after if before else 0
    closing = inside[-1].balance_after if inside else opening
    cr = sum(t.amount for t in inside if t.amount > 0 and t.status != "Failed")
    dr = sum(-t.amount for t in inside if t.amount < 0 and t.status != "Failed")
    u = db.get(UserDB, user.id)
    return {"account": acct_out(a), "holder": f"{u.first_name} {u.last_name}", "from": start, "to": end, "opening": S(opening, a.currency), "closing": S(closing, a.currency),
            "credits": S(cr, a.currency), "debits": S(dr, a.currency), "rows": [tx_out(t) for t in inside], "generated": now_str() + " UTC"}

@router.get("/transactions")
def transactions(account_id: int = 0, channel: str = "", tx_type: str = "", q: str = "", limit: int = 100, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    ids = set(user_account_ids(db, user.id))
    rows = sorted([t for t in db.query(BankTx).filter(BankTx.user_id == user.id).all() if t.account_id in ids], key=lambda t: -t.id)
    q = q.strip().lower()
    rows = [t for t in rows if (not account_id or t.account_id == account_id) and (not channel or t.channel == channel) and (not tx_type or t.tx_type == tx_type)
            and (not q or q in (t.counterparty + t.description + t.ref + t.tx_type).lower())]
    return [tx_out(t) for t in rows[:min(limit, 500)]]

# ================================================================== DEPOSITS
class DepositIn(BaseModel):
    account_id: int
    amount: Union[str, float, int]
    channel: str = "M-Pesa"
    reference: str = ""

@router.post("/deposit")
def deposit(data: DepositIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        need_profile(db, user)
        a = my_account(db, user, data.account_id, "fiat")
        if data.channel not in CHANNELS:
            bad("Choose a funding channel.")
        amt = pos_amount(data.amount, a.currency); minor = to_minor(amt, a.currency)
        if SANDBOX:
            try:
                refresh_rates()
                if float(to_usd(amt, a.currency)) > 10000:
                    bad("Sandbox top-ups are limited to about $10,000 each.")
            except HTTPException as e:
                if e.status_code == 400:
                    raise
            ref = ref_code("DP")
            post_legs(db, ref, [(sys_acct(db, "SETTLEMENT", a.currency), -minor, "Settlement", "Sandbox funding"), (a, minor, "Deposit", data.channel)],
                      channel=data.channel, description=data.reference.strip()[:60] or "Sandbox top-up", category="Income")
            db.add(BankRequest(user_id=user.id, kind="deposit", account_id=a.id, currency=a.currency, amount=minor, channel=data.channel, status="Completed", ref=ref, note=data.reference[:60],
                               admin_note="Auto-completed (sandbox)", created_at=now_str(), processed_at=now_str()))
            msg = f"Demo funds added: {S(minor, a.currency)} {a.currency}."
        else:
            db.add(BankRequest(user_id=user.id, kind="deposit", account_id=a.id, currency=a.currency, amount=minor, channel=data.channel, status="Pending", ref=ref_code("DR"),
                               note=data.reference[:60], created_at=now_str()))
            msg = "Deposit request submitted. Funds appear once our team confirms your payment."
    audit(db, user.username, "BANK_DEPOSIT", f"{S(minor, a.currency)} {a.currency} via {data.channel}")
    return {"message": msg}

# ================================================================== TRANSFERS
@router.get("/lookup")
def lookup(account: str, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    if not rate_ok(f"banklookup:{user.id}", 40, 60):
        bad("Too many lookups. Please wait a minute.", 429)
    rate_hit(f"banklookup:{user.id}")
    num = account.strip()
    num = num.upper() if num.upper().startswith("SB") else num
    a = db.query(BankAccount).filter(BankAccount.account_number == num).first()
    if not a or a.user_id == 0 or a.status == "Closed":
        bad("No account found with that number.", 404)
    u = db.get(UserDB, a.user_id)
    return {"name": mask_name(u), "currency": a.currency, "kind": a.kind, "own": a.user_id == user.id, "label": a.label if a.user_id == user.id else ""}

@router.get("/quote")
def quote(channel: str, currency: str, amount: str, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user); refresh_rates()
    if channel not in CHANNELS or currency not in FIAT:
        bad("Unknown channel or currency.")
    amt = pos_amount(amount, currency); fee = fee_for(channel, amt, currency)
    return {"fee": format(fee, "f"), "total": format(amt + fee, "f"), "usd": float(to_usd(amt, currency))}

class TransferIn(BaseModel):
    from_account_id: int
    to_account_number: str
    amount: Union[str, float, int]
    note: str = ""
    category: str = "Other"
    pin: Optional[str] = None
    save_beneficiary: bool = False
    name: str = ""

def is_trusted(db, user, channel, dest) -> bool:
    return bool(db.query(BankBeneficiary).filter(BankBeneficiary.user_id == user.id, BankBeneficiary.channel == channel, BankBeneficiary.destination == dest).first())

@router.post("/transfer/internal")
def transfer_internal(data: TransferIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        src = my_account(db, user, data.from_account_id, "fiat"); can_send(prof, src)
        num = data.to_account_number.strip(); num = num.upper() if num.upper().startswith("SB") else num
        dst = db.query(BankAccount).filter(BankAccount.account_number == num, BankAccount.kind == "fiat").first()
        if not dst or dst.user_id == 0 or dst.status == "Closed":
            bad("Recipient account not found. Check the account number.")
        if dst.id == src.id:
            bad("Choose a different recipient account.")
        if dst.status != "Active":
            bad("The recipient account cannot receive money right now.")
        amt = pos_amount(data.amount, src.currency); out = to_minor(amt, src.currency)
        mine = dst.user_id == user.id
        if prof.whitelist_only and not mine and not is_trusted(db, user, "SavannaBank", dst.account_number):
            bad("Trusted-payee mode is on. Save this person as a beneficiary first.")
        usd = to_usd(amt, src.currency)
        if not mine:
            check_limits(db, user, prof, usd)
            check_pin(prof, user, data.pin)
        recv = db.get(UserDB, dst.user_id)
        ref = ref_code(); cat = data.category if data.category in CATEGORIES else "Other"
        note = data.note.strip()[:80]
        if src.currency == dst.currency:
            legs = [(src, -out, "Own transfer" if mine else "Transfer sent", f"{dst.label} ({dst.account_number})" if mine else f"{mask_name(recv)} · {dst.account_number}"),
                    (dst, out, "Own transfer" if mine else "Transfer received", f"{src.label}" if mine else short_name(user))]
            post_legs(db, ref, legs, channel="SavannaBank", description=note, category="Own transfer" if mine else cat)
            got = S(out, dst.currency)
        else:
            inn = to_minor(quant(convert(amt, src.currency, dst.currency) * (1 - FX_SPREAD), dst.currency), dst.currency)
            if inn <= 0:
                bad("Amount is too small to convert.")
            post_legs(db, ref, [(src, -out, "FX conversion" if mine else "Transfer sent", f"{dst.label} ({dst.account_number})" if mine else f"{mask_name(recv)} · {dst.account_number}"),
                                (sys_acct(db, "FX_POOL", src.currency), out, "FX pool", "FX")], channel="FX" if mine else "SavannaBank", description=note, category="Own transfer" if mine else cat)
            post_legs(db, ref, [(sys_acct(db, "FX_POOL", dst.currency), -inn, "FX pool", "FX"), (dst, inn, "FX conversion" if mine else "Transfer received", src.label if mine else short_name(user))],
                      channel="FX" if mine else "SavannaBank", description=note, category="Own transfer" if mine else cat)
            got = S(inn, dst.currency)
        if data.save_beneficiary and not mine and not is_trusted(db, user, "SavannaBank", dst.account_number):
            db.add(BankBeneficiary(user_id=user.id, name=(data.name or mask_name(recv))[:40], channel="SavannaBank", destination=dst.account_number, currency=dst.currency, created_at=now_str()))
    audit(db, user.username, "BANK_TRANSFER", f"{S(out, src.currency)} {src.currency} -> {dst.account_number}")
    return {"message": f"Sent {S(out, src.currency)} {src.currency}" + (f" — recipient receives {got} {dst.currency}" if src.currency != dst.currency else ""), "ref": ref}

class PayoutIn(BaseModel):
    from_account_id: int
    channel: str
    recipient: str
    amount: Union[str, float, int]
    note: str = ""
    category: str = "Other"
    pin: Optional[str] = None
    save_beneficiary: bool = False
    name: str = ""

def valid_recipient(channel: str, r: str) -> str:
    r = r.strip()
    if channel in ("M-Pesa", "Airtel Money"):
        d = re.sub(r"[\s\-()]", "", r)
        if not re.fullmatch(r"\+?\d{9,15}", d):
            bad("Enter a valid mobile number, e.g. 254712345678.")
        return d
    if channel == "PayPal":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", r):
            bad("Enter the recipient's PayPal email address.")
        return r.lower()
    if channel == "Card":
        d = re.sub(r"[\s\-]", "", r)
        if not re.fullmatch(r"\d{12,19}", d):
            bad("Enter a valid card number.")
        return "•••• " + d[-4:] + "|" + d
    if not re.fullmatch(r"[A-Za-z0-9\- ]{6,34}", r):
        bad("Enter a valid bank account number.")
    return r.upper()

@router.post("/payout")
def payout(data: PayoutIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        src = my_account(db, user, data.from_account_id, "fiat"); can_send(prof, src)
        ch = CHANNELS.get(data.channel)
        if not ch:
            bad("Choose a payment channel.")
        if src.currency not in ch["cur"]:
            bad(f"{data.channel} supports {', '.join(ch['cur'])} accounts only.")
        dest = valid_recipient(data.channel, data.recipient)
        shown = dest.split("|")[0]
        amt = pos_amount(data.amount, src.currency); fee = fee_for(data.channel, amt, src.currency)
        amt_m, fee_m = to_minor(amt, src.currency), to_minor(fee, src.currency)
        if prof.whitelist_only and not is_trusted(db, user, data.channel, shown):
            bad("Trusted-payee mode is on. Save this recipient as a beneficiary first.")
        check_limits(db, user, prof, to_usd(amt, src.currency)); check_pin(prof, user, data.pin)
        ref = ref_code("PY"); cat = data.category if data.category in CATEGORIES else "Other"; sim = SANDBOX
        post_legs(db, ref, [(src, -(amt_m + fee_m), "Payout", f"{data.channel} · {shown}"), (sys_acct(db, "PAYOUT_HOLD", src.currency), amt_m, "Payout hold", data.channel),
                            (sys_acct(db, "FEES", src.currency), fee_m, "Fee", data.channel)], channel=data.channel, description=data.note.strip()[:80], category=cat, status="Pending")
        req = BankRequest(user_id=user.id, kind="payout", account_id=src.id, currency=src.currency, amount=amt_m, fee=fee_m, channel=data.channel, destination=shown, status="Pending", ref=ref, note=data.note[:80], created_at=now_str())
        db.add(req); db.flush()
        if sim:
            complete_payout(db, req, "Completed instantly (sandbox simulation)")
        if data.save_beneficiary and not is_trusted(db, user, data.channel, shown):
            db.add(BankBeneficiary(user_id=user.id, name=(data.name or shown)[:40], channel=data.channel, destination=shown, currency=src.currency, created_at=now_str()))
    audit(db, user.username, "BANK_PAYOUT", f"{S(amt_m, src.currency)} {src.currency} via {data.channel}")
    return {"message": (f"Sent {S(amt_m, src.currency)} {src.currency} via {data.channel}." if sim else f"Payment of {S(amt_m, src.currency)} {src.currency} submitted. It will be processed shortly."), "ref": ref, "fee": S(fee_m, src.currency)}

def complete_payout(db, req, note):
    hold, settle = sys_acct(db, "PAYOUT_HOLD", req.currency), sys_acct(db, "SETTLEMENT", req.currency)
    post_legs(db, req.ref, [(hold, -req.amount, "Payout settled", req.channel), (settle, req.amount, "Settlement", req.destination)], channel=req.channel, category="Settlement")
    set_tx_status(db, req.ref, "Completed")
    req.status, req.admin_note, req.processed_at = "Completed", note, now_str()

def fail_payout(db, req, note):
    """Refund the customer in full (amount + fee) and reverse the hold and fee income."""
    hold, fees, acct = sys_acct(db, "PAYOUT_HOLD", req.currency), sys_acct(db, "FEES", req.currency), db.get(BankAccount, req.account_id)
    post_legs(db, req.ref, [(hold, -req.amount, "Payout reversal", req.channel), (fees, -req.fee, "Fee reversal", req.channel), (acct, req.amount + req.fee, "Payout reversal", req.channel)],
              channel=req.channel, category="Refund")
    for t in db.query(BankTx).filter(BankTx.ref == req.ref).all():
        if t.tx_type in ("Payout", "Payout hold", "Fee", "Crypto withdrawal"):
            t.status = "Failed"
    req.status, req.admin_note, req.processed_at = "Failed", note, now_str()

class BeneficiaryIn(BaseModel):
    name: str
    channel: str
    destination: str
    currency: str = ""

@router.get("/beneficiaries")
def beneficiaries(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    return [{"id": b.id, "name": b.name, "channel": b.channel, "destination": b.destination, "currency": b.currency} for b in db.query(BankBeneficiary).filter(BankBeneficiary.user_id == user.id).all()]

@router.post("/beneficiaries")
def beneficiary_add(data: BeneficiaryIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        need_profile(db, user)
        if data.channel != "SavannaBank" and data.channel not in CHANNELS:
            bad("Unknown channel.")
        dest = data.destination.strip() if data.channel == "SavannaBank" else valid_recipient(data.channel, data.destination).split("|")[0]
        if data.channel == "SavannaBank":
            dest = dest.upper()
            if not valid_account_number(dest):
                bad("That is not a valid SavannaBank account number.")
        if is_trusted(db, user, data.channel, dest):
            bad("Already saved.")
        if db.query(BankBeneficiary).filter(BankBeneficiary.user_id == user.id).count() >= 50:
            bad("Beneficiary limit reached.")
        b = BankBeneficiary(user_id=user.id, name=data.name.strip()[:40] or dest, channel=data.channel, destination=dest, currency=data.currency, created_at=now_str())
        db.add(b); db.flush()
    return {"id": b.id}

@router.delete("/beneficiaries/{bid}")
def beneficiary_del(bid: int, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        b = db.get(BankBeneficiary, bid)
        if not b or b.user_id != user.id:
            bad("Not found.", 404)
        db.delete(b)
    return {"message": "Removed"}


# ================================================================== CRYPTO (internal ledger)
def valid_crypto_address(sym: str, a: str) -> bool:
    if sym == "BTC":
        return bool(re.fullmatch(r"(bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})", a))
    if sym in ("ETH", "USDT", "USDC", "BNB"):
        return bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", a))
    return bool(re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", a))

class TradeIn(BaseModel):
    fiat_account_id: int
    crypto_account_id: int
    side: str
    amount: Union[str, float, int]
    amount_in: str = "fiat"
    pin: Optional[str] = None

@router.post("/crypto/trade")
def crypto_trade(data: TradeIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        fa, ca = my_account(db, user, data.fiat_account_id, "fiat"), my_account(db, user, data.crypto_account_id, "crypto")
        can_send(prof, fa); can_send(prof, ca)
        if data.side not in ("buy", "sell") or data.amount_in not in ("fiat", "crypto"):
            bad("Invalid trade request.")
        buy, sym, cur = data.side == "buy", ca.currency, fa.currency
        px = usd_per(sym) * ((1 + CRYPTO_SPREAD) if buy else (1 - CRYPTO_SPREAD))
        if data.amount_in == "fiat":
            f = pos_amount(data.amount, cur); q = quant(to_usd(f, cur) / px, sym)
        else:
            q = pos_amount(data.amount, sym); f = quant(q * px / usd_per(cur), cur)
        fm, qm = to_minor(f, cur), to_minor(q, sym)
        if fm <= 0 or qm <= 0:
            bad("That amount is too small to trade.")
        check_pin(prof, user, data.pin)
        ref = ref_code("CX"); pf, pc = sys_acct(db, "TRADING_POOL", cur), sys_acct(db, "TRADING_POOL", sym)
        label = f"{sym} @ ${float(px):,.2f}"
        if buy:
            post_legs(db, ref, [(fa, -fm, "Crypto buy", label), (pf, fm, "Trading pool", "")], channel="Crypto", description=f"Bought {q} {sym}", category="Investments")
            post_legs(db, ref, [(pc, -qm, "Trading pool", ""), (ca, qm, "Crypto buy", f"Bought with {cur}")], channel="Crypto", description=f"Bought {q} {sym}", category="Investments")
        else:
            post_legs(db, ref, [(ca, -qm, "Crypto sell", label), (pc, qm, "Trading pool", "")], channel="Crypto", description=f"Sold {q} {sym}", category="Investments")
            post_legs(db, ref, [(pf, -fm, "Trading pool", ""), (fa, fm, "Crypto sell", f"Sold for {cur}")], channel="Crypto", description=f"Sold {q} {sym}", category="Investments")
    audit(db, user.username, "BANK_CRYPTO_TRADE", f"{data.side} {q} {sym}")
    return {"message": f"{'Bought' if buy else 'Sold'} {q.normalize():f} {sym} {'for' if buy else 'for'} {f} {cur}", "ref": ref}

class SwapIn(BaseModel):
    from_account_id: int
    to_account_id: int
    amount: Union[str, float, int]
    pin: Optional[str] = None

@router.post("/crypto/swap")
def crypto_swap(data: SwapIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        a, b = my_account(db, user, data.from_account_id, "crypto"), my_account(db, user, data.to_account_id, "crypto")
        can_send(prof, a)
        if a.id == b.id or a.currency == b.currency:
            bad("Choose two different assets.")
        q1 = pos_amount(data.amount, a.currency)
        q2 = quant(to_usd(q1, a.currency) * (1 - CRYPTO_SPREAD) / usd_per(b.currency), b.currency)
        m1, m2 = to_minor(q1, a.currency), to_minor(q2, b.currency)
        if m2 <= 0:
            bad("That amount is too small to swap.")
        check_pin(prof, user, data.pin)
        ref = ref_code("SW")
        post_legs(db, ref, [(a, -m1, "Crypto swap", f"to {b.currency}"), (sys_acct(db, "TRADING_POOL", a.currency), m1, "Trading pool", "")], channel="Crypto", category="Investments")
        post_legs(db, ref, [(sys_acct(db, "TRADING_POOL", b.currency), -m2, "Trading pool", ""), (b, m2, "Crypto swap", f"from {a.currency}")], channel="Crypto", category="Investments")
    audit(db, user.username, "BANK_CRYPTO_SWAP", f"{q1} {a.currency} -> {q2} {b.currency}")
    return {"message": f"Swapped {q1.normalize():f} {a.currency} for {q2.normalize():f} {b.currency}", "ref": ref}

class CryptoSendIn(BaseModel):
    from_account_id: int
    address: str
    amount: Union[str, float, int]
    note: str = ""
    pin: Optional[str] = None

@router.post("/crypto/send")
def crypto_send(data: CryptoSendIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        src = my_account(db, user, data.from_account_id, "crypto"); can_send(prof, src)
        sym, addr = src.currency, data.address.strip()
        amt = pos_amount(data.amount, sym); qm = to_minor(amt, sym)
        dst = db.query(BankAccount).filter(BankAccount.account_number == addr, BankAccount.kind == "crypto").first()
        if dst and dst.id == src.id:
            bad("You cannot send to the same wallet.")
        if dst and dst.currency != sym:
            bad(f"That address holds {dst.currency}, not {sym}.")
        mine = bool(dst and dst.user_id == user.id)
        if prof.whitelist_only and not mine and not is_trusted(db, user, "Crypto", addr):
            bad("Trusted-payee mode is on. Save this address as a beneficiary first.")
        if not mine:
            check_limits(db, user, prof, to_usd(amt, sym))
        check_pin(prof, user, data.pin)
        ref = ref_code("CS"); note = data.note.strip()[:80]
        if dst:
            recv = db.get(UserDB, dst.user_id)
            post_legs(db, ref, [(src, -qm, "Own transfer" if mine else "Crypto sent", dst.label if mine else f"{mask_name(recv)} · {addr[:10]}…"),
                                (dst, qm, "Own transfer" if mine else "Crypto received", src.label if mine else short_name(user))], channel="Crypto", description=note, category="Own transfer" if mine else "Other")
            msg = f"Sent {amt.normalize():f} {sym} instantly."
        else:
            if not valid_crypto_address(sym, addr):
                bad(f"That does not look like a valid {sym} address.")
            fee = quant(Decimal(CRYPTO_NET_FEE_USD[sym]) / usd_per(sym), sym); fm = to_minor(fee, sym)
            post_legs(db, ref, [(src, -(qm + fm), "Crypto withdrawal", f"{addr[:12]}…{addr[-6:]}"), (sys_acct(db, "PAYOUT_HOLD", sym), qm, "Payout hold", "Crypto"),
                                (sys_acct(db, "FEES", sym), fm, "Fee", "Network fee")], channel="Crypto", description=note, category="Other", status="Pending")
            req = BankRequest(user_id=user.id, kind="crypto_withdrawal", account_id=src.id, currency=sym, amount=qm, fee=fm, channel="Crypto", destination=addr, status="Pending", ref=ref, note=note, created_at=now_str())
            db.add(req); db.flush()
            if SANDBOX:
                complete_payout(db, req, "Simulated (sandbox): no on-chain transaction was broadcast")
            msg = f"Withdrawal of {amt.normalize():f} {sym} submitted (network fee {fee.normalize():f} {sym})."
    audit(db, user.username, "BANK_CRYPTO_SEND", f"{amt} {sym}")
    return {"message": msg, "ref": ref}

# ================================================================== LOANS
def loans_band(score: int) -> float:
    return 0.0 if score < 450 else 0.25 if score < 550 else 0.5 if score < 650 else 0.75 if score < 750 else 1.0

def credit_score(db, user, prof, accts):
    created = [datetime.strptime(a.created_at[:10], "%Y-%m-%d") for a in accts if a.created_at]
    age = (datetime.utcnow() - min(created)).days if created else 0
    since = (datetime.utcnow() - timedelta(days=90)).strftime("%Y-%m-%d")
    ids = {a.id for a in accts}
    inflow = sum(t.usd_value or 0 for t in db.query(BankTx).filter(BankTx.user_id == user.id).all()
                 if t.account_id in ids and t.tx_type in INCOME_TYPES and t.amount > 0 and t.created_at[:10] >= since and t.status != "Failed")
    try:
        bal = sum(float(to_usd(from_minor(a.balance, a.currency), a.currency)) for a in accts)
    except HTTPException:
        bal = 0.0
    loans = loans_of(db, user.id)
    repaid, overdue = sum(1 for l in loans if l.status == "Repaid"), any(l.status == "Overdue" for l in loans)
    f = [("Account age", min(age / 180, 1) * 60, 60), ("Regular income", min(inflow / 3 / 1000, 1) * 100, 100), ("Savings & balances", min(bal / 2000, 1) * 60, 60),
         ("Repayment history", min(repaid, 5) * 20, 100), ("Verification level", ((prof.kyc_tier or 1) - 1) * 30, 60)]
    score = 420 + round(sum(x[1] for x in f) / 380 * 430)
    if overdue:
        score = max(300, score - 150)
    out = [{"label": l, "points": round(p), "max": m} for l, p, m in f]
    if overdue:
        out.append({"label": "Overdue loan penalty", "points": -150, "max": 0})
    return int(min(score, 850)), out

def build_schedule(principal: int, annual_pct: float, n: int, start: str):
    P, r = Decimal(principal), Decimal(str(annual_pct)) / Decimal(1200)
    emi = (P * r / (1 - (1 + r) ** (-n))) if r else P / n
    emi_i, bal, rows = int(emi.quantize(Decimal(1), ROUND_HALF_UP)), principal, []
    for i in range(1, n + 1):
        interest = int((Decimal(bal) * r).quantize(Decimal(1), ROUND_HALF_UP))
        pr = bal if i == n else min(emi_i - interest, bal)
        due = (datetime.strptime(start, "%Y-%m-%d") + timedelta(days=30 * i)).strftime("%Y-%m-%d")
        rows.append({"no": i, "due": due, "principal": pr, "interest": interest, "total": pr + interest, "balance_after": bal - pr})
        bal -= pr
    return rows, emi_i

def loan_remaining(insts) -> int:
    return sum(i.principal + i.interest + i.penalty - i.paid_principal - i.paid_interest - i.paid_penalty for i in insts)

def refresh_loan(db, loan):
    if loan.status not in ("Active", "Overdue"):
        return
    insts = db.query(BankInstallment).filter(BankInstallment.loan_id == loan.id).all()
    t, late = today(), False
    for i in insts:
        unpaid = i.principal + i.interest - i.paid_principal - i.paid_interest
        if i.status != "Paid" and i.due_date < t and unpaid > 0:
            if i.status != "Overdue":
                i.status = "Overdue"
            if i.penalty == 0:
                i.penalty = int((Decimal(unpaid) * Decimal("0.05")).quantize(Decimal(1), ROUND_HALF_UP))
            late = True
    loan.status = "Overdue" if late else "Active"

def disburse(db, loan, acct, by):
    cur, p = loan.currency, LOAN_PRODUCTS[loan.product]
    fee = int((Decimal(loan.principal) * Decimal(str(p["fee_pct"])) / 100).quantize(Decimal(1), ROUND_HALF_UP))
    ref = ref_code("LN")
    post_legs(db, ref, [(sys_acct(db, "LOANS", cur), -loan.principal, "Loan book", f"Loan #{loan.id}"), (acct, loan.principal - fee, "Loan disbursement", "SavannaBank Loans"),
                        (sys_acct(db, "FEES", cur), fee, "Fee", "Loan origination fee")], channel="Loan", description=f"{p['name']} #{loan.id}", category="Loan")
    start = today()
    rows, emi = build_schedule(loan.principal, loan.rate, loan.term, start)
    for r in rows:
        db.add(BankInstallment(loan_id=loan.id, no=r["no"], due_date=r["due"], principal=r["principal"], interest=r["interest"], status="Due"))
    loan.installment, loan.fee, loan.outstanding, loan.status, loan.start_date, loan.note = emi, fee, loan.principal, "Active", start, f"Approved by {by}"

def product_state(db, user, prof, accts, score, key):
    p = LOAN_PRODUCTS[key]; factor = loans_band(score)
    limit = p["max_usd"] * factor if (prof.kyc_tier or 1) >= p["min_tier"] else 0.0
    used = sum(l.usd_value for l in loans_of(db, user.id, ("Active", "Overdue", "Pending")) if l.product == key)
    return {"key": key, **p, "limit_usd": round(limit, 2), "available_usd": round(max(limit - used, 0), 2), "eligible": limit > 0,
            "reason": "" if limit > 0 else ("Verify your account (level 2) to unlock this loan." if (prof.kyc_tier or 1) < p["min_tier"] else "Build your history — deposits and regular activity raise your limit.")}

@router.get("/loans/eligibility")
def loan_eligibility(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    prof = need_profile(db, user); refresh_rates()
    accts = db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").all()
    score, factors = credit_score(db, user, prof, accts)
    band = "Excellent" if score >= 750 else "Good" if score >= 650 else "Fair" if score >= 550 else "Building" if score >= 450 else "Starting out"
    return {"score": score, "band": band, "factors": factors, "products": [product_state(db, user, prof, accts, score, k) for k in LOAN_PRODUCTS],
            "usd_per": {c: float(usd_per(c)) for c in FIAT}}

@router.get("/loans/quote")
def loan_quote(product: str, amount: str, term: int, currency: str, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    p = LOAN_PRODUCTS.get(product)
    if not p or currency not in FIAT:
        bad("Unknown product or currency.")
    if not p["min_term"] <= term <= p["max_term"]:
        bad(f"Term must be {p['min_term']}–{p['max_term']} months.")
    amt = pos_amount(amount, currency); pm = to_minor(amt, currency)
    rows, emi = build_schedule(pm, p["rate"], term, today())
    fee = int((Decimal(pm) * Decimal(str(p["fee_pct"])) / 100).quantize(Decimal(1), ROUND_HALF_UP)); ti = sum(r["interest"] for r in rows)
    return {"installment": S(emi, currency), "fee": S(fee, currency), "net": S(pm - fee, currency), "total_interest": S(ti, currency), "total_repay": S(pm + ti, currency), "rate": p["rate"],
            "schedule": [{"no": r["no"], "due": r["due"], "principal": S(r["principal"], currency), "interest": S(r["interest"], currency), "total": S(r["total"], currency), "balance": S(r["balance_after"], currency)} for r in rows]}

class LoanIn(BaseModel):
    product: str
    amount: Union[str, float, int]
    term_months: int
    account_id: int
    purpose: str = ""
    pin: Optional[str] = None

def loan_out(db, l, detail=False):
    insts = sorted(db.query(BankInstallment).filter(BankInstallment.loan_id == l.id).all(), key=lambda i: i.no)
    nxt = next((i for i in insts if i.status != "Paid"), None)
    out = {"id": l.id, "product": l.product, "product_name": LOAN_PRODUCTS[l.product]["name"], "currency": l.currency, "principal": S(l.principal, l.currency), "rate": l.rate, "term": l.term,
           "installment": S(l.installment, l.currency), "fee": S(l.fee, l.currency), "outstanding": S(l.outstanding, l.currency), "status": l.status, "purpose": l.purpose, "score": l.score,
           "start_date": l.start_date, "note": l.note, "created_at": l.created_at, "remaining_total": S(loan_remaining(insts), l.currency),
           "next_due": nxt.due_date if nxt else None, "next_amount": S(nxt.principal + nxt.interest + nxt.penalty - nxt.paid_principal - nxt.paid_interest - nxt.paid_penalty, l.currency) if nxt else None,
           "paid_pct": round((1 - (l.outstanding / l.principal)) * 100, 1) if l.principal and l.status in ("Active", "Overdue", "Repaid") else 0}
    if detail:
        out["installments"] = [{"no": i.no, "due": i.due_date, "principal": S(i.principal, l.currency), "interest": S(i.interest, l.currency), "penalty": S(i.penalty, l.currency),
                                "paid": S(i.paid_principal + i.paid_interest + i.paid_penalty, l.currency), "status": i.status} for i in insts]
    return out

@router.post("/loans")
def loan_apply(data: LoanIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); refresh_rates()
        p = LOAN_PRODUCTS.get(data.product)
        if not p:
            bad("Choose a loan product.")
        acct = my_account(db, user, data.account_id, "fiat")
        if prof.status == "Frozen":
            bad("Your banking is frozen. Unfreeze it in Security first.", 403)
        amt = pos_amount(data.amount, acct.currency); usd = float(to_usd(amt, acct.currency))
        if not p["min_usd"] <= usd <= p["max_usd"]:
            bad(f"{p['name']} amounts are between ${p['min_usd']:,} and ${p['max_usd']:,} (about {float(Decimal(p['min_usd']) / usd_per(acct.currency)):,.0f}–{float(Decimal(p['max_usd']) / usd_per(acct.currency)):,.0f} {acct.currency}).")
        if not p["min_term"] <= data.term_months <= p["max_term"]:
            bad(f"Choose a term of {p['min_term']}–{p['max_term']} months.")
        if (prof.kyc_tier or 1) < p["min_tier"]:
            bad("This loan needs a Verified account (level 2). Request an upgrade in Security.")
        check_pin(prof, user, data.pin)
        accts = db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").all()
        score, _ = credit_score(db, user, prof, accts)
        if db.query(BankLoan).filter(BankLoan.user_id == user.id, BankLoan.status == "Pending").count() >= 2:
            bad("You already have loan applications awaiting review.")
        for l in loans_of(db, user.id, ("Active", "Overdue")):
            refresh_loan(db, l)
        st = product_state(db, user, prof, accts, score, data.product)
        if any(l.status == "Overdue" for l in loans_of(db, user.id)):
            bad("Clear your overdue installments before applying for a new loan.")
        loan = BankLoan(user_id=user.id, product=data.product, currency=acct.currency, principal=to_minor(amt, acct.currency), rate=p["rate"], term=data.term_months, status="Pending",
                        account_id=acct.id, purpose=data.purpose.strip()[:120], score=score, usd_value=usd, created_at=now_str(), outstanding=0)
        db.add(loan); db.flush()
        auto = LOAN_AUTO and st["eligible"] and usd <= st["available_usd"]
        if auto:
            disburse(db, loan, acct, "SavannaBank auto-decision")
        elif not st["eligible"]:
            loan.status, loan.note = "Rejected", st["reason"] or "Not eligible at this time."
        else:
            loan.note = "Awaiting manual review"
    audit(db, user.username, "BANK_LOAN", f"{data.product} {amt} {acct.currency} -> {loan.status}")
    msg = {"Active": "Approved! The money is in your account.", "Pending": "Application received. Our credit team will review it shortly.", "Rejected": loan.note}[loan.status]
    return {"message": msg, "loan": loan_out(db, loan)}

@router.get("/loans")
def loans_list(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    ls = loans_of(db, user.id)
    for l in ls:
        refresh_loan(db, l)
    db.commit()
    return [loan_out(db, l) for l in sorted(ls, key=lambda l: -l.id)]

@router.get("/loans/{lid}")
def loan_get(lid: int, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    l = db.get(BankLoan, lid)
    if not l or l.user_id != user.id:
        bad("Loan not found.", 404)
    refresh_loan(db, l); db.commit()
    return loan_out(db, l, True)

class RepayIn(BaseModel):
    account_id: int
    amount: Union[str, float, int]
    pin: Optional[str] = None

@router.post("/loans/{lid}/repay")
def loan_repay(lid: int, data: RepayIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user)
        l = db.get(BankLoan, lid)
        if not l or l.user_id != user.id or l.status not in ("Active", "Overdue"):
            bad("This loan has nothing to repay.", 404)
        acct = my_account(db, user, data.account_id, "fiat"); can_send(prof, acct)
        if acct.currency != l.currency:
            bad(f"Pay from a {l.currency} account.")
        refresh_loan(db, l)
        amt = pos_amount(data.amount, l.currency); minor = to_minor(amt, l.currency)
        insts = sorted(db.query(BankInstallment).filter(BankInstallment.loan_id == l.id).all(), key=lambda i: i.no)
        if minor > loan_remaining(insts):
            bad(f"You only owe {S(loan_remaining(insts), l.currency)} {l.currency}.")
        check_pin(prof, user, data.pin)
        left, pr_t, in_t, pen_t = minor, 0, 0, 0
        for i in insts:
            if left <= 0 or i.status == "Paid":
                continue
            x = min(left, i.penalty - i.paid_penalty); i.paid_penalty += x; left -= x; pen_t += x
            x = min(left, i.interest - i.paid_interest); i.paid_interest += x; left -= x; in_t += x
            x = min(left, i.principal - i.paid_principal); i.paid_principal += x; left -= x; pr_t += x
            full = i.paid_principal >= i.principal and i.paid_interest >= i.interest and i.paid_penalty >= i.penalty
            i.status = "Paid" if full else ("Overdue" if i.status == "Overdue" else "Partial")
        ref = ref_code("LR")
        post_legs(db, ref, [(acct, -minor, "Loan repayment", f"{LOAN_PRODUCTS[l.product]['name']} #{l.id}"), (sys_acct(db, "LOANS", l.currency), pr_t, "Loan book", f"Loan #{l.id}"),
                            (sys_acct(db, "INTEREST_INCOME", l.currency), in_t + pen_t, "Interest income", f"Loan #{l.id}")], channel="Loan", description=f"Repayment on loan #{l.id}", category="Loan repayments")
        l.outstanding -= pr_t
        if all(i.status == "Paid" for i in insts):
            l.status, l.outstanding = "Repaid", 0
        else:
            refresh_loan(db, l)
    audit(db, user.username, "BANK_LOAN_REPAY", f"#{lid} {S(minor, l.currency)} {l.currency}")
    return {"message": "Loan fully repaid — congratulations!" if l.status == "Repaid" else f"Payment of {S(minor, l.currency)} {l.currency} received.", "loan": loan_out(db, l)}

# ================================================================== INSIGHTS & BUDGETS
def compute_insights(txs, accts, price, hpu, now, days, budgets, debt_usd):
    """Pure function (easy to test). txs: dicts {at, account_id, currency, amount(float native, signed), usd(float abs), type, category, status, cp}.
    accts: {id, currency, balance(float native)}.  price: {cur: usd per unit}.  hpu: home units per USD."""
    cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    cur_month = now.strftime("%Y-%m")
    inc = spend = 0.0
    cats, month_cats = defaultdict(float), defaultdict(float)
    monthly = defaultdict(lambda: {"income": 0.0, "spend": 0.0})
    spends = []
    for t in txs:
        if t["status"] == "Failed":
            continue
        d, mo = t["at"][:10], t["at"][:7]
        if t["type"] in INCOME_TYPES and t["amount"] > 0:
            monthly[mo]["income"] += t["usd"]
            inc += t["usd"] if d >= cutoff else 0
        elif t["type"] in SPEND_TYPES and t["amount"] < 0:
            monthly[mo]["spend"] += t["usd"]
            if d >= cutoff:
                spend += t["usd"]; cats[t["category"] or "Other"] += t["usd"]; spends.append(t)
            if mo == cur_month:
                month_cats[t["category"] or "Other"] += t["usd"]
    months = []
    for k in range(5, -1, -1):
        y, m = now.year, now.month - k
        while m <= 0:
            m += 12; y -= 1
        months.append(f"{y}-{m:02d}")
    cashflow = [{"month": m, "income": round(monthly[m]["income"] * hpu, 2), "spend": round(monthly[m]["spend"] * hpu, 2)} for m in months]
    # net worth history: roll today's balances backwards through the ledger
    by_acct = defaultdict(list)
    for t in txs:
        by_acct[t["account_id"]].append((t["at"][:10], t["amount"]))
    series = []
    for k in range(29, -1, -1):
        d = (now - timedelta(days=k)).strftime("%Y-%m-%d")
        total = 0.0
        for a in accts:
            bal = a["balance"] - sum(x for dt, x in by_acct.get(a["id"], []) if dt > d)
            total += bal * price.get(a["currency"], 0)
        series.append([d, round(total * hpu, 2)])
    top = sorted(cats.items(), key=lambda kv: -kv[1])
    total_spend = sum(cats.values()) or 1
    cat_list = [{"category": c, "amount": round(v * hpu, 2), "pct": round(v / total_spend * 100, 1)} for c, v in top]
    bl = [{"category": c, "limit": round(lim, 2), "spent": round(month_cats.get(c, 0) * hpu, 2), "pct": round(month_cats.get(c, 0) * hpu / lim * 100, 1) if lim else 0} for c, lim in budgets.items()]
    assets = sum(a["balance"] * price.get(a["currency"], 0) for a in accts)
    crypto_usd = sum(a["balance"] * price.get(a["currency"], 0) for a in accts if a["currency"] in CRYPTO)
    amounts = sorted(t["usd"] for t in spends)
    median = amounts[len(amounts) // 2] if amounts else 0
    unusual = sorted([t for t in spends if t["usd"] > max(median * 3, 25)], key=lambda t: -t["usd"])[:3]
    rate = ((inc - spend) / inc) if inc > 0 else None
    tips = []
    if not txs:
        tips.append({"level": "info", "text": "Add money to your account to start seeing personalised insights."})
    if rate is not None:
        if rate < 0:
            tips.append({"level": "warn", "text": f"You spent more than you earned in the last {days} days. Review your biggest categories."})
        elif rate < 0.1:
            tips.append({"level": "warn", "text": f"You're saving {rate * 100:.0f}% of your income. Aim for at least 10–20% — try a savings goal."})
        else:
            tips.append({"level": "good", "text": f"Great job — you're saving {rate * 100:.0f}% of your income."})
    if cat_list and cat_list[0]["pct"] > 40 and len(cat_list) > 1:
        tips.append({"level": "info", "text": f"{cat_list[0]['category']} is {cat_list[0]['pct']:.0f}% of your spending. Is that where you want your money to go?"})
    for b in bl:
        if b["pct"] >= 100:
            tips.append({"level": "warn", "text": f"You've gone over your {b['category']} budget this month."})
        elif b["pct"] >= 80:
            tips.append({"level": "info", "text": f"You've used {b['pct']:.0f}% of your {b['category']} budget."})
    if assets > 0 and crypto_usd / assets > 0.4:
        tips.append({"level": "info", "text": f"Crypto is {crypto_usd / assets * 100:.0f}% of your holdings. Consider diversifying — crypto prices can swing sharply."})
    if debt_usd > 0 and assets > 0 and debt_usd / assets > 0.5:
        tips.append({"level": "warn", "text": "Your loans are more than half the size of your savings. Prioritise repayments."})
    for t in unusual:
        tips.append({"level": "info", "text": f"Large payment: {t['cp'] or t['type']} — {t['usd'] * hpu:,.0f} (about {t['usd'] / max(median, 0.01):.0f}× your usual payment)."})
    return {"days": days, "income": round(inc * hpu, 2), "spend": round(spend * hpu, 2), "savings_rate": None if rate is None else round(rate * 100, 1), "categories": cat_list, "cashflow": cashflow,
            "networth": series, "budgets": bl, "tips": tips, "crypto_pct": round(crypto_usd / assets * 100, 1) if assets > 0 else 0, "assets": round(assets * hpu, 2), "debt": round(debt_usd * hpu, 2)}

@router.get("/insights")
def insights(days: int = 30, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    prof = need_profile(db, user); refresh_rates()
    days = 7 if days < 7 else min(days, 365)
    accts = db.query(BankAccount).filter(BankAccount.user_id == user.id, BankAccount.status != "Closed").all()
    ids = {a.id for a in accts}
    since = (datetime.utcnow() - timedelta(days=200)).strftime("%Y-%m-%d")
    txs = [{"at": t.created_at, "account_id": t.account_id, "currency": t.currency, "amount": float(from_minor(t.amount, t.currency)), "usd": t.usd_value or 0, "type": t.tx_type,
            "category": t.category, "status": t.status, "cp": t.counterparty}
           for t in db.query(BankTx).filter(BankTx.user_id == user.id).all() if t.account_id in ids and t.created_at[:10] >= since]
    price = {c: float(usd_per(c)) for c in list(FIAT) + list(CRYPTO) if (c in FIAT or c in RATES["crypto"])}
    hpu = home_of(1, prof.home_currency)
    budgets = {b.category: float(from_minor(b.limit, prof.home_currency)) for b in db.query(BankBudget).filter(BankBudget.user_id == user.id).all()}
    out = compute_insights(txs, [{"id": a.id, "currency": a.currency, "balance": float(from_minor(a.balance, a.currency))} for a in accts], price, hpu, datetime.utcnow(), days, budgets,
                           debt_usd_of(loans_of(db, user.id)))
    out["home_currency"] = prof.home_currency
    return out

class BudgetIn(BaseModel):
    budgets: dict

@router.put("/budgets")
def budgets_set(data: BudgetIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user)
        for b in db.query(BankBudget).filter(BankBudget.user_id == user.id).all():
            db.delete(b)
        for cat, v in data.budgets.items():
            if cat in CATEGORIES and v not in (None, "", 0, "0"):
                db.add(BankBudget(user_id=user.id, category=cat, limit=to_minor(pos_amount(v, prof.home_currency), prof.home_currency)))
    return {"message": "Budgets saved"}

# ================================================================== MARKETS
@router.get("/markets")
def markets(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    prof = need_profile(db, user); refresh_rates()
    fx = [{"currency": c, "name": FIAT[c], "per_usd": RATES["fx"].get(c, 1.0 if c == "USD" else None), "per_home": float(usd_per(prof.home_currency) / usd_per(c)) if c in RATES["fx"] or c == "USD" else None} for c in FIAT]
    cr = [{"symbol": s, "name": CRYPTO[s][1], "usd": RATES["crypto"][s]["usd"], "change_24h": round(RATES["crypto"][s]["chg"], 2), "buy": float(usd_per(s) * (1 + CRYPTO_SPREAD)), "sell": float(usd_per(s) * (1 - CRYPTO_SPREAD)),
           "home": float(usd_per(s) / usd_per(prof.home_currency))} for s in CRYPTO if s in RATES["crypto"]]
    return {"fx": fx, "crypto": cr, "home_currency": prof.home_currency, "fx_spread": float(FX_SPREAD * 100), "crypto_spread": float(CRYPTO_SPREAD * 100), "stale": RATES["stale"], "updated": datetime.utcfromtimestamp(RATES["ts"]).strftime("%Y-%m-%d %H:%M:%S") + " UTC"}

# ================================================================== SECURITY
class PinChange(BaseModel):
    old_pin: str
    new_pin: str

class SecuritySettings(BaseModel):
    pin: str
    anti_phish: Optional[str] = None
    daily_limit_usd: Optional[float] = None
    per_tx_limit_usd: Optional[float] = None
    whitelist_only: Optional[bool] = None
    home_currency: Optional[str] = None

@router.post("/security/pin")
def pin_change(data: PinChange, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user)
        check_pin(prof, user, data.old_pin)
        if not re.fullmatch(r"\d{4,6}", data.new_pin or ""):
            bad("Your new PIN must be 4 to 6 digits.")
        prof.pin_hash = get_password_hash(data.new_pin)
    audit(db, user.username, "BANK_PIN_CHANGED", "")
    return {"message": "PIN updated"}

@router.put("/security/settings")
def security_settings(data: SecuritySettings, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); check_pin(prof, user, data.pin)
        tier = TIERS[prof.kyc_tier or 1]
        if data.anti_phish is not None:
            prof.anti_phish = data.anti_phish.strip()[:24]
        if data.daily_limit_usd is not None:
            prof.daily_limit_usd = None if data.daily_limit_usd <= 0 else max(10.0, min(float(data.daily_limit_usd), tier["daily_usd"]))
        if data.per_tx_limit_usd is not None:
            prof.per_tx_limit_usd = None if data.per_tx_limit_usd <= 0 else max(10.0, min(float(data.per_tx_limit_usd), tier["per_tx_usd"]))
        if data.whitelist_only is not None:
            prof.whitelist_only = bool(data.whitelist_only)
        if data.home_currency:
            if data.home_currency not in FIAT:
                bad("Unsupported currency.")
            prof.home_currency = data.home_currency
    audit(db, user.username, "BANK_SECURITY_UPDATE", "")
    return profile_out(user, prof)

@router.post("/security/freeze")
def freeze_all(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        need_profile(db, user).status = "Frozen"
    audit(db, user.username, "BANK_FREEZE", "all banking frozen by customer")
    return {"message": "All outgoing banking is frozen."}

class PinOnly(BaseModel):
    pin: str

@router.post("/security/unfreeze")
def unfreeze_all(data: PinOnly, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user); check_pin(prof, user, data.pin)
        prof.status = "Active"
    audit(db, user.username, "BANK_UNFREEZE", "")
    return {"message": "Banking is active again."}

@router.get("/security/activity")
def security_activity(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    rows = [a for a in db.query(AuditDB).filter(AuditDB.actor == user.username).order_by(AuditDB.id.desc()).limit(300).all() if a.action.startswith("BANK_") or a.action.startswith("LOGIN")]
    return [{"time": a.created_at, "action": a.action, "detail": a.detail} for a in rows[:40]]

class KycIn(BaseModel):
    tier: int
    note: str = ""

@router.post("/kyc")
def kyc_request(data: KycIn, user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    with ledger(db):
        prof = need_profile(db, user)
        if data.tier not in (2, 3) or data.tier <= (prof.kyc_tier or 1):
            bad("Choose a higher verification level.")
        if db.query(BankRequest).filter(BankRequest.user_id == user.id, BankRequest.kind == "kyc", BankRequest.status == "Pending").first():
            bad("You already have an upgrade request awaiting review.")
        db.add(BankRequest(user_id=user.id, kind="kyc", destination=str(data.tier), status="Pending", note=data.note.strip()[:200], ref=ref_code("KY"), created_at=now_str()))
    return {"message": "Upgrade request sent. We will review your details and contact you."}

@router.get("/requests")
def my_requests(user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    need_profile(db, user)
    rows = sorted(db.query(BankRequest).filter(BankRequest.user_id == user.id).all(), key=lambda r: -r.id)[:30]
    return [{"id": r.id, "kind": r.kind, "currency": r.currency, "amount": S(r.amount, r.currency) if r.currency else "", "channel": r.channel, "destination": r.destination, "status": r.status,
             "note": r.note, "admin_note": r.admin_note, "created_at": r.created_at} for r in rows]

# ================================================================== BACK OFFICE (admins only)
def reconcile(db):
    by_acct, per_cur, mism = defaultdict(int), defaultdict(int), []
    for t in db.query(BankTx).all():
        by_acct[t.account_id] += t.amount
    for a in db.query(BankAccount).all():
        per_cur[a.currency] += a.balance
        if by_acct.get(a.id, 0) != a.balance:
            mism.append(a.account_number)
    return {"ok": not mism and all(v == 0 for v in per_cur.values()), "per_currency": {c: S(v, c) for c, v in per_cur.items()}, "mismatched_accounts": mism}

@router.get("/admin/summary")
def admin_summary(admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    refresh_rates()
    accts = db.query(BankAccount).all()
    cust = defaultdict(int); fees = {}
    for a in accts:
        if a.kind in ("fiat", "crypto"):
            cust[a.currency] += a.balance
        if a.user_id == 0 and a.wallet_type == "FEES":
            fees[a.currency] = S(a.balance, a.currency)
    loans = db.query(BankLoan).all()
    for l in loans:
        refresh_loan(db, l)
    db.commit()
    live = [l for l in loans if l.status in ("Active", "Overdue")]
    out_usd = sum(float(from_minor(l.outstanding, l.currency) * usd_per(l.currency)) for l in live)
    od_usd = sum(float(from_minor(l.outstanding, l.currency) * usd_per(l.currency)) for l in live if l.status == "Overdue")
    pend = defaultdict(int)
    for r in db.query(BankRequest).filter(BankRequest.status == "Pending").all():
        pend[r.kind] += 1
    deposits_usd = 0.0
    for c, v in cust.items():
        try:
            deposits_usd += float(from_minor(v, c) * usd_per(c))
        except HTTPException:
            pass
    return {"customers": db.query(BankProfile).count(), "accounts": len([a for a in accts if a.kind != "system"]), "deposits_by_currency": {c: S(v, c) for c, v in sorted(cust.items())},
            "deposits_usd": round(deposits_usd, 2), "loan_book_usd": round(out_usd, 2), "active_loans": len(live), "overdue_loans": len([l for l in live if l.status == "Overdue"]),
            "par_pct": round(od_usd / out_usd * 100, 2) if out_usd else 0, "fees_by_currency": fees, "pending": dict(pend), "pending_loans": len([l for l in loans if l.status == "Pending"]),
            "reconciliation": reconcile(db), "sandbox": SANDBOX}

@router.get("/admin/requests")
def admin_requests(status: str = "Pending", kind: str = "", admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    out = []
    for r in sorted(db.query(BankRequest).all(), key=lambda r: -r.id):
        if (status and r.status != status) or (kind and r.kind != kind):
            continue
        u = db.get(UserDB, r.user_id)
        out.append({"id": r.id, "kind": r.kind, "user": u.email if u else "?", "currency": r.currency, "amount": S(r.amount, r.currency) if r.currency else "", "fee": S(r.fee, r.currency) if r.currency else "",
                    "channel": r.channel, "destination": r.destination, "status": r.status, "note": r.note, "admin_note": r.admin_note, "created_at": r.created_at})
    return out[:300]

class DecisionIn(BaseModel):
    note: str = ""

@router.post("/admin/requests/{rid}/{action}")
def admin_request_action(rid: int, action: str, data: DecisionIn, admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    with ledger(db):
        r = db.get(BankRequest, rid)
        if not r or r.status != "Pending":
            bad("Request not found or already processed.", 404)
        note = data.note.strip()[:200]
        if r.kind == "deposit" and action in ("approve", "reject"):
            if action == "approve":
                a = db.get(BankAccount, r.account_id)
                post_legs(db, r.ref, [(sys_acct(db, "SETTLEMENT", r.currency), -r.amount, "Settlement", r.channel), (a, r.amount, "Deposit", r.channel)], channel=r.channel, description=r.note or "Deposit", category="Income")
                r.status, r.admin_note = "Completed", note or "Payment confirmed"
            else:
                r.status, r.admin_note = "Rejected", note or "Not confirmed"
        elif r.kind in ("payout", "crypto_withdrawal") and action in ("complete", "fail"):
            complete_payout(db, r, note or "Paid out") if action == "complete" else fail_payout(db, r, note or "Could not be processed — refunded")
        elif r.kind == "kyc" and action in ("approve", "reject"):
            if action == "approve":
                p = db.query(BankProfile).filter(BankProfile.user_id == r.user_id).first()
                p.kyc_tier = max(p.kyc_tier or 1, int(r.destination))
                r.status, r.admin_note = "Completed", note or f"Upgraded to level {r.destination}"
            else:
                r.status, r.admin_note = "Rejected", note or "Documents not accepted"
        else:
            bad("That action does not apply to this request.")
        r.processed_at = now_str()
    audit(db, admin.username, "BANK_ADMIN_REQUEST", f"#{rid} {r.kind} {action}")
    return {"message": f"Request {r.status.lower()}."}

@router.get("/admin/loans")
def admin_loans(status: str = "", admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    out = []
    for l in sorted(db.query(BankLoan).all(), key=lambda l: -l.id):
        if status and l.status != status:
            continue
        refresh_loan(db, l)
        u = db.get(UserDB, l.user_id)
        o = loan_out(db, l); o["user"] = u.email if u else "?"; out.append(o)
    db.commit()
    return out[:300]

@router.post("/admin/loans/{lid}/{action}")
def admin_loan_action(lid: int, action: str, data: DecisionIn, admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    with ledger(db):
        refresh_rates()
        l = db.get(BankLoan, lid)
        if not l or l.status != "Pending":
            bad("Loan not found or already decided.", 404)
        if action == "approve":
            acct = db.get(BankAccount, l.account_id)
            if not acct or acct.status == "Closed":
                bad("The customer's disbursement account is closed.")
            disburse(db, l, acct, admin.username)
        elif action == "reject":
            l.status, l.note = "Rejected", data.note.strip()[:200] or "Declined after review"
        else:
            bad("Unknown action.")
    audit(db, admin.username, "BANK_ADMIN_LOAN", f"#{lid} {action}")
    return {"message": f"Loan {l.status.lower()}."}

@router.get("/admin/customers")
def admin_customers(admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    refresh_rates(); out = []
    for p in sorted(db.query(BankProfile).all(), key=lambda p: -p.id):
        u = db.get(UserDB, p.user_id)
        accts = db.query(BankAccount).filter(BankAccount.user_id == p.user_id, BankAccount.status != "Closed").all()
        out.append({"user_id": p.user_id, "email": u.email if u else "?", "name": f"{u.first_name} {u.last_name}" if u else "?", "kyc_tier": p.kyc_tier, "status": p.status,
                    "accounts": len(accts), "usd": round(sum(acct_out(a)["usd"] for a in accts), 2), "since": (p.created_at or "")[:10]})
    return out

class CustomerPatch(BaseModel):
    kyc_tier: Optional[int] = None
    status: Optional[str] = None

@router.patch("/admin/customers/{uid}")
def admin_customer_update(uid: int, data: CustomerPatch, admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    with ledger(db):
        p = db.query(BankProfile).filter(BankProfile.user_id == uid).first()
        if not p:
            bad("Customer not found.", 404)
        if data.kyc_tier is not None:
            if data.kyc_tier not in TIERS:
                bad("Invalid level.")
            p.kyc_tier = data.kyc_tier
        if data.status is not None:
            if data.status not in ("Active", "Frozen"):
                bad("Invalid status.")
            p.status = data.status
    audit(db, admin.username, "BANK_ADMIN_CUSTOMER", f"#{uid} {data.dict(exclude_none=True)}")
    return {"message": "Updated"}

@router.get("/admin/ledger")
def admin_ledger(limit: int = 150, admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    rows = sorted(db.query(BankTx).all(), key=lambda t: -t.id)[:min(limit, 500)]
    accts = {a.id: a for a in db.query(BankAccount).all()}
    return [{**tx_out(t), "account_number": accts[t.account_id].account_number if t.account_id in accts else "?"} for t in rows]

class TellerIn(BaseModel):
    account_number: str
    amount: Union[str, float, int]
    note: str = ""

@router.post("/admin/teller-deposit")
def admin_teller_deposit(data: TellerIn, admin: UserDB = Depends(require_admin), db=Depends(get_db)):
    with ledger(db):
        a = db.query(BankAccount).filter(BankAccount.account_number == data.account_number.strip().upper(), BankAccount.kind == "fiat").first()
        if not a or a.user_id == 0:
            bad("Account not found.", 404)
        m = to_minor(pos_amount(data.amount, a.currency), a.currency)
        post_legs(db, ref_code("TL"), [(sys_acct(db, "SETTLEMENT", a.currency), -m, "Settlement", "Teller"), (a, m, "Deposit", "Teller")], channel="Teller", description=data.note.strip()[:80] or "Teller deposit", category="Income")
    audit(db, admin.username, "BANK_TELLER_DEPOSIT", f"{data.account_number} {S(m, a.currency)} {a.currency}")
    return {"message": f"Credited {S(m, a.currency)} {a.currency}."}
