from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Dict, List


def to_money(value: str | int | float | Decimal) -> Decimal:
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, AttributeError) as exc:
        raise ValueError("Invalid monetary amount") from exc
    if not dec.is_finite():
        raise ValueError("Monetary amount must be finite")
    return dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class LedgerEntry:
    idempotency_key: str
    account_id: str
    entry_type: str  # "debit" | "credit"
    amount: Decimal
    reference: str


class LedgerEngine:
    """In-memory idempotency & balance check scaffold until SQLAlchemy/Supabase queries are bound."""

    def __init__(self) -> None:
        self._seen_keys: Dict[str, List[LedgerEntry]] = {}
        self._balances: Dict[str, Decimal] = {}

    def post_double_entry(
        self,
        idempotency_key: str,
        debit_account: str,
        credit_account: str,
        amount: str | int | float | Decimal,
        reference: str,
    ) -> dict:
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        if debit_account == credit_account:
            raise ValueError("debit_account and credit_account must differ")

        money = to_money(amount)
        if money <= Decimal("0.00"):
            raise ValueError("amount must be greater than 0.00")

        if key in self._seen_keys:
            return {"idempotent_replay": True, "idempotency_key": key, "status": "already_posted"}

        current_debit = self._balances.get(debit_account, Decimal("0.00"))
        if current_debit < money:
            raise ValueError("Insufficient balance for debit account")

        self._balances[debit_account] = current_debit - money
        self._balances[credit_account] = self._balances.get(credit_account, Decimal("0.00")) + money
        self._seen_keys[key] = [
            LedgerEntry(key, debit_account, "debit", money, reference),
            LedgerEntry(key, credit_account, "credit", money, reference),
        ]
        return {
            "idempotent_replay": False,
            "idempotency_key": key,
            "amount": str(money),
            "status": "posted",
        }

    def balance_of(self, account_id: str) -> str:
        return str(self._balances.get(account_id, Decimal("0.00")))
