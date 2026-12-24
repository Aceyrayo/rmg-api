from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

LoanStatus = Literal["active", "repaid", "overdue", "payment_failed"]


@dataclass
class MicroLoanSnapshot:
    loan_id: str
    principal: Decimal
    balance_due: Decimal
    days_past_due: int
    status: LoanStatus


def classify_loan_status(balance_due: Decimal, days_past_due: int) -> LoanStatus:
    if balance_due <= Decimal("0.00"):
        return "repaid"
    if days_past_due > 0:
        return "overdue"
    return "active"
