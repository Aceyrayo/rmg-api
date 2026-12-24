"""Centralized, additive analytics and export endpoints for existing RMG products."""
import csv
import io
import json
import os
import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from statistics import mean, median
from typing import Any, Dict, List, Optional
from urllib.parse import quote
from xml.sax.saxutils import escape

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from fastapi.security import OAuth2PasswordBearer
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from bank_api import (
    BankAccount,
    BankInstallment,
    BankLoan,
    BankTx,
    from_minor,
    my_account,
    need_profile,
)
from bizmanager_api import (
    BizCustomer,
    BizExpense,
    BizPayment,
    BizProduct,
    BizSale,
    BizStock,
    REPORT_TITLES,
    access as biz_access,
    build_detail,
)
from games_api import (
    CreatedGameProjectDB,
    GameScoreDB,
    GamingProfileDB,
    UserGameDB,
)
from main import UserDB, get_current_user, get_db

router = APIRouter(prefix="/api/reports", tags=["reports"])
_optional_bearer = OAuth2PasswordBearer(tokenUrl="/api/login", auto_error=False)
_GROUPS = {"day", "week", "month", "quarter"}
_MODULES = {"bizmanager", "savannah", "games", "klyntar"}
_DEFAULT_FORMATS = {"bizmanager": "xlsx", "savannah": "xlsx", "games": "csv", "klyntar": "json"}


def _report_user(
    request: Request, token: Optional[str] = Depends(_optional_bearer)
) -> Optional[UserDB]:
    if not token:
        return None
    try:
        return get_current_user(request, token)
    except DBAPIError as error:
        if _is_missing_schema_error(error):
            raise HTTPException(status_code=503, detail="Authentication schema is unavailable; report access cannot be verified.")
        raise


def _require_user(user: Optional[UserDB]) -> UserDB:
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def _dates(start: str, end: str) -> tuple:
    today = date.today()
    end_date = _parse_date(end, "end") if end else today
    start_date = _parse_date(start, "start") if start else end_date.replace(day=1)
    if start_date > end_date:
        raise HTTPException(status_code=400, detail="Start date must not be after end date")
    if (end_date - start_date).days > 731:
        raise HTTPException(status_code=400, detail="Date range must not exceed two years")
    return start_date.isoformat(), end_date.isoformat()


def _parse_date(value: str, label: str) -> date:
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"{label.capitalize()} must use YYYY-MM-DD")


def _group_key(value: Any, group_by: str) -> str:
    normalized = _normalized_date(value)
    if normalized is None:
        return "unknown"
    dt = date.fromisoformat(normalized)
    if group_by == "day":
        return dt.isoformat()
    if group_by == "week":
        return (dt - timedelta(days=dt.weekday())).isoformat()
    if group_by == "quarter":
        return f"{dt.year}-Q{((dt.month - 1) // 3) + 1}"
    return dt.strftime("%Y-%m")


def _validate_group(group_by: str) -> str:
    if group_by not in _GROUPS:
        raise HTTPException(status_code=400, detail="group_by must be day, week, month, or quarter")
    return group_by


def _safe_json_list(value: Optional[str]) -> List[dict]:
    try:
        result = json.loads(value or "[]")
    except (TypeError, ValueError):
        return []
    return result if isinstance(result, list) else []


def _number(value: Any) -> float:
    try:
        result = float(value or 0)
        return result if result == result and abs(result) != float("inf") else 0.0
    except (TypeError, ValueError):
        return 0.0


def _normalized_date(value: Any) -> Optional[str]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        return value.isoformat()
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                return date.fromisoformat(text[:10]).isoformat()
            except ValueError:
                return None
    else:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.date().isoformat()


def _normalized_timestamp(value: Any) -> Optional[str]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        return datetime.combine(value, datetime.min.time(), timezone.utc).isoformat()
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            normalized = _normalized_date(text)
            return f"{normalized}T00:00:00+00:00" if normalized else None
    else:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.replace(tzinfo=timezone.utc).isoformat()


def _dedupe_rows(rows: List[Any], key_for: Any) -> tuple:
    unique, duplicates, seen = [], [], set()
    for row in rows:
        key = key_for(row)
        if key is None or key == "":
            key = ("row", getattr(row, "id", id(row)))
        if key in seen:
            duplicates.append(row)
        else:
            seen.add(key)
            unique.append(row)
    return unique, duplicates


def _field_value(row: Any, field: str) -> Any:
    return row.get(field) if isinstance(row, dict) else getattr(row, field, None)


def _outlier_count(values: List[Any]) -> int:
    numbers = [_number(value) for value in values if value is not None]
    if len(numbers) < 4:
        return 0
    center = median(numbers)
    deviations = [abs(value - center) for value in numbers]
    spread = median(deviations)
    return sum(1 for value in numbers if spread and abs(value - center) > 6 * spread)


def _eda_summary(values: List[Any], series: Optional[List[dict]] = None, series_key: str = "") -> dict:
    numbers = [_number(value) for value in values if value is not None]
    output = {
        "count": len(numbers),
        "total": _money(sum(numbers)),
        "mean": _money(mean(numbers)) if numbers else 0,
        "median": _money(median(numbers)) if numbers else 0,
        "min": _money(min(numbers)) if numbers else 0,
        "max": _money(max(numbers)) if numbers else 0,
    }
    if series and series_key and len(series) >= 2:
        previous, current = _number(series[-2].get(series_key)), _number(series[-1].get(series_key))
        output["period_delta"] = _money(current - previous)
        output["period_delta_pct"] = _money((current - previous) / abs(previous) * 100) if previous else None
    else:
        output["period_delta"] = 0
        output["period_delta_pct"] = None
    return output


def _data_quality(
    raw_sources: Dict[str, List[Any]],
    clean_sources: Dict[str, List[Any]],
    required_fields: Dict[str, tuple],
    date_values: List[Any],
    start: str,
    end: str,
    group_by: str,
    warnings: Optional[List[str]] = None,
    duplicate_rows: int = 0,
    outlier_counts: Optional[Dict[str, int]] = None,
) -> dict:
    raw_counts = {name: len(rows) for name, rows in raw_sources.items()}
    clean_counts = {name: len(rows) for name, rows in clean_sources.items()}
    missing = {}
    for source, fields in required_fields.items():
        for field in fields:
            missing[f"{source}.{field}"] = sum(
                1 for row in raw_sources.get(source, [])
                if _field_value(row, field) is None or _field_value(row, field) == ""
            )
    observed = {
        _group_key(normalized, group_by)
        for value in date_values
        if (normalized := _normalized_date(value))
    }
    expected = _period_keys(start, end, group_by)
    coverage_gaps = [period for period in expected if period not in observed]
    synced_values = [
        timestamp
        for rows in raw_sources.values()
        for row in rows
        if (timestamp := _normalized_timestamp(
            _field_value(row, "created_at") or _field_value(row, "date") or _field_value(row, "updated_at")
        ))
    ]
    quality_warnings = list(warnings or [])
    if duplicate_rows:
        quality_warnings.append(f"{duplicate_rows} duplicate keyed record(s) were excluded from aggregates.")
    if any(missing.values()):
        quality_warnings.append("Some source rows have missing expected fields.")
    if coverage_gaps:
        quality_warnings.append(f"No source activity was found in {len(coverage_gaps)} selected period(s).")
    return {
        "raw_rows": sum(raw_counts.values()),
        "cleaned_rows": sum(clean_counts.values()),
        "raw_rows_by_source": raw_counts,
        "cleaned_rows_by_source": clean_counts,
        "missing_field_counts": missing,
        "date_coverage_gaps": coverage_gaps,
        "last_synced_at": max(synced_values) if synced_values else None,
        "duplicate_rows": duplicate_rows,
        "outlier_counts": outlier_counts or {},
        "warnings": quality_warnings,
    }


def _is_missing_schema_error(error: DBAPIError) -> bool:
    original = error.orig
    code = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
    if code in ("42P01", "42703"):
        return True
    message = str(original).casefold()
    return any(
        marker in message
        for marker in ("undefined table", "undefined column", "no such table", "no such column", "does not exist")
    )


def _empty_report_payload(module: str, start: str, end: str, group_by: str, warning: str, kind: str = "") -> dict:
    quality = {
        "raw_rows": 0,
        "cleaned_rows": 0,
        "raw_rows_by_source": {},
        "cleaned_rows_by_source": {},
        "missing_field_counts": {},
        "date_coverage_gaps": _period_keys(start, end, group_by),
        "last_synced_at": None,
        "duplicate_rows": 0,
        "outlier_counts": {},
        "warnings": [warning],
    }
    base = {"module": module, "from": start, "to": end, "group_by": group_by, "data_quality": quality}
    if module == "bizmanager" and kind:
        return {
            **base, "title": REPORT_TITLES.get(kind, "Report"), "generated": "",
            "business": {"name": "BizManager", "currency": "USD", "address": "", "phone": "", "email": ""},
            "summary": [], "breakdowns": [], "columns": [], "rows": [], "totals": {},
            "eda": {},
        }
    if module == "bizmanager":
        return {
            **base,
            "workspace": {"id": None, "name": "Unavailable", "currency": "USD"},
            "totals": {
                "gross_sales": 0, "net_sales": 0, "cogs": 0, "gross_profit": 0,
                "operating_expenses": 0, "net_profit": 0, "tax_collected": 0,
                "tax_liability": 0, "tax_liability_basis": "Source schema unavailable.", "sales_count": 0,
            },
            "customer_metrics": {"total": 0, "new_in_period": 0, "active_in_period": 0, "repeat_in_period": 0, "sales_to_walk_in": 0},
            "top_customers": [], "payments_by_method": [],
            "receivables": {"total": 0, "buckets": [], "rows": []},
            "inventory": {"rows": [], "cost_value": 0, "retail_value": 0, "low_count": 0},
            "waitlist": {"count": None, "available": False, "reason": warning},
            "products": [], "top_products": [], "expense_categories": [], "inventory_aging": [], "series": [],
            "eda": {"sales": _eda_summary([]), "expenses": _eda_summary([])},
        }
    if module == "savannah":
        return {
            **base,
            "balances": [],
            "ledger_reconciliation": {"ok": True, "mismatched_accounts": [], "basis": "No account rows were available to compare."},
            "inflows": {"total_by_currency": {}, "deposits_by_currency": {}, "paypal_by_currency": {}, "by_channel": []},
            "outflows": {"total_by_currency": {}, "transfers_by_currency": {}, "withdrawals_by_currency": {}, "by_type": []},
            "loans": {"counts_by_status": {}, "active": 0, "repaid": 0, "overdue": 0, "outstanding_by_currency": {}, "aging": [], "cohorts": []},
            "cashflow": [], "transactions": [],
            "market_snapshot": {"available": False, "reason": warning},
            "eda": {"transactions": _eda_summary([])},
        }
    return {
        **base, "brands": [], "titles": [], "top_titles": [], "bottom_titles": [],
        "monthly_cohorts": [], "data_limitations": [warning],
        "eda": {"scores": _eda_summary([])},
    }


def _safe_database_report(
    db: Session, module: str, start: str, end: str, group_by: str, builder: Any, kind: str = ""
) -> dict:
    try:
        return builder()
    except DBAPIError as error:
        if not _is_missing_schema_error(error):
            raise
        db.rollback()
        return _empty_report_payload(
            module, start, end, group_by,
            "A required report table or column is missing from the connected database.",
            kind,
        )


def _money(value: Any) -> float:
    return round(_number(value), 2)


def _day_age(value: Optional[str], end: str) -> Optional[int]:
    try:
        normalized = _normalized_date(value)
        return max((date.fromisoformat(end) - date.fromisoformat(normalized)).days, 0) if normalized else None
    except ValueError:
        return None


def _age_bucket(days: Optional[int]) -> str:
    if days is None:
        return "Unknown"
    if days < 30:
        return "0-29 days"
    if days < 60:
        return "30-59 days"
    if days < 90:
        return "60-89 days"
    return "90+ days"


def _period_keys(start: str, end: str, group_by: str) -> List[str]:
    keys = []
    current = date.fromisoformat(start)
    last = date.fromisoformat(end)
    while current <= last:
        key = _group_key(current.isoformat(), group_by)
        if not keys or keys[-1] != key:
            keys.append(key)
        current += timedelta(days=1)
    return keys


def _bizmanager_report(
    db: Session,
    user: UserDB,
    workspace_id: int,
    start: str,
    end: str,
    group_by: str,
    category: str = "",
    sku: str = "",
    customer_id: int = 0,
) -> dict:
    workspace, _ = biz_access(db, workspace_id, user, "finance")
    sales_raw = (
        db.query(BizSale)
        .filter(
            BizSale.ws_id == workspace_id,
            BizSale.status != "Void",
            BizSale.date >= start,
            BizSale.date <= end,
        )
        .order_by(BizSale.date, BizSale.id)
        .all()
    )
    sales, duplicate_sales = _dedupe_rows(
        sales_raw, lambda sale: (sale.kind, sale.number) if sale.number else sale.id
    )
    expenses_query = db.query(BizExpense).filter(
        BizExpense.ws_id == workspace_id,
        BizExpense.date >= start,
        BizExpense.date <= end,
    )
    if category:
        expenses_query = expenses_query.filter(BizExpense.category == category)
    expenses = expenses_query.order_by(BizExpense.date, BizExpense.id).all()
    if customer_id:
        sales = [sale for sale in sales if sale.customer_id == customer_id]

    products = db.query(BizProduct).filter(BizProduct.ws_id == workspace_id).all()
    products_by_id = {product.id: product for product in products}
    line_items = []
    product_totals: Dict[str, dict] = defaultdict(
        lambda: {"sku": "", "name": "", "units": 0.0, "revenue": 0.0, "cogs": 0.0}
    )
    for sale in sales:
        for line in _safe_json_list(sale.items):
            if not isinstance(line, dict):
                continue
            product = products_by_id.get(line.get("product_id") or line.get("id"))
            name = str(line.get("name") or (product.name if product else "Unlisted item"))
            product_sku = str(line.get("sku") or (product.sku if product else "") or name)
            if sku and product_sku.casefold() != sku.casefold():
                continue
            quantity = _number(line.get("qty"))
            revenue = _number(line.get("total"))
            if not revenue and quantity:
                revenue = quantity * _number(line.get("price"))
            cogs = quantity * _number(line.get("cost", product.cost if product else 0))
            item = product_totals[product_sku]
            item["sku"], item["name"] = product_sku, name
            item["units"] += quantity
            item["revenue"] += revenue
            item["cogs"] += cogs
            line_items.append((sale, product_sku, name, quantity, revenue, cogs))

    filtered_sales = {item[0].id for item in line_items} if sku else None
    if sku:
        sales = [sale for sale in sales if sale.id in filtered_sales]
    net_sales = sum(_number(sale.total) - _number(sale.tax) for sale in sales)
    gross_sales = sum(_number(sale.total) for sale in sales)
    tax = sum(_number(sale.tax) for sale in sales)
    cogs_total = sum(item["cogs"] for item in product_totals.values())
    expense_total = sum(_number(expense.amount) for expense in expenses)
    product_rows = []
    velocity_days = max((date.fromisoformat(end) - date.fromisoformat(start)).days + 1, 1)
    products_by_sku = {product.sku or product.name: product for product in products}
    product_keys = sorted(set(product_totals) | set(products_by_sku))
    for key in product_keys:
        item = product_totals.get(key, {"sku": key, "name": key, "units": 0.0, "revenue": 0.0, "cogs": 0.0})
        product = products_by_sku.get(key) or next(
            (candidate for candidate in products if candidate.name == item["name"]), None
        )
        revenue, product_cogs = item["revenue"], item["cogs"]
        last_inbound = None
        if product:
            inbound = (
                db.query(BizStock)
                .filter(BizStock.ws_id == workspace_id, BizStock.product_id == product.id, BizStock.delta > 0)
                .order_by(BizStock.id.desc())
                .first()
            )
            last_inbound = (inbound.created_at if inbound else None) or product.created_at
        age = _day_age(last_inbound, end)
        product_rows.append(
            {
                "sku": item["sku"],
                "product": item["name"],
                "units_sold": _money(item["units"]),
                "sales": _money(revenue),
                "cogs": _money(product_cogs),
                "margin": _money(revenue - product_cogs),
                "margin_pct": _money((revenue - product_cogs) / revenue * 100) if revenue else 0,
                "stock": _money(product.stock if product else 0),
                "stock_value": _money(_number(product.stock) * _number(product.cost)) if product else 0,
                "units_per_day": _money(item["units"] / velocity_days),
                "days_since_last_receipt": age,
                "inventory_age_bucket": _age_bucket(age),
            }
        )

    expenses_by_category: Dict[str, float] = defaultdict(float)
    for expense in expenses:
        expenses_by_category[expense.category or "General"] += _number(expense.amount)
    keys = _period_keys(start, end, group_by)
    series = {
        key: {"period": key, "gross_sales": 0.0, "net_sales": 0.0, "cogs": 0.0, "tax": 0.0, "expenses": 0.0, "sales_count": 0}
        for key in keys
    }
    for sale in sales:
        key = _group_key(sale.date, group_by)
        if key in series:
            series[key]["gross_sales"] += _number(sale.total)
            series[key]["net_sales"] += _number(sale.total) - _number(sale.tax)
            series[key]["tax"] += _number(sale.tax)
            series[key]["sales_count"] += 1
    for item in line_items:
        sale, item_cogs = item[0], item[5]
        key = _group_key(sale.date, group_by)
        if key in series:
            series[key]["cogs"] += item_cogs
    for expense in expenses:
        key = _group_key(expense.date, group_by)
        if key in series:
            series[key]["expenses"] += _number(expense.amount)
    series_rows = []
    for row in series.values():
        row["gross_profit"] = _money(row["net_sales"] - row["cogs"])
        row["net_profit"] = _money(row["gross_profit"] - row["expenses"])
        series_rows.append({
            key: _money(value) if key not in ("period", "sales_count") else value
            for key, value in row.items()
        })

    customers = db.query(BizCustomer).filter(BizCustomer.ws_id == workspace_id).all()
    sales_per_customer = Counter(sale.customer_id for sale in sales if sale.customer_id)
    customer_ids = {sale.customer_id for sale in sales if sale.customer_id}
    customer_metrics = {
        "total": len(customers),
        "new_in_period": sum(
            1 for customer in customers
            if (customer_date := _normalized_date(customer.created_at)) and start <= customer_date <= end
        ),
        "active_in_period": len(customer_ids),
        "repeat_in_period": sum(1 for count in sales_per_customer.values() if count > 1),
        "sales_to_walk_in": sum(1 for sale in sales if not sale.customer_id),
    }
    top_customers: Dict[str, float] = defaultdict(float)
    for sale in sales:
        top_customers[sale.customer_name or "Walk-in"] += _number(sale.total) - _number(sale.tax)
    sale_ids = {sale.id for sale in sales}
    payments_raw = db.query(BizPayment).filter(
        BizPayment.ws_id == workspace_id,
        BizPayment.date >= start,
        BizPayment.date <= end,
    ).all()
    payments, duplicate_payments = _dedupe_rows(payments_raw, lambda payment: payment.id)
    payments_by_method: Dict[str, float] = defaultdict(float)
    for payment in payments:
        if payment.sale_id in sale_ids:
            payments_by_method[payment.method or "Other"] += _number(payment.amount)

    receivables = db.query(BizSale).filter(
        BizSale.ws_id == workspace_id,
        BizSale.status.in_(["Unpaid", "Partial"]),
        BizSale.date <= end,
    ).order_by(BizSale.due_date, BizSale.date).all()
    if customer_id:
        receivables = [sale for sale in receivables if sale.customer_id == customer_id]
    ar_buckets: Dict[str, float] = {
        "Not yet due": 0.0, "1-30 days": 0.0, "31-60 days": 0.0, "61-90 days": 0.0, "90+ days": 0.0
    }
    ar_rows = []
    for sale in receivables:
        balance = _money(_number(sale.total) - _number(sale.paid))
        if balance <= 0:
            continue
        due_date = sale.due_date or sale.date
        late_days = _day_age(due_date, end)
        bucket = "Not yet due" if late_days is None or late_days == 0 else (
            "1-30 days" if late_days <= 30 else "31-60 days" if late_days <= 60
            else "61-90 days" if late_days <= 90 else "90+ days"
        )
        ar_buckets[bucket] += balance
        ar_rows.append({
            "number": sale.number, "customer": sale.customer_name or "Walk-in", "date": sale.date,
            "due_date": due_date, "total": _money(sale.total), "balance": balance,
            "days_late": late_days or 0, "bucket": bucket,
        })
    inventory_rows = [
        {
            "name": product.name, "sku": product.sku, "category": product.category,
            "stock": _money(product.stock), "cost": _money(product.cost), "price": _money(product.price),
            "cost_value": _money(_number(product.stock) * _number(product.cost)),
            "retail_value": _money(_number(product.stock) * _number(product.price)),
            "low": bool(_number(product.stock) <= _number(product.low_stock)),
        }
        for product in products if product.active
    ]

    aging: Dict[str, dict] = {
        label: {"age_bucket": label, "products": 0, "units": 0.0, "stock_value": 0.0}
        for label in ("0-29 days", "30-59 days", "60-89 days", "90+ days", "Unknown")
    }
    for row in product_rows:
        bucket = aging[row["inventory_age_bucket"]]
        bucket["products"] += 1
        bucket["units"] += row["stock"]
        bucket["stock_value"] += row["stock_value"]
    aging_rows = [
        {key: _money(value) if key in ("units", "stock_value") else value for key, value in row.items()}
        for row in aging.values()
    ]
    expense_rows = []
    cumulative_expense_share = 0.0
    for key, amount in sorted(expenses_by_category.items(), key=lambda item: -item[1]):
        share = amount / expense_total * 100 if expense_total else 0
        cumulative_expense_share += share
        expense_rows.append({
            "category": key,
            "amount": _money(amount),
            "share_pct": _money(share),
            "cumulative_share_pct": _money(cumulative_expense_share),
        })
    payload = {
        "module": "bizmanager",
        "from": start,
        "to": end,
        "group_by": group_by,
        "workspace": {"id": workspace.id, "name": workspace.name, "currency": workspace.currency},
        "totals": {
            "gross_sales": _money(gross_sales),
            "net_sales": _money(net_sales),
            "cogs": _money(cogs_total),
            "gross_profit": _money(net_sales - cogs_total),
            "operating_expenses": _money(expense_total),
            "net_profit": _money(net_sales - cogs_total - expense_total),
            "tax_collected": _money(tax),
            "tax_liability": _money(tax),
            "tax_liability_basis": "Tax collected; the sales schema does not record tax remittances.",
            "sales_count": len(sales),
        },
        "customer_metrics": customer_metrics,
        "top_customers": [
            {"customer": name, "sales": _money(amount)}
            for name, amount in sorted(top_customers.items(), key=lambda item: -item[1])[:10]
        ],
        "payments_by_method": [
            {"method": name, "amount": _money(amount)}
            for name, amount in sorted(payments_by_method.items(), key=lambda item: -item[1])
        ],
        "receivables": {
            "total": _money(sum(ar_buckets.values())),
            "buckets": [{"bucket": key, "amount": _money(value)} for key, value in ar_buckets.items()],
            "rows": ar_rows,
        },
        "inventory": {
            "rows": inventory_rows,
            "cost_value": _money(sum(row["cost_value"] for row in inventory_rows)),
            "retail_value": _money(sum(row["retail_value"] for row in inventory_rows)),
            "low_count": sum(1 for row in inventory_rows if row["low"]),
        },
        "waitlist": {
            "count": None,
            "available": False,
            "reason": "No workspace-scoped BizManager waitlist source is recorded.",
        },
        "products": sorted(product_rows, key=lambda row: row["sales"], reverse=True),
        "top_products": [row for row in sorted(product_rows, key=lambda row: row["sales"], reverse=True) if row["sales"] > 0][:10],
        "expense_categories": expense_rows,
        "inventory_aging": aging_rows,
        "series": series_rows,
    }
    payload["eda"] = {
        "sales": _eda_summary(
            [_number(sale.total) - _number(sale.tax) for sale in sales], series_rows, "net_sales"
        ),
        "expenses": _eda_summary([expense.amount for expense in expenses], series_rows, "expenses"),
        "top_five_expense_share_pct": _money(
            sum(row["amount"] for row in expense_rows[:5]) / expense_total * 100
        ) if expense_total else 0,
        "outlier_counts": {
            "sales_total": _outlier_count([sale.total for sale in sales]),
            "expense_amount": _outlier_count([expense.amount for expense in expenses]),
        },
    }
    payload["data_quality"] = _data_quality(
        {"sales": sales_raw, "expenses": expenses, "products": products, "customers": customers, "payments": payments_raw},
        {"sales": sales, "expenses": expenses, "products": products, "customers": customers, "payments": payments},
        {
            "sales": ("date", "total", "items"),
            "expenses": ("date", "amount", "category"),
            "products": ("name", "cost", "stock"),
            "customers": ("name", "created_at"),
            "payments": ("date", "amount", "method"),
        },
        [sale.date for sale in sales] + [expense.date for expense in expenses] + [payment.date for payment in payments],
        start, end, group_by,
        duplicate_rows=len(duplicate_sales) + len(duplicate_payments),
        outlier_counts=payload["eda"]["outlier_counts"],
    )
    return payload


def _biz_detail_report(
    db: Session, user: UserDB, workspace_id: int, start: str, end: str, kind: str, hide_empty: bool
) -> dict:
    workspace, _ = biz_access(db, workspace_id, user, "finance")
    if kind not in REPORT_TITLES:
        raise HTTPException(status_code=400, detail="Unknown BizManager report type")
    sales_raw = (
        db.query(BizSale)
        .filter(BizSale.ws_id == workspace_id, BizSale.date >= start, BizSale.date <= end)
        .order_by(BizSale.date, BizSale.id)
        .all()
    )
    sales, duplicate_sales = _dedupe_rows(
        sales_raw, lambda sale: (sale.kind, sale.number) if sale.number else sale.id
    )
    expenses_raw = (
        db.query(BizExpense)
        .filter(BizExpense.ws_id == workspace_id, BizExpense.date >= start, BizExpense.date <= end)
        .order_by(BizExpense.date, BizExpense.id)
        .all()
    )
    expenses, _ = _dedupe_rows(expenses_raw, lambda expense: expense.id)
    payments_raw = (
        db.query(BizPayment)
        .filter(BizPayment.ws_id == workspace_id, BizPayment.date >= start, BizPayment.date <= end)
        .order_by(BizPayment.date, BizPayment.id)
        .all()
    )
    payments, duplicate_payments = _dedupe_rows(payments_raw, lambda payment: payment.id)
    moves = []
    if kind == "stock":
        moves_raw = db.query(BizStock).filter(BizStock.ws_id == workspace_id).order_by(BizStock.id).all()
        moves, _ = _dedupe_rows(
            [
                move for move in moves_raw
                if (move_date := _normalized_date(move.created_at)) and start <= move_date <= end
            ],
            lambda move: move.id,
        )
    else:
        moves_raw = []
    sale_ids = {payment.sale_id for payment in payments}
    sale_map = {
        sale.id: sale for sale in db.query(BizSale).filter(
            BizSale.ws_id == workspace_id, BizSale.id.in_(sale_ids)
        ).all()
    } if sale_ids else {}
    user_ids = {sale.created_by for sale in sales} | {expense.created_by for expense in expenses}
    users = {
        row.id: (f"{row.first_name or ''} {row.last_name or ''}".strip() or row.username)
        for row in db.query(UserDB).filter(UserDB.id.in_([item for item in user_ids if item])).all()
    } if user_ids else {}
    products_raw = db.query(BizProduct).filter(BizProduct.ws_id == workspace_id).all()
    products, _ = _dedupe_rows(products_raw, lambda product: product.id)
    products = {product.id: product for product in products}
    output = build_detail(kind, sales, expenses, payments, sale_map, users, products, moves, start, end, hide_empty)
    output.update({
        "type": kind,
        "title": REPORT_TITLES[kind],
        "from": start,
        "to": end,
        "generated": "",
        "business": {
            "name": workspace.name,
            "currency": workspace.currency,
            "address": workspace.address,
            "phone": workspace.phone,
            "email": workspace.email,
        },
    })
    output["eda"] = {
        "sales": _eda_summary([_number(sale.total) for sale in sales]),
        "expenses": _eda_summary([expense.amount for expense in expenses]),
        "payments": _eda_summary([payment.amount for payment in payments]),
    }
    output["data_quality"] = _data_quality(
        {"sales": sales_raw, "expenses": expenses_raw, "payments": payments_raw, "stock_movements": moves_raw, "products": list(products.values())},
        {"sales": sales, "expenses": expenses, "payments": payments, "stock_movements": moves, "products": list(products.values())},
        {
            "sales": ("date", "total", "items"),
            "expenses": ("date", "amount", "category"),
            "payments": ("date", "amount", "method"),
            "stock_movements": ("created_at", "delta", "reason"),
            "products": ("name", "cost", "stock"),
        },
        [sale.date for sale in sales] + [expense.date for expense in expenses] + [payment.date for payment in payments] + [move.created_at for move in moves],
        start, end, "day",
        duplicate_rows=len(duplicate_sales) + len(duplicate_payments),
    )
    return output


def _savannah_report(
    db: Session,
    user: UserDB,
    start: str,
    end: str,
    group_by: str,
    account_id: int = 0,
    currency: str = "",
    tx_type: str = "",
) -> dict:
    is_admin = user.role == "admin"
    if is_admin:
        accounts = db.query(BankAccount).filter(BankAccount.user_id != 0).all()
        loans_query = db.query(BankLoan)
        tx_query = db.query(BankTx)
    else:
        need_profile(db, user)
        accounts = db.query(BankAccount).filter(BankAccount.user_id == user.id).all()
        loans_query = db.query(BankLoan).filter(BankLoan.user_id == user.id)
        tx_query = db.query(BankTx).filter(BankTx.user_id == user.id)
    if account_id:
        account = my_account(db, user, account_id) if not is_admin else db.get(BankAccount, account_id)
        if not account or account.user_id == 0:
            raise HTTPException(status_code=404, detail="Account not found")
        accounts = [account]
    if currency:
        accounts = [account for account in accounts if account.currency.upper() == currency.upper()]
    account_ids = {account.id for account in accounts}
    accounts = [account for account in accounts if account.status != "Closed"]
    account_ids = {account.id for account in accounts}
    lifetime_txs = (
        tx_query.filter(BankTx.account_id.in_(account_ids)).all()
        if account_ids
        else []
    )
    lifetime_txs, _ = _dedupe_rows(lifetime_txs, lambda tx: tx.ref or tx.id)
    amounts_by_account: Dict[int, int] = defaultdict(int)
    for tx in lifetime_txs:
        amounts_by_account[tx.account_id] += int(tx.amount or 0)
    mismatched_accounts = [
        account.account_number for account in accounts
        if amounts_by_account.get(account.id, 0) != int(account.balance or 0)
    ]

    balances: Dict[str, int] = defaultdict(int)
    for account in accounts:
        balances[account.currency] += int(account.balance or 0)
    txs_raw = (
        tx_query.filter(BankTx.account_id.in_(account_ids), BankTx.created_at >= start, BankTx.created_at <= end + " 23:59:59")
        .order_by(BankTx.created_at, BankTx.id)
        .all()
        if account_ids
        else []
    )
    txs_filtered = [
        tx
        for tx in txs_raw
        if (not currency or tx.currency.upper() == currency.upper())
        and (not tx_type or tx.tx_type.casefold() == tx_type.casefold())
    ]
    txs, duplicate_txs = _dedupe_rows(txs_filtered, lambda tx: tx.ref or tx.id)
    flows_by_currency: Dict[tuple, dict] = {}
    inflows_by_channel: Dict[tuple, float] = defaultdict(float)
    outflows_by_type: Dict[tuple, float] = defaultdict(float)
    deposits: Dict[str, float] = defaultdict(float)
    paypal: Dict[str, float] = defaultdict(float)
    transfers: Dict[str, float] = defaultdict(float)
    withdrawals: Dict[str, float] = defaultdict(float)
    for tx in txs:
        if tx.status == "Failed":
            continue
        key = _group_key(tx.created_at, group_by)
        bucket_key = (key, tx.currency)
        item = flows_by_currency.setdefault(
            bucket_key,
            {"period": key, "currency": tx.currency, "inflows": 0.0, "outflows": 0.0, "net": 0.0},
        )
        amount = float(from_minor(int(tx.amount or 0), tx.currency))
        if amount > 0:
            item["inflows"] += amount
            inflows_by_channel[(tx.channel or tx.tx_type, tx.currency)] += amount
            if tx.tx_type == "Deposit":
                deposits[tx.currency] += amount
            if (tx.channel or "").casefold() == "paypal":
                paypal[tx.currency] += amount
        elif amount < 0:
            item["outflows"] += -amount
            outflows_by_type[(tx.tx_type or "Other", tx.currency)] += -amount
            if "transfer" in (tx.tx_type or "").casefold():
                transfers[tx.currency] += -amount
            if "payout" in (tx.tx_type or "").casefold() or "withdraw" in (tx.tx_type or "").casefold():
                withdrawals[tx.currency] += -amount
        item["net"] += amount
    flow_rows = [
        {key: _money(value) if key in ("inflows", "outflows", "net") else value for key, value in row.items()}
        for row in sorted(flows_by_currency.values(), key=lambda item: (item["period"], item["currency"]))
    ]
    if not flow_rows:
        flow_rows = [
            {"period": key, "currency": currency.upper() or "unknown", "inflows": 0.0, "outflows": 0.0, "net": 0.0}
            for key in _period_keys(start, end, group_by)
        ]

    loan_rows_raw = loans_query.order_by(BankLoan.created_at, BankLoan.id).all()
    loan_rows, duplicate_loans = _dedupe_rows(loan_rows_raw, lambda loan: loan.id)
    if currency:
        loan_rows = [loan for loan in loan_rows if loan.currency.upper() == currency.upper()]
    loans_by_status = Counter(loan.status for loan in loan_rows)
    outstanding_by_currency: Dict[str, float] = defaultdict(float)
    for loan in loan_rows:
        if loan.status in ("Active", "Overdue"):
            outstanding_by_currency[loan.currency] += float(from_minor(int(loan.outstanding or 0), loan.currency))
    loan_ids = [loan.id for loan in loan_rows]
    installments_raw = (
        db.query(BankInstallment).filter(BankInstallment.loan_id.in_(loan_ids)).all()
        if loan_ids
        else []
    )
    installments, duplicate_installments = _dedupe_rows(installments_raw, lambda item: item.id)
    loans_by_id = {loan.id: loan for loan in loan_rows}
    aging: Dict[str, dict] = {
        label: {"bucket": label, "installments": 0, "amount_by_currency": defaultdict(float)}
        for label in ("1-30 days", "31-60 days", "61-90 days", "90+ days")
    }
    for installment in installments:
        loan = loans_by_id.get(installment.loan_id)
        if not loan or (installment.status == "Paid"):
            continue
        late_days = _day_age(installment.due_date, end)
        if late_days is None or late_days <= 0:
            continue
        bucket_name = "1-30 days" if late_days <= 30 else "31-60 days" if late_days <= 60 else "61-90 days" if late_days <= 90 else "90+ days"
        remaining_minor = max(
            int(installment.principal or 0) + int(installment.interest or 0) + int(installment.penalty or 0)
            - int(installment.paid_principal or 0) - int(installment.paid_interest or 0) - int(installment.paid_penalty or 0),
            0,
        )
        if remaining_minor:
            aging[bucket_name]["installments"] += 1
            aging[bucket_name]["amount_by_currency"][loan.currency] += float(from_minor(remaining_minor, loan.currency))
    loan_aging = [
        {
            "bucket": row["bucket"],
            "installments": row["installments"],
            "amount_by_currency": {
                key: _money(value) for key, value in sorted(row["amount_by_currency"].items())
            },
        }
        for row in aging.values()
    ]
    cohorts = Counter(
        _group_key(loan.start_date or loan.created_at, group_by)
        for loan in loan_rows
        if (normalized := _normalized_date(loan.start_date or loan.created_at)) and start <= normalized <= end
    )
    payload = {
        "module": "savannah",
        "from": start,
        "to": end,
        "group_by": group_by,
        "balances": [
            {"currency": key, "balance": _money(float(from_minor(value, key)))}
            for key, value in sorted(balances.items())
        ],
        "ledger_reconciliation": {
            "ok": not mismatched_accounts,
            "mismatched_accounts": mismatched_accounts,
            "basis": "Each visible wallet balance is compared with the sum of its persisted ledger entries.",
        },
        "inflows": {
            "total_by_currency": {
                cur: _money(sum(row["inflows"] for row in flow_rows if row["currency"] == cur))
                for cur in sorted({row["currency"] for row in flow_rows})
            },
            "deposits_by_currency": {key: _money(value) for key, value in sorted(deposits.items())},
            "paypal_by_currency": {key: _money(value) for key, value in sorted(paypal.items())},
            "by_channel": [
                {"channel": key[0], "currency": key[1], "amount": _money(value)}
                for key, value in sorted(inflows_by_channel.items(), key=lambda item: -item[1])
            ],
        },
        "outflows": {
            "total_by_currency": {
                cur: _money(sum(row["outflows"] for row in flow_rows if row["currency"] == cur))
                for cur in sorted({row["currency"] for row in flow_rows})
            },
            "transfers_by_currency": {key: _money(value) for key, value in sorted(transfers.items())},
            "withdrawals_by_currency": {key: _money(value) for key, value in sorted(withdrawals.items())},
            "by_type": [
                {"type": key[0], "currency": key[1], "amount": _money(value)}
                for key, value in sorted(outflows_by_type.items(), key=lambda item: -item[1])
            ],
        },
        "loans": {
            "counts_by_status": dict(loans_by_status),
            "active": loans_by_status.get("Active", 0),
            "repaid": loans_by_status.get("Repaid", 0),
            "overdue": loans_by_status.get("Overdue", 0),
            "outstanding_by_currency": {
                key: _money(value) for key, value in sorted(outstanding_by_currency.items())
            },
            "aging": loan_aging,
            "cohorts": [{"period": key, "loans": count} for key, count in sorted(cohorts.items())],
        },
        "cashflow": flow_rows,
        "transactions": [
            {
                "date": tx.created_at,
                "account_id": tx.account_id,
                "currency": tx.currency,
                "amount": float(from_minor(int(tx.amount or 0), tx.currency)),
                "balance": float(from_minor(int(tx.balance_after or 0), tx.currency)),
                "type": tx.tx_type,
                "channel": tx.channel,
                "counterparty": tx.counterparty,
                "description": tx.description,
                "status": tx.status,
            }
            for tx in txs
        ],
        "market_snapshot": {
            "available": False,
            "reason": "Market snapshots are not part of the persisted banking report source.",
        },
    }
    amounts_by_currency = defaultdict(list)
    for tx in txs:
        amounts_by_currency[tx.currency].append(float(from_minor(int(tx.amount or 0), tx.currency)))
    payload["eda"] = {
        "transactions_by_currency": {
            code: _eda_summary(amounts, [row for row in flow_rows if row["currency"] == code], "net")
            for code, amounts in sorted(amounts_by_currency.items())
        },
        "outlier_counts": {
            f"transaction_amount_{code}": _outlier_count(values)
            for code, values in sorted(amounts_by_currency.items())
        },
    }
    payload["data_quality"] = _data_quality(
        {"accounts": accounts, "transactions": txs_filtered, "loans": loan_rows_raw, "installments": installments_raw},
        {"accounts": accounts, "transactions": txs, "loans": loan_rows, "installments": installments},
        {
            "accounts": ("currency", "balance", "status"),
            "transactions": ("ref", "created_at", "amount", "currency"),
            "loans": ("currency", "principal", "status"),
            "installments": ("due_date", "principal", "status"),
        },
        [tx.created_at for tx in txs] + [loan.start_date or loan.created_at for loan in loan_rows],
        start, end, group_by,
        duplicate_rows=len(duplicate_txs) + len(duplicate_loans) + len(duplicate_installments),
        outlier_counts=payload["eda"]["outlier_counts"],
    )
    return payload


def _games_report(
    db: Session,
    user: UserDB,
    start: str,
    end: str,
    group_by: str,
    brand: str = "all",
    title_filter: str = "",
) -> dict:
    allowed_brands = {"ReezGames", "ClutchCo"} if user.role in ("admin", "defense") else {"ReezGames"}
    requested_brand = brand.strip()
    if requested_brand.casefold() not in ("", "all", "both"):
        normalized = next((item for item in ("ReezGames", "ClutchCo") if item.casefold() == requested_brand.casefold()), None)
        if not normalized:
            raise HTTPException(status_code=400, detail="brand must be ReezGames, ClutchCo, or all")
        if normalized not in allowed_brands:
            raise HTTPException(status_code=403, detail="ClutchCo analytics require administrator access")
        brands = [normalized]
    else:
        brands = sorted(allowed_brands)

    profiles_raw = db.query(GamingProfileDB).all()
    profiles, duplicate_profiles = _dedupe_rows(profiles_raw, lambda profile: profile.user_id)
    scores_raw = (
        db.query(GameScoreDB)
        .filter(GameScoreDB.brand.in_(brands), GameScoreDB.created_at >= start, GameScoreDB.created_at <= end + " 23:59:59")
        .all()
        if brands
        else []
    )
    if title_filter:
        scores_raw = [score for score in scores_raw if (score.game_name or "").casefold() == title_filter.casefold()]
    scores, duplicate_scores = _dedupe_rows(scores_raw, lambda score: score.id)
    libraries_raw = db.query(UserGameDB).filter(UserGameDB.brand.in_(brands)).all() if brands else []
    libraries, duplicate_libraries = _dedupe_rows(
        libraries_raw, lambda entry: (entry.user_id, entry.brand, entry.game_slug)
    )
    projects_raw = db.query(CreatedGameProjectDB).all()
    projects, duplicate_projects = _dedupe_rows(projects_raw, lambda project: project.id)

    by_brand = []
    title_counts: Dict[tuple, dict] = defaultdict(
        lambda: {"brand": "", "title": "", "score_submissions": 0, "score_total": 0.0, "unique_players": set()}
    )
    for selected_brand in brands:
        selected_profiles = [
            profile for profile in profiles if profile.favorite_studio == selected_brand
        ]
        selected_profile_ids = {profile.user_id for profile in selected_profiles}
        selected_libraries = [entry for entry in libraries if entry.brand == selected_brand]
        selected_projects = [
            project for project in projects
            if project.user_id in selected_profile_ids
            and (project_date := _normalized_date(project.created_at))
            and start <= project_date <= end
        ]
        selected_scores = [score for score in scores if score.brand == selected_brand]
        score_users_by_day: Dict[str, set] = defaultdict(set)
        score_users_by_month: Dict[str, set] = defaultdict(set)
        score_launches_by_month: Counter = Counter()
        for score in selected_scores:
            player = (score.player_name or "").casefold().strip()
            day = _normalized_date(score.created_at) or ""
            month = day[:7]
            if player:
                score_users_by_day[day].add(player)
                score_users_by_month[month].add(player)
            score_launches_by_month[month] += 1
            title_data = title_counts[(selected_brand, score.game_name or "Unknown")]
            title_data["brand"], title_data["title"] = selected_brand, score.game_name or "Unknown"
            title_data["score_submissions"] += 1
            title_data["score_total"] += _number(score.score)
            if player:
                title_data["unique_players"].add(player)

        profile_count = len(selected_profiles)
        library_user_ids = {entry.user_id for entry in selected_libraries}
        creator_user_ids = {project.user_id for project in selected_projects}
        funnel = [
            {"stage": "profiles", "users": profile_count, "conversion_pct": 100.0 if profile_count else 0.0},
            {
                "stage": "added_to_library",
                "users": len(library_user_ids & selected_profile_ids),
                "conversion_pct": _money(len(library_user_ids & selected_profile_ids) / profile_count * 100) if profile_count else 0,
            },
            {
                "stage": "created_project",
                "users": len(creator_user_ids & selected_profile_ids),
                "conversion_pct": _money(len(creator_user_ids & selected_profile_ids) / profile_count * 100) if profile_count else 0,
            },
        ]
        dau = max((len(values) for day, values in score_users_by_day.items() if start <= day <= end), default=0)
        month_keys = [month for month in score_users_by_month if start[:7] <= month <= end[:7]]
        mau = max((len(score_users_by_month[month]) for month in month_keys), default=0)
        by_brand.append(
            {
                "brand": selected_brand,
                "profiles": profile_count,
                "onboarding_funnel": funnel,
                "score_submitter_dau_peak": dau,
                "score_submitter_mau_peak": mau,
                "launches": None,
                "session_duration_seconds": None,
                "telemetry": {
                    "dau_mau_basis": "Distinct player names submitting scores; not authenticated sessions.",
                    "launches_available": False,
                    "session_duration_available": False,
                },
                "monthly_activity": [
                    {"period": month, "score_submissions": score_launches_by_month[month],
                     "score_submitters": len(score_users_by_month[month])}
                    for month in sorted(month for month in score_launches_by_month if start[:7] <= month <= end[:7])
                ],
            }
        )

    title_rows = []
    for item in title_counts.values():
        count = item["score_submissions"]
        title_rows.append(
            {
                "brand": item["brand"],
                "title": item["title"],
                "score_submissions": count,
                "unique_players": len(item["unique_players"]),
                "average_score": _money(item["score_total"] / count) if count else 0,
            }
        )
    title_rows.sort(key=lambda row: row["score_submissions"], reverse=True)
    total_submissions = sum(row["score_submissions"] for row in title_rows)
    cumulative_title_share = 0.0
    for row in title_rows:
        share = row["score_submissions"] / total_submissions * 100 if total_submissions else 0
        cumulative_title_share += share
        row["share_pct"] = _money(share)
        row["cumulative_share_pct"] = _money(cumulative_title_share)
    cohorts = Counter(
        (profile_date[:7])
        for profile in profiles
        if profile.favorite_studio in brands
        and (profile_date := _normalized_date(profile.created_at))
        and start[:7] <= profile_date[:7] <= end[:7]
    )
    payload = {
        "module": "games",
        "from": start,
        "to": end,
        "group_by": group_by,
        "brands": by_brand,
        "titles": title_rows,
        "top_titles": title_rows[:10],
        "bottom_titles": list(reversed(title_rows[-10:])),
        "monthly_cohorts": [{"period": key, "profiles_created": count} for key, count in sorted(cohorts.items())],
        "data_limitations": [
            "The current schema has no launch/session events, so launches and session duration are unavailable.",
            "DAU/MAU figures are score-submitter proxies, not verified unique active accounts.",
            "Registration timestamps are not stored on the shared users table; profile creation is used for cohorts.",
        ],
    }
    payload["eda"] = {
        "score_submissions": _eda_summary([score.score for score in scores]),
        "top_title_share_pct": _money(
            sum(row["score_submissions"] for row in title_rows[:5]) / total_submissions * 100
        ) if total_submissions else 0,
        "outlier_counts": {"score": _outlier_count([score.score for score in scores])},
    }
    payload["data_quality"] = _data_quality(
        {"profiles": profiles_raw, "scores": scores_raw, "library_entries": libraries_raw, "projects": projects_raw},
        {"profiles": profiles, "scores": scores, "library_entries": libraries, "projects": projects},
        {
            "profiles": ("user_id", "favorite_studio", "created_at"),
            "scores": ("brand", "game_name", "score", "created_at"),
            "library_entries": ("user_id", "game_slug", "brand"),
            "projects": ("user_id", "title", "created_at"),
        },
        [profile.created_at for profile in profiles] + [score.created_at for score in scores] + [project.created_at for project in projects],
        start, end, group_by,
        duplicate_rows=len(duplicate_profiles) + len(duplicate_scores) + len(duplicate_libraries) + len(duplicate_projects),
        outlier_counts=payload["eda"]["outlier_counts"],
    )
    return payload


async def _klyntar_report(
    start: str,
    end: str,
    group_by: str,
    status_filter: str,
    stage_filter: str,
    klyntar_token: Optional[str],
) -> dict:
    api_base = (os.getenv("KLYNTAR_API_URL") or "").strip().rstrip("/")
    if not api_base:
        raise HTTPException(status_code=503, detail="KLYNTAR_API_URL is not configured on rmg-api")
    if not klyntar_token:
        raise HTTPException(status_code=401, detail="Klyntar session required")
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(
                f"{api_base}/admin/clearances",
                headers={"Authorization": f"Bearer {klyntar_token}"},
            )
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach the Klyntar service: {exc.__class__.__name__}")
    if response.status_code in (401, 403):
        raise HTTPException(status_code=response.status_code, detail="Klyntar service denied clearance report access")
    if response.status_code == 404:
        raise HTTPException(status_code=503, detail="Klyntar clearance reporting is not available on the configured service")
    if response.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"Klyntar service returned HTTP {response.status_code}")
    try:
        records = response.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Klyntar service returned invalid JSON")
    if not isinstance(records, list):
        raise HTTPException(status_code=502, detail="Klyntar clearance response must be a list")
    selected_raw = [
        item for item in records if isinstance(item, dict)
        and (not status_filter or str(item.get("account_status", "")).casefold() == status_filter.casefold())
        and (not stage_filter or str(item.get("stage", "")).casefold() == stage_filter.casefold())
        and (
            not item.get("created_at")
            or (record_date := _normalized_date(item.get("created_at"))) and start <= record_date <= end
        )
    ]
    selected, duplicate_records = _dedupe_rows(selected_raw, lambda item: item.get("id") or item.get("user_id"))
    statuses = Counter(str(item.get("account_status") or "UNDER_REVIEW") for item in selected)
    stage_counts = Counter()
    for item in selected:
        checks = item.get("identity_verified") is True
        stage_counts["identity_check_complete" if checks else "identity_check_pending"] += 1
        stage_counts["agency_endorsed" if item.get("agency_endorsed") is True else "agency_endorsement_pending"] += 1
        stage_counts["assessment_passed" if item.get("assessment_passed") is True else "assessment_pending"] += 1
    count = len(selected)
    ready = sum(1 for item in selected if item.get("account_status") in ("CLEARED", "TESTING_PHASE"))
    flagged = sum(1 for item in selected if item.get("account_status") == "REJECTED")
    stage_rows = [{"stage": key, "count": value} for key, value in sorted(stage_counts.items())]
    payload = {
        "module": "klyntar",
        "from": start,
        "to": end,
        "group_by": group_by,
        "submissions": count,
        "vetting_velocity": {
            "average_days_to_decision": None,
            "available": False,
            "reason": "The clearance response does not expose decision timestamps.",
        },
        "approval_ready": {
            "ready": ready,
            "ready_rate_pct": _money(ready / count * 100) if count else 0,
            "flagged": flagged,
            "flagged_rate_pct": _money(flagged / count * 100) if count else 0,
        },
        "by_status": [{"status": key, "count": value} for key, value in sorted(statuses.items())],
        "stage_bottlenecks": stage_rows,
        "audit_summary": {
            "available": False,
            "event_count": None,
            "events_by_action": [],
            "reason": "The standalone Klyntar UI exposes clearance status, but no verified audit-log API endpoint.",
        },
        "records": selected,
    }
    payload["eda"] = {
        "submissions": _eda_summary([1 for _ in selected]),
        "outlier_counts": {},
    }
    payload["data_quality"] = _data_quality(
        {"clearances": selected_raw},
        {"clearances": selected},
        {"clearances": ("user_id", "account_status", "requested_role", "created_at")},
        [item.get("created_at") for item in selected],
        start, end, group_by,
        duplicate_rows=len(duplicate_records),
    )
    return payload


@router.get("/bizmanager")
def bizmanager_report(
    start: str = "",
    end: str = "",
    group_by: str = "month",
    workspace_id: int = Query(..., gt=0),
    category: str = "",
    sku: str = "",
    customer_id: int = Query(0, ge=0),
    kind: str = "",
    hide_empty: bool = False,
    user: Optional[UserDB] = Depends(_report_user),
    db: Session = Depends(get_db),
):
    start, end = _dates(start, end)
    group_by = _validate_group(group_by)
    current_user = _require_user(user)
    if kind and kind not in REPORT_TITLES:
        raise HTTPException(status_code=400, detail="Unknown BizManager report type")
    return _safe_database_report(
        db, "bizmanager", start, end, group_by,
        lambda: _biz_detail_report(db, current_user, workspace_id, start, end, kind, hide_empty)
        if kind else _bizmanager_report(
            db, current_user, workspace_id, start, end, group_by, category, sku, customer_id
        ),
        kind,
    )


@router.get("/savannah")
def savannah_report(
    start: str = "",
    end: str = "",
    group_by: str = "month",
    account_id: int = Query(0, ge=0),
    currency: str = "",
    tx_type: str = "",
    user: Optional[UserDB] = Depends(_report_user),
    db: Session = Depends(get_db),
):
    start, end = _dates(start, end)
    group_by = _validate_group(group_by)
    current_user = _require_user(user)
    return _safe_database_report(
        db, "savannah", start, end, group_by,
        lambda: _savannah_report(db, current_user, start, end, group_by, account_id, currency, tx_type),
    )


@router.get("/games")
def games_report(
    start: str = "",
    end: str = "",
    group_by: str = "month",
    brand: str = "all",
    title: str = "",
    user: Optional[UserDB] = Depends(_report_user),
    db: Session = Depends(get_db),
):
    start, end = _dates(start, end)
    group_by = _validate_group(group_by)
    current_user = _require_user(user)
    return _safe_database_report(
        db, "games", start, end, group_by,
        lambda: _games_report(db, current_user, start, end, group_by, brand, title),
    )


@router.get("/klyntar")
async def klyntar_report(
    start: str = "",
    end: str = "",
    group_by: str = "month",
    status: str = "",
    stage: str = "",
    x_klyntar_token: Optional[str] = Header(None, alias="X-Klyntar-Token"),
):
    start, end = _dates(start, end)
    return await _klyntar_report(
        start, end, _validate_group(group_by), status, stage, x_klyntar_token
    )


def _export_sheets(module: str, payload: dict, report: str) -> Dict[str, List[dict]]:
    if module == "bizmanager":
        if "business" in payload:
            columns = payload.get("columns", [])
            detail_rows = [
                {column["key"]: row.get(column["key"], "") for column in columns}
                for row in payload.get("rows", [])
            ]
            breakdowns = [
                {"title": breakdown.get("title", ""), "rows": json.dumps(breakdown.get("rows", []), ensure_ascii=False)}
                for breakdown in payload.get("breakdowns", [])
            ]
            sheets = {
                "Summary": payload.get("summary", []),
                "Breakdowns": breakdowns,
                payload.get("title", "Report")[:31]: detail_rows,
            }
        else:
            sheets = {
                "Summary": [{"metric": key, "value": value} for key, value in payload["totals"].items()],
                "Sales Series": payload["series"],
                "SKU Margins": payload["products"],
                "Expense Categories": payload["expense_categories"],
                "Inventory Aging": payload["inventory_aging"],
                "Customers": [{"metric": key, "value": value} for key, value in payload["customer_metrics"].items()],
                "Receivables": payload["receivables"]["rows"],
                "Inventory": payload["inventory"]["rows"],
                "Payments": payload["payments_by_method"],
                "Top Customers": payload["top_customers"],
            }
    elif module == "savannah":
        sheets = {
            "Balances": payload["balances"],
            "Cash Flow": payload["cashflow"],
            "Ledger": payload["transactions"],
            "Inflows": payload["inflows"]["by_channel"],
            "Outflows": payload["outflows"]["by_type"],
            "Loan Status": [{"status": key, "count": value} for key, value in payload["loans"]["counts_by_status"].items()],
            "Loan Outstanding": [
                {"currency": key, "outstanding": value}
                for key, value in payload["loans"]["outstanding_by_currency"].items()
            ],
            "Loan Aging": [
                {"bucket": row["bucket"], "installments": row["installments"],
                 "amount_by_currency": json.dumps(row["amount_by_currency"], sort_keys=True)}
                for row in payload["loans"]["aging"]
            ],
            "Loan Cohorts": payload["loans"]["cohorts"],
        }
    elif module == "games":
        sheets = {
            "Studio Summary": [
                {"brand": row["brand"], "profiles": row["profiles"], "score_submitter_dau_peak": row["score_submitter_dau_peak"],
                 "score_submitter_mau_peak": row["score_submitter_mau_peak"], "launches": row["launches"],
                 "session_duration_seconds": row["session_duration_seconds"]}
                for row in payload["brands"]
            ],
            "Onboarding": [dict(brand=brand["brand"], **stage) for brand in payload["brands"] for stage in brand["onboarding_funnel"]],
            "Title Performance": payload["titles"],
            "Monthly Cohorts": payload["monthly_cohorts"],
        }
    else:
        sheets = {
            "Summary": [
                {"metric": "submissions", "value": payload["submissions"]},
                {"metric": "ready_rate_pct", "value": payload["approval_ready"]["ready_rate_pct"]},
                {"metric": "flagged_rate_pct", "value": payload["approval_ready"]["flagged_rate_pct"]},
            ],
            "Stage Bottlenecks": payload["stage_bottlenecks"],
            "Statuses": payload["by_status"],
            "Clearance Records": payload["records"],
        }
    if report in ("", "all"):
        return sheets
    matches = {key.casefold().replace(" ", "_"): key for key in sheets}
    if module == "bizmanager":
        matches.update({"pl": "Sales Series", "ar": "Receivables", "inv": "Inventory"})
    target = matches.get(report.casefold().replace("-", "_"))
    if not target:
        raise HTTPException(status_code=400, detail=f"Unsupported {module} report section")
    return {target: sheets[target]}


def _biz_detail_export_sheets(payload: dict) -> Dict[str, List[dict]]:
    sheets = {payload["title"]: payload.get("rows", [])}
    sheets["Summary"] = [
        {"metric": row.get("label"), "value": row.get("value"), "type": row.get("type")}
        for row in payload.get("summary", [])
    ]
    for breakdown in payload.get("breakdowns", []):
        sheets[breakdown["title"]] = [
            {"item": row[0], "value": row[1], "type": row[2] if len(row) > 2 else ""}
            for row in breakdown.get("rows", [])
        ]
    return sheets


def _quality_sheet(payload: dict) -> List[dict]:
    quality = payload.get("data_quality") or {}
    rows = [
        {"metric": "raw_rows", "value": quality.get("raw_rows", 0)},
        {"metric": "cleaned_rows", "value": quality.get("cleaned_rows", 0)},
        {"metric": "duplicate_rows", "value": quality.get("duplicate_rows", 0)},
        {"metric": "last_synced_at", "value": quality.get("last_synced_at") or ""},
        {"metric": "missing_field_counts", "value": json.dumps(quality.get("missing_field_counts", {}), sort_keys=True)},
        {"metric": "date_coverage_gaps", "value": json.dumps(quality.get("date_coverage_gaps", []))},
        {"metric": "outlier_counts", "value": json.dumps(quality.get("outlier_counts", {}), sort_keys=True)},
        {"metric": "warnings", "value": json.dumps(quality.get("warnings", []), ensure_ascii=False)},
    ]
    return rows


def _safe_export_value(value: Any) -> Any:
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _csv_bytes(sheets: Dict[str, List[dict]]) -> bytes:
    rows = next(iter(sheets.values()))
    columns = list(dict.fromkeys(key for row in rows for key in row.keys()))
    if not columns:
        columns = ["message"]
        rows = [{"message": "No records for this period."}]
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _safe_export_value(row.get(key, "")) for key in columns})
    return ("\ufeff" + stream.getvalue()).encode("utf-8")


def _xlsx_bytes(sheets: Dict[str, List[dict]]) -> bytes:
    workbook = Workbook()
    workbook.remove(workbook.active)
    header_fill = PatternFill("solid", fgColor="172554")
    used_sheet_names = set()
    for sheet_name, rows in sheets.items():
        base_name = re.sub(r"[\[\]*:/\\?]", "_", sheet_name)[:31] or "Report"
        safe_name = base_name
        suffix = 2
        while safe_name.casefold() in used_sheet_names:
            marker = f"_{suffix}"
            safe_name = f"{base_name[:31 - len(marker)]}{marker}"
            suffix += 1
        used_sheet_names.add(safe_name.casefold())
        sheet = workbook.create_sheet(safe_name)
        columns = list(dict.fromkeys(key for row in rows for key in row.keys()))
        if not columns:
            columns = ["message"]
            rows = [{"message": "No records for this period."}]
        sheet.append(columns)
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = header_fill
        for row in rows:
            sheet.append([_safe_export_value(row.get(column, "")) for column in columns])
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for index, column in enumerate(columns, 1):
            width = min(max(len(str(column)) + 2, 12), 40)
            for row in sheet.iter_rows(min_col=index, max_col=index, min_row=2):
                width = min(max(width, len(str(row[0].value or "")) + 2), 40)
            sheet.column_dimensions[get_column_letter(index)].width = width
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


def _pdf_bytes(module: str, payload: dict, sheets: Dict[str, List[dict]]) -> bytes:
    output = io.BytesIO()
    doc = SimpleDocTemplate(
        output,
        pagesize=landscape(A4),
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=13 * mm,
        bottomMargin=13 * mm,
    )
    styles = getSampleStyleSheet()
    title = Paragraph(f"{escape(module.title())} Report", styles["Title"])
    story = [title, Paragraph(f"Period: {escape(payload['from'])} to {escape(payload['to'])}", styles["Normal"])]
    quality = payload.get("data_quality") or {}
    story.extend([
        Paragraph(
            f"Data coverage: {int(quality.get('cleaned_rows', 0))} cleaned / {int(quality.get('raw_rows', 0))} raw rows",
            styles["Normal"],
        ),
        Spacer(1, 7 * mm),
    ])
    for section, rows in sheets.items():
        story.append(Paragraph(escape(section.replace("_", " ")), styles["Heading2"]))
        if not rows:
            story.append(Paragraph("No records for this period.", styles["Normal"]))
            story.append(Spacer(1, 3 * mm))
            continue
        columns = list(dict.fromkeys(key for row in rows for key in row.keys()))
        table_data = [[Paragraph(f"<b>{escape(str(column))}</b>", styles["BodyText"]) for column in columns]]
        for row in rows:
            table_data.append(
                [Paragraph(escape(str(_safe_export_value(row.get(column, "")))[:180]), styles["BodyText"]) for column in columns]
            )
        table = Table(table_data, repeatRows=1, hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.extend([table, Spacer(1, 5 * mm)])
    doc.build(story)
    return output.getvalue()


@router.get("/export")
async def export_report(
    module: str,
    format: str = "",
    start: str = "",
    end: str = "",
    group_by: str = "month",
    report: str = "all",
    workspace_id: int = Query(0, ge=0),
    account_id: int = Query(0, ge=0),
    currency: str = "",
    tx_type: str = "",
    brand: str = "all",
    title: str = "",
    category: str = "",
    sku: str = "",
    customer_id: int = Query(0, ge=0),
    kind: str = "",
    hide_empty: bool = False,
    status: str = "",
    stage: str = "",
    x_klyntar_token: Optional[str] = Header(None, alias="X-Klyntar-Token"),
    user: Optional[UserDB] = Depends(_report_user),
    db: Session = Depends(get_db),
):
    module = module.strip().casefold()
    if module not in _MODULES:
        raise HTTPException(status_code=400, detail="module must be bizmanager, savannah, games, or klyntar")
    output_format = (format or _DEFAULT_FORMATS[module]).strip().casefold()
    if output_format not in ("csv", "xlsx", "pdf", "json"):
        raise HTTPException(status_code=400, detail="format must be csv, xlsx, pdf, or json")
    start, end = _dates(start, end)
    group_by = _validate_group(group_by)

    if module == "klyntar":
        payload = await _klyntar_report(start, end, group_by, status, stage, x_klyntar_token)
    else:
        current_user = _require_user(user)
        if module == "bizmanager":
            if workspace_id <= 0:
                raise HTTPException(status_code=400, detail="workspace_id is required for BizManager exports")
            if kind and kind not in REPORT_TITLES:
                raise HTTPException(status_code=400, detail="Unknown BizManager report type")
            payload = _safe_database_report(
                db, module, start, end, group_by,
                lambda: _biz_detail_report(db, current_user, workspace_id, start, end, kind, hide_empty)
                if kind else _bizmanager_report(
                    db, current_user, workspace_id, start, end, group_by, category, sku, customer_id
                ),
                kind,
            )
        elif module == "savannah":
            payload = _safe_database_report(
                db, module, start, end, group_by,
                lambda: _savannah_report(db, current_user, start, end, group_by, account_id, currency, tx_type),
            )
        else:
            payload = _safe_database_report(
                db, module, start, end, group_by,
                lambda: _games_report(db, current_user, start, end, group_by, brand, title),
            )

    if output_format == "json":
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        media_type = "application/json"
    else:
        sheets = (
            _biz_detail_export_sheets(payload)
            if module == "bizmanager" and kind
            else _export_sheets(module, payload, report)
        )
        if output_format == "xlsx":
            sheets["Data Quality"] = _quality_sheet(payload)
        if output_format == "csv":
            data, media_type = _csv_bytes(sheets), "text/csv; charset=utf-8"
        elif output_format == "xlsx":
            data, media_type = _xlsx_bytes(sheets), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        else:
            data, media_type = _pdf_bytes(module, payload, sheets), "application/pdf"
    filename = f"{module}_{start}_to_{end}.{output_format}"
    return StreamingResponse(
        iter([data]),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{quote(filename)}"',
            "X-Report-Data-Quality": quote(json.dumps(payload.get("data_quality", {}), separators=(",", ":"))),
        },
    )
