from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text

from main import (
    Base,
    UserDB,
    audit,
    client_ip,
    engine,
    get_current_user,
    get_db,
    now_str,
    require_admin,
    require_defense,
)

router = APIRouter(prefix="/api/klyntar", tags=["Project Klyntar"])

ALLOWED_ROLES = {"VIEWER", "LOGISTICS_OFFICER", "AUDITOR"}
ALLOWED_STATUSES = {"UNDER_REVIEW", "TESTING_PHASE", "CLEARED", "SUSPENDED", "REJECTED"}
ALLOWED_ASSET_STATUSES = {"Operational", "Maintenance Due", "Low Stock", "Offline"}

DEFAULT_ASSETS = [
    {
        "id": "KYN-LOG-001",
        "name": "Field Power Generator 15kW",
        "category": "Field Support",
        "location": "Depot Alpha",
        "quantity": 12,
        "minThreshold": 5,
        "status": "Operational",
        "lastChecked": "2026-12-01",
    },
    {
        "id": "KYN-COM-014",
        "name": "Tactical VHF Relay Kit",
        "category": "Communications",
        "location": "Forward Base Bravo",
        "quantity": 4,
        "minThreshold": 6,
        "status": "Low Stock",
        "lastChecked": "2026-12-03",
    },
    {
        "id": "KYN-VEH-008",
        "name": "4x4 Utility Transport Unit",
        "category": "Fleet & Mobility",
        "location": "Motor Pool North",
        "quantity": 9,
        "minThreshold": 8,
        "status": "Maintenance Due",
        "lastChecked": "2026-11-24",
    },
    {
        "id": "KYN-MED-022",
        "name": "Trauma Field Pack (Tier II)",
        "category": "Medical & Sustainment",
        "location": "Depot Alpha",
        "quantity": 35,
        "minThreshold": 15,
        "status": "Operational",
        "lastChecked": "2026-12-04",
    },
    {
        "id": "KYN-OPT-003",
        "name": "Thermal Perimeter Sensor",
        "category": "Recon & Sensors",
        "location": "Sector 4 Outpost",
        "quantity": 2,
        "minThreshold": 4,
        "status": "Offline",
        "lastChecked": "2026-11-29",
    },
]


# --- DATABASE MODELS ---
class KlyntarClearanceDB(Base):
    __tablename__ = "klyntar_clearances"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, index=True, nullable=False)
    agency_or_unit = Column(String, nullable=False)
    reference_code = Column(String, nullable=False)
    requested_role = Column(String, default="VIEWER")
    justification = Column(Text, nullable=True)
    account_status = Column(String, default="UNDER_REVIEW")
    clearance_level = Column(Integer, default=0)
    identity_verified = Column(Boolean, default=False)
    agency_endorsed = Column(Boolean, default=False)
    assessment_passed = Column(Boolean, default=False)
    reviewer_notes = Column(Text, nullable=True)
    created_at = Column(String, nullable=False)
    updated_at = Column(String, nullable=False)
    verified_at = Column(DateTime, nullable=True)
    verified_by = Column(Integer, nullable=True)


class KlyntarAssetDB(Base):
    __tablename__ = "klyntar_assets"
    id = Column(Integer, primary_key=True, index=True)
    asset_code = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    category = Column(String, nullable=False)
    location = Column(String, nullable=False)
    quantity = Column(Integer, default=0)
    min_threshold = Column(Integer, default=0)
    status = Column(String, default="Operational")
    last_checked = Column(String, nullable=False)
    updated_by = Column(Integer, nullable=True)


Base.metadata.create_all(bind=engine)


# --- SCHEMAS ---
class VettingSubmitIn(BaseModel):
    agency: str
    reference: str
    requested_role: str = "VIEWER"
    justification: str


class VettingReviewIn(BaseModel):
    account_status: str
    clearance_level: int = 0
    identity_verified: bool = False
    agency_endorsed: bool = False
    assessment_passed: bool = False
    reviewer_notes: Optional[str] = None


class AssetCreateIn(BaseModel):
    id: str
    name: str
    category: str
    location: str
    quantity: int = 0
    minThreshold: int = 0
    status: str = "Operational"
    lastChecked: Optional[str] = None


class AssetInspectIn(BaseModel):
    status: str = "Operational"
    last_checked: Optional[str] = None


# --- HELPERS & GUARDS ---
def _get_or_create_clearance(db, user_id: int) -> KlyntarClearanceDB:
    rec = db.query(KlyntarClearanceDB).filter(KlyntarClearanceDB.user_id == user_id).first()
    if not rec:
        ts = now_str()
        rec = KlyntarClearanceDB(
            user_id=user_id,
            agency_or_unit="Unassigned",
            reference_code="PENDING",
            requested_role="VIEWER",
            justification="",
            account_status="UNDER_REVIEW",
            clearance_level=0,
            created_at=ts,
            updated_at=ts,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
    return rec


def _serialize_asset(row: KlyntarAssetDB) -> dict:
    return {
        "id": row.asset_code,
        "name": row.name,
        "category": row.category,
        "location": row.location,
        "quantity": row.quantity,
        "minThreshold": row.min_threshold,
        "status": row.status,
        "lastChecked": row.last_checked,
    }


def _seed_default_assets_if_empty(db):
    if db.query(KlyntarAssetDB).count() == 0:
        for item in DEFAULT_ASSETS:
            db.add(
                KlyntarAssetDB(
                    asset_code=item["id"],
                    name=item["name"],
                    category=item["category"],
                    location=item["location"],
                    quantity=item["quantity"],
                    min_threshold=item["minThreshold"],
                    status=item["status"],
                    last_checked=item["lastChecked"],
                )
            )
        db.commit()


def require_klyntar_cleared(
    request: Request,
    current_user: UserDB = Depends(get_current_user),
    db=Depends(get_db),
):
    # Require defense role (or admin) to access Klyntar
    if current_user.role not in ("defense", "admin"):
        audit(
            db,
            current_user.username,
            "KLYNTAR_ACCESS_DENIED",
            f"role={current_user.role} path={request.url.path} ip={client_ip(request)}",
        )
        raise HTTPException(
            status_code=403,
            detail="Defense access required for Klyntar",
        )

    if current_user.role == "admin":
        return current_user

    rec = _get_or_create_clearance(db, current_user.id)
    is_cleared = rec.account_status == "CLEARED" and (rec.clearance_level or 0) >= 1
    if not is_cleared:
        audit(
            db,
            current_user.username,
            "KLYNTAR_ACCESS_DENIED",
            f"status={rec.account_status} level={rec.clearance_level} path={request.url.path} ip={client_ip(request)}",
        )
        raise HTTPException(
            status_code=403,
            detail=f"Klyntar clearance required. Current status: {rec.account_status}",
        )
    return current_user


# --- USER VETTING ROUTES ---
@router.get("/status")
def klyntar_status(current_user: UserDB = Depends(get_current_user), db=Depends(get_db)):
    if current_user.role == "admin":
        return {
            "account_status": "CLEARED",
            "clearance_level": 5,
            "requested_role": "ADMIN",
            "agency_or_unit": "Command / Admin",
            "vetting_submitted": True,
            "checks": {
                "identity_verified": True,
                "agency_endorsed": True,
                "assessment_passed": True,
            },
        }

    rec = _get_or_create_clearance(db, current_user.id)
    return {
        "account_status": rec.account_status,
        "clearance_level": rec.clearance_level,
        "requested_role": rec.requested_role,
        "agency_or_unit": rec.agency_or_unit,
        "vetting_submitted": bool(rec.justification and rec.reference_code != "PENDING"),
        "checks": {
            "identity_verified": rec.identity_verified,
            "agency_endorsed": rec.agency_endorsed,
            "assessment_passed": rec.assessment_passed,
        },
        "updated_at": rec.updated_at,
    }


@router.post("/vetting")
def submit_vetting(
    payload: VettingSubmitIn,
    request: Request,
    current_user: UserDB = Depends(get_current_user),
    db=Depends(get_db),
):
    role = payload.requested_role.strip().upper()
    if role not in ALLOWED_ROLES:
        raise HTTPException(status_code=400, detail="Invalid requested role")

    agency = payload.agency.strip()
    reference = payload.reference.strip()
    justification = payload.justification.strip()
    if not agency or not reference or not justification:
        raise HTTPException(status_code=400, detail="Agency, reference, and justification are required")

    rec = _get_or_create_clearance(db, current_user.id)
    rec.agency_or_unit = agency[:150]
    rec.reference_code = reference[:120]
    rec.requested_role = role
    rec.justification = justification[:2000]
    if rec.account_status not in ("CLEARED", "TESTING_PHASE"):
        rec.account_status = "UNDER_REVIEW"
        rec.clearance_level = 0
    rec.updated_at = now_str()
    db.commit()

    audit(
        db,
        current_user.username,
        "KLYNTAR_VETTING_SUBMITTED",
        f"agency={agency} ref={reference} role={role} ip={client_ip(request)}",
    )
    return {
        "message": "Vetting dossier submitted. Account remains quarantined until verified.",
        "account_status": rec.account_status,
    }


# --- CLEARED OPERATIONAL ROUTES ---
@router.get("/assets")
def list_klyntar_assets(
    _user: UserDB = Depends(require_klyntar_cleared),
    db=Depends(get_db),
):
    _seed_default_assets_if_empty(db)
    rows = db.query(KlyntarAssetDB).order_by(KlyntarAssetDB.id.asc()).all()
    return [_serialize_asset(r) for r in rows]


@router.post("/assets")
def create_klyntar_asset(
    payload: AssetCreateIn,
    user: UserDB = Depends(require_klyntar_cleared),
    db=Depends(get_db),
):
    if payload.status not in ALLOWED_ASSET_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid asset status")

    code = payload.id.strip().upper()
    if not code:
        raise HTTPException(status_code=400, detail="Asset ID is required")
    if db.query(KlyntarAssetDB).filter(KlyntarAssetDB.asset_code == code).first():
        raise HTTPException(status_code=400, detail="Asset ID already exists")

    qty = max(0, int(payload.quantity))
    thresh = max(0, int(payload.minThreshold))
    status_val = "Low Stock" if qty <= thresh and payload.status == "Operational" else payload.status
    checked_date = payload.lastChecked or datetime.utcnow().strftime("%Y-%m-%d")

    row = KlyntarAssetDB(
        asset_code=code,
        name=payload.name.strip()[:160],
        category=payload.category.strip()[:80],
        location=payload.location.strip()[:120],
        quantity=qty,
        min_threshold=thresh,
        status=status_val,
        last_checked=checked_date,
        updated_by=user.id,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    audit(db, user.username, "KLYNTAR_ASSET_CREATED", f"{code} ({row.name})")
    return _serialize_asset(row)


@router.post("/assets/{asset_code}/inspect")
def inspect_klyntar_asset(
    asset_code: str,
    payload: AssetInspectIn,
    user: UserDB = Depends(require_admin),
    db=Depends(get_db),
):
    if payload.status not in ALLOWED_ASSET_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid asset status")
    _seed_default_assets_if_empty(db)
    row = db.query(KlyntarAssetDB).filter(KlyntarAssetDB.asset_code == asset_code.upper()).first()
    if not row:
        raise HTTPException(status_code=404, detail="Asset not found")

    row.status = payload.status
    row.last_checked = payload.last_checked or datetime.utcnow().strftime("%Y-%m-%d")
    row.updated_by = user.id
    db.commit()
    db.refresh(row)

    audit(db, user.username, "KLYNTAR_ASSET_INSPECTED", f"{row.asset_code} -> {row.status}")
    return _serialize_asset(row)


# --- ADMIN VETTING REVIEW ROUTES ---
@router.get("/admin/vetting")
def admin_list_vetting(
    _admin: UserDB = Depends(require_admin),
    db=Depends(get_db),
):
    users = {u.id: u for u in db.query(UserDB).all()}
    rows = db.query(KlyntarClearanceDB).order_by(KlyntarClearanceDB.id.desc()).all()
    out = []
    for r in rows:
        u = users.get(r.user_id)
        out.append(
            {
                "id": r.id,
                "user_id": r.user_id,
                "username": u.username if u else "unknown",
                "email": u.email if u else "",
                "agency_or_unit": r.agency_or_unit,
                "reference_code": r.reference_code,
                "requested_role": r.requested_role,
                "justification": r.justification,
                "account_status": r.account_status,
                "clearance_level": r.clearance_level,
                "identity_verified": r.identity_verified,
                "agency_endorsed": r.agency_endorsed,
                "assessment_passed": r.assessment_passed,
                "reviewer_notes": r.reviewer_notes,
                "updated_at": r.updated_at,
            }
        )
    return out


@router.patch("/admin/vetting/{user_id}")
def admin_review_vetting(
    user_id: int,
    payload: VettingReviewIn,
    admin: UserDB = Depends(require_admin),
    db=Depends(get_db),
):
    if payload.account_status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid account_status")
    if payload.clearance_level < 0 or payload.clearance_level > 5:
        raise HTTPException(status_code=400, detail="clearance_level must be between 0 and 5")

    rec = _get_or_create_clearance(db, user_id)
    rec.account_status = payload.account_status
    rec.clearance_level = 0 if payload.account_status != "CLEARED" else max(1, payload.clearance_level)
    rec.identity_verified = payload.identity_verified
    rec.agency_endorsed = payload.agency_endorsed
    rec.assessment_passed = payload.assessment_passed
    if payload.reviewer_notes is not None:
        rec.reviewer_notes = payload.reviewer_notes[:2000]
    rec.updated_at = now_str()

    if rec.account_status == "CLEARED":
        rec.verified_at = datetime.utcnow()
        rec.verified_by = admin.id

    db.commit()
    audit(
        db,
        admin.username,
        "KLYNTAR_VETTING_REVIEWED",
        f"user_id={user_id} status={rec.account_status} level={rec.clearance_level}",
    )
    return {
        "message": "Vetting record updated",
        "user_id": user_id,
        "account_status": rec.account_status,
        "clearance_level": rec.clearance_level,
    }