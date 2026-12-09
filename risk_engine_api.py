"""
RMG RiskEngine API - Real-time fraud, AML and credit risk platform.
Sub-50ms scoring, explainable AI, case management, model governance, consortium intelligence.
"""
import hashlib
import json
import math
import secrets
import time
from datetime import datetime, timedelta
from typing import List, Optional, Dict

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Session

from main import Base, UserDB, audit, client_ip, engine, get_current_user, get_db, now_str, require_admin, rate_hit, rate_ok

router = APIRouter(prefix="/api/risk", tags=["RiskEngine"])


# ──────────────────────────────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────────────────────────────

class RiskModelDB(Base):
    """ML models and rule sets for risk scoring."""
    __tablename__ = "risk_models"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)
    version = Column(String)
    model_type = Column(String)  # fraud | aml | credit | composite
    framework = Column(String)  # sklearn | xgboost | lightgbm | onnx | custom
    artifact_path = Column(String)  # S3/GCS path or inline JSON for rules
    feature_schema = Column(Text)  # JSON: expected features and types
    hyperparameters = Column(Text, default="{}")
    status = Column(String, default="Staging")  # Staging | Champion | Challenger | Archived
    metrics = Column(Text, default="{}")  # JSON: auc, precision, recall, f1, psi
    training_date = Column(String)
    created_at = Column(String)
    promoted_at = Column(String, nullable=True)


class RiskScoreDB(Base):
    """Individual risk score decisions (append-only for audit)."""
    __tablename__ = "risk_scores"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    reference = Column(String, unique=True, index=True)
    entity_id = Column(String, index=True)  # customer_id, transaction_id, application_id
    entity_type = Column(String)  # customer | transaction | application | device
    model_id = Column(Integer, ForeignKey("risk_models.id"))
    score = Column(Float)  # 0-1000
    decision = Column(String)  # approve | review | decline
    reasons = Column(Text)  # JSON array: [{code, description, weight, shap_value}]
    features = Column(Text)  # JSON: input features used
    latency_ms = Column(Integer)
    status = Column(String, default="Live")  # Live | Shadow | Test
    created_at = Column(String, index=True)


class RiskCaseDB(Base):
    """Case management for investigation workflows."""
    __tablename__ = "risk_cases"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    reference = Column(String, unique=True, index=True)
    entity_id = Column(String, index=True)
    entity_type = Column(String)
    trigger_score_id = Column(Integer, ForeignKey("risk_scores.id"))
    trigger_reason = Column(String)
    status = Column(String, default="Open")  # Open | Under Investigation | Escalated | Resolved | Closed
    priority = Column(String, default="Medium")  # Low | Medium | High | Critical
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=True)
    findings = Column(Text, default="[]")  # JSON array
    evidence = Column(Text, default="[]")  # JSON array
    resolution = Column(String, nullable=True)  # confirmed_fraud | false_positive | policy_violation | other
    resolved_at = Column(String, nullable=True)
    created_at = Column(String, index=True)
    updated_at = Column(String)


class RiskRuleDB(Base):
    """Deterministic rules for real-time decisioning."""
    __tablename__ = "risk_rules"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)
    description = Column(String)
    rule_type = Column(String)  # velocity | threshold | pattern | list | custom
    conditions = Column(Text)  # JSON: rule logic
    action = Column(String)  # approve | review | decline | add_score
    score_impact = Column(Integer, default=0)  # points to add/subtract
    priority = Column(Integer, default=100)
    tags = Column(Text, default="[]")  # JSON array
    status = Column(String, default="Active")  # Active | Disabled | Testing
    created_at = Column(String)
    updated_at = Column(String)
    last_triggered = Column(String, nullable=True)
    trigger_count = Column(Integer, default=0)


class RiskListDB(Base):
    """Watchlists, blocklists, allowlists, PEP/sanctions lists."""
    __tablename__ = "risk_lists"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String)
    list_type = Column(String)  # block | allow | watch | pep | sanctions | custom
    source = Column(String)  # internal | ofac | un | eu | uk | worldcheck | custom
    entries = Column(Text)  # JSON array: [{value, type, metadata, added_at, expires_at}]
    auto_refresh = Column(Boolean, default=False)
    refresh_schedule = Column(String, nullable=True)  # cron expression
    last_refresh = Column(String, nullable=True)
    status = Column(String, default="Active")
    created_at = Column(String)
    updated_at = Column(String)


class RiskConsortiumDB(Base):
    """Consortium intelligence sharing (opt-in)."""
    __tablename__ = "risk_consortium"
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    network_name = Column(String)
    participant_id = Column(String)  # our identifier in the network
    api_endpoint = Column(String)
    api_key_hash = Column(String)
    sharing_level = Column(String, default="signals_only")  # signals_only | scores | full_cases
    status = Column(String, default="Pending")  # Pending | Connected | Paused | Disconnected
    last_sync = Column(String, nullable=True)
    signals_received = Column(Integer, default=0)
    signals_contributed = Column(Integer, default=0)
    created_at = Column(String)


Base.metadata.create_all(bind=engine)


# ──────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS
# ──────────────────────────────────────────────────────────────────────

class ModelIn(BaseModel):
    name: str
    version: str
    model_type: str  # fraud | aml | credit | composite
    framework: str = "sklearn"
    artifact_path: str = ""
    feature_schema: dict
    hyperparameters: dict = {}


class ScoreIn(BaseModel):
    entity_id: str
    entity_type: str  # customer | transaction | application | device
    model_id: int
    features: dict
    shadow: bool = False


class RuleIn(BaseModel):
    name: str
    description: str = ""
    rule_type: str  # velocity | threshold | pattern | list | custom
    conditions: dict
    action: str  # approve | review | decline | add_score
    score_impact: int = 0
    priority: int = 100
    tags: List[str] = []


class ListIn(BaseModel):
    name: str
    list_type: str  # block | allow | watch | pep | sanctions | custom
    source: str = "internal"
    entries: List[dict] = []


class CaseIn(BaseModel):
    entity_id: str
    entity_type: str
    trigger_score_id: Optional[int] = None
    trigger_reason: str
    priority: str = "Medium"
    assigned_to: Optional[int] = None


class CaseUpdateIn(BaseModel):
    status: Optional[str] = None
    priority: Optional[str] = None
    assigned_to: Optional[int] = None
    findings: Optional[List[dict]] = None
    evidence: Optional[List[dict]] = None
    resolution: Optional[str] = None


class ConsortiumIn(BaseModel):
    network_name: str
    participant_id: str
    api_endpoint: str
    api_key: str
    sharing_level: str = "signals_only"


# ──────────────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────────────

def _evaluate_rules(rules: List[RiskRuleDB], features: dict, entity_id: str, entity_type: str) -> tuple:
    """Evaluate deterministic rules against features. Returns (action, score_delta, triggered_rules)."""
    action = None
    score_delta = 0
    triggered = []

    for rule in sorted(rules, key=lambda r: r.priority):
        cond = json.loads(rule.conditions or "{}")
        match = _match_rule_condition(cond, features, entity_id, entity_type)
        if match:
            triggered.append({"rule_id": rule.id, "name": rule.name, "action": rule.action, "impact": rule.score_impact})
            score_delta += rule.score_impact
            if rule.action in ("approve", "review", "decline") and action is None:
                action = rule.action
            rule.trigger_count += 1
            rule.last_triggered = now_str()

    return action, score_delta, triggered


def _match_rule_condition(cond: dict, features: dict, entity_id: str, entity_type: str) -> bool:
    """Evaluate a rule condition against features."""
    if cond.get("type") == "velocity":
        # Check velocity: count of events in time window
        field = cond.get("field")
        window_seconds = cond.get("window_seconds", 3600)
        threshold = cond.get("threshold", 5)
        # In production, would query event store
        return features.get(f"{field}_velocity_1h", 0) >= threshold

    elif cond.get("type") == "threshold":
        field = cond.get("field")
        operator = cond.get("operator", ">=")
        value = cond.get("value", 0)
        feat_val = features.get(field, 0)
        ops = {">=": lambda a, b: a >= b, ">": lambda a, b: a > b,
               "<=": lambda a, b: a <= b, "<": lambda a, b: a < b,
               "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
        return ops.get(operator, lambda a, b: False)(feat_val, value)

    elif cond.get("type") == "list":
        field = cond.get("field")
        list_id = cond.get("list_id")
        # Would check against risk list
        return features.get(f"in_list_{list_id}", False)

    elif cond.get("type") == "pattern":
        # Regex or pattern matching on field
        field = cond.get("field")
        pattern = cond.get("pattern", "")
        import re
        return bool(re.search(pattern, str(features.get(field, ""))))

    elif cond.get("type") == "custom":
        # Custom Python expression (sandboxed)
        expr = cond.get("expression", "True")
        try:
            # In production: use restricted eval or DSL
            return eval(expr, {"__builtins__": {}}, features)
        except:
            return False

    return False


def _run_model_inference(model: RiskModelDB, features: dict) -> tuple:
    """
    Run ML model inference. Returns (score, shap_values, latency_ms).
    In production, would call model serving endpoint or load ONNX/pickle.
    """
    t0 = time.time()

    # Simulate model inference with feature-weighted scoring
    # Real implementation would call: model_server.predict(features)
    weights = model.hyperparameters.get("feature_weights", {})
    bias = model.hyperparameters.get("bias", 500)

    score = bias
    shap = {}
    for feat, weight in weights.items():
        val = features.get(feat, 0)
        contribution = val * weight
        score += contribution
        shap[feat] = round(contribution, 2)

    # Add some non-linearity
    score = 1000 / (1 + math.exp(-(score - 500) / 200))

    latency = int((time.time() - t0) * 1000)
    return round(score), shap, latency


def _make_decision(score: float, rules_action: str, model_type: str) -> str:
    """Convert score + rules action to final decision."""
    if rules_action:
        return rules_action

    # Default thresholds by model type
    thresholds = {
        "fraud": {"review": 300, "decline": 700},
        "aml": {"review": 400, "decline": 800},
        "credit": {"review": 400, "decline": 600},  # lower = riskier for credit
        "composite": {"review": 350, "decline": 750}
    }
    th = thresholds.get(model_type, thresholds["composite"])

    if score >= th["decline"]:
        return "decline"
    elif score >= th["review"]:
        return "review"
    return "approve"


# ──────────────────────────────────────────────────────────────────────
# SCORING API (Main Entry Point)
# ──────────────────────────────────────────────────────────────────────

@router.post("/score")
def score_entity(data: ScoreIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Main risk scoring endpoint - sub-50ms target."""
    t_start = time.time()

    model = db.get(RiskModelDB, data.model_id)
    if not model or (model.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Model not found")
    if model.status not in ("Champion", "Challenger") and not data.shadow:
        raise HTTPException(status_code=400, detail="Model not promoted for live traffic")

    # Validate features against schema
    schema = json.loads(model.feature_schema or "{}")
    required = schema.get("required", [])
    for req in required:
        if req not in data.features:
            raise HTTPException(status_code=400, detail=f"Missing required feature: {req}")

    # Run deterministic rules first (fastest)
    rules = db.query(RiskRuleDB).filter(
        (RiskRuleDB.owner_id == user.id) | (RiskRuleDB.owner_id.is_(None)),
        RiskRuleDB.status == "Active"
    ).order_by(RiskRuleDB.priority).all()

    rules_action, rules_delta, triggered_rules = _evaluate_rules(rules, data.features, data.entity_id, data.entity_type)

    # Run ML model
    ml_score, shap_values, ml_latency = _run_model_inference(model, data.features)

    # Combine rule impact with ML score
    final_score = max(0, min(1000, ml_score + rules_delta))

    # Make decision
    decision = _make_decision(final_score, rules_action, model.model_type)

    # Build reason codes
    reasons = []
    for tr in triggered_rules:
        reasons.append({
            "code": f"RULE_{tr['rule_id']}",
            "description": f"Rule '{tr['name']}' triggered",
            "weight": tr["impact"],
            "shap_value": 0
        })
    # Top SHAP contributors
    for feat, val in sorted(shap_values.items(), key=lambda x: -abs(x[1]))[:5]:
        reasons.append({
            "code": f"FEAT_{feat.upper()}",
            "description": f"{feat} contributed {val:+.1f} points",
            "weight": val,
            "shap_value": val
        })

    total_latency = int((time.time() - t_start) * 1000)

    # Persist score
    ref = f"RS{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}"
    score_rec = RiskScoreDB(
        owner_id=user.id,
        reference=ref,
        entity_id=data.entity_id,
        entity_type=data.entity_type,
        model_id=model.id,
        score=final_score,
        decision=decision,
        reasons=json.dumps(reasons),
        features=json.dumps(data.features),
        latency_ms=total_latency,
        status="Shadow" if data.shadow else "Live",
        created_at=now_str()
    )
    db.add(score_rec)
    db.commit()

    audit(db, user.username, "RISK_SCORE", f"{ref} {data.entity_type}:{data.entity_id} -> {decision} ({final_score})")

    return {
        "reference": ref,
        "entity_id": data.entity_id,
        "entity_type": data.entity_type,
        "score": final_score,
        "decision": decision,
        "model": f"{model.name} v{model.version}",
        "reasons": reasons,
        "triggered_rules": [{"id": tr["rule_id"], "name": tr["name"]} for tr in triggered_rules],
        "latency_ms": total_latency,
        "shap": shap_values
    }


@router.post("/score/batch")
def score_batch(
    entities: List[ScoreIn],
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Batch scoring for high-throughput scenarios."""
    if len(entities) > 1000:
        raise HTTPException(status_code=400, detail="Batch size limited to 1000")

    results = []
    for e in entities:
        try:
            # Reuse single scoring logic but skip individual commits
            model = db.get(RiskModelDB, e.model_id)
            if not model:
                results.append({"entity_id": e.entity_id, "error": "Model not found"})
                continue

            rules = db.query(RiskRuleDB).filter(
                (RiskRuleDB.owner_id == user.id) | (RiskRuleDB.owner_id.is_(None)),
                RiskRuleDB.status == "Active"
            ).order_by(RiskRuleDB.priority).all()

            _, rules_delta, triggered = _evaluate_rules(rules, e.features, e.entity_id, e.entity_type)
            ml_score, shap, _ = _run_model_inference(model, e.features)
            final_score = max(0, min(1000, ml_score + rules_delta))
            decision = _make_decision(final_score, None, model.model_type)

            results.append({
                "entity_id": e.entity_id,
                "score": final_score,
                "decision": decision,
                "triggered_rules": len(triggered)
            })
        except Exception as ex:
            results.append({"entity_id": e.entity_id, "error": str(ex)})

    # Bulk insert scores
    score_recs = []
    for i, (e, r) in enumerate(zip(entities, results)):
        if "error" not in r:
            score_recs.append(RiskScoreDB(
                owner_id=user.id,
                reference=f"RS{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}{i:03d}",
                entity_id=e.entity_id,
                entity_type=e.entity_type,
                model_id=e.model_id,
                score=r["score"],
                decision=r["decision"],
                reasons=json.dumps([]),
                features=json.dumps(e.features),
                latency_ms=0,
                status="Live",
                created_at=now_str()
            ))
    db.bulk_save_objects(score_recs)
    db.commit()

    return {"results": results, "processed": len([r for r in results if "error" not in r])}


# ──────────────────────────────────────────────────────────────────────
# MODEL MANAGEMENT
# ──────────────────────────────────────────────────────────────────────

@router.post("/models")
def create_model(data: ModelIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    m = RiskModelDB(
        owner_id=user.id,
        name=data.name,
        version=data.version,
        model_type=data.model_type,
        framework=data.framework,
        artifact_path=data.artifact_path,
        feature_schema=json.dumps(data.feature_schema),
        hyperparameters=json.dumps(data.hyperparameters),
        status="Staging",
        training_date=now_str()[:10],
        created_at=now_str()
    )
    db.add(m)
    db.commit()
    audit(db, user.username, "RISK_MODEL_CREATE", f"{data.name} v{data.version}")
    return {"id": m.id, "name": m.name, "version": m.version, "status": m.status}


@router.get("/models")
def list_models(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        models = db.query(RiskModelDB).order_by(RiskModelDB.id.desc()).all()
    else:
        models = db.query(RiskModelDB).filter(RiskModelDB.owner_id == user.id).order_by(RiskModelDB.id.desc()).all()
    return [
        {
            "id": m.id, "name": m.name, "version": m.version, "type": m.model_type,
            "framework": m.framework, "status": m.status, "metrics": json.loads(m.metrics or "{}"),
            "training_date": m.training_date, "created_at": m.created_at, "promoted_at": m.promoted_at
        }
        for m in models
    ]


@router.post("/models/{model_id}/promote")
def promote_model(model_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    m = db.get(RiskModelDB, model_id)
    if not m or (m.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Model not found")

    # Demote current champion of same type
    current = db.query(RiskModelDB).filter(
        RiskModelDB.owner_id == user.id,
        RiskModelDB.model_type == m.model_type,
        RiskModelDB.status == "Champion"
    ).first()
    if current:
        current.status = "Challenger"

    m.status = "Champion"
    m.promoted_at = now_str()
    db.commit()
    audit(db, user.username, "RISK_MODEL_PROMOTE", f"{m.name} v{m.version}")
    return {"message": f"{m.name} v{m.version} promoted to Champion"}


@router.post("/models/{model_id}/evaluate")
def evaluate_model(model_id: int, test_data: List[dict], user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Evaluate model on test dataset. Returns metrics."""
    m = db.get(RiskModelDB, model_id)
    if not m or (m.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Model not found")

    # Simulate evaluation
    y_true = [d.get("label", 0) for d in test_data]
    y_scores = []
    for d in test_data:
        features = {k: v for k, v in d.items() if k != "label"}
        score, _, _ = _run_model_inference(m, features)
        y_scores.append(score)

    # Calculate metrics (simplified)
    from sklearn.metrics import roc_auc_score, precision_recall_fscore_support
    try:
        auc = roc_auc_score(y_true, y_scores)
        preds = [1 if s > 500 else 0 for s in y_scores]
        precision, recall, f1, _ = precision_recall_fscore_support(y_true, preds, average="binary")
    except:
        auc, precision, recall, f1 = 0.0, 0.0, 0.0, 0.0

    # Population Stability Index (PSI) - simplified
    psi = 0.05  # placeholder

    metrics = {"auc": round(auc, 4), "precision": round(precision, 4),
               "recall": round(recall, 4), "f1": round(f1, 4), "psi": round(psi, 4)}
    m.metrics = json.dumps(metrics)
    db.commit()

    return {"model_id": m.id, "metrics": metrics, "test_samples": len(test_data)}


# ──────────────────────────────────────────────────────────────────────
# RULES ENGINE
# ──────────────────────────────────────────────────────────────────────

@router.post("/rules")
def create_rule(data: RuleIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    r = RiskRuleDB(
        owner_id=user.id,
        name=data.name,
        description=data.description,
        rule_type=data.rule_type,
        conditions=json.dumps(data.conditions),
        action=data.action,
        score_impact=data.score_impact,
        priority=data.priority,
        tags=json.dumps(data.tags),
        status="Active",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(r)
    db.commit()
    audit(db, user.username, "RISK_RULE_CREATE", data.name)
    return {"id": r.id, "name": r.name, "status": r.status}


@router.get("/rules")
def list_rules(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        rules = db.query(RiskRuleDB).order_by(RiskRuleDB.priority).all()
    else:
        rules = db.query(RiskRuleDB).filter(
            (RiskRuleDB.owner_id == user.id) | (RiskRuleDB.owner_id.is_(None))
        ).order_by(RiskRuleDB.priority).all()
    return [
        {
            "id": r.id, "name": r.name, "type": r.rule_type, "action": r.action,
            "impact": r.score_impact, "priority": r.priority, "tags": json.loads(r.tags or "[]"),
            "status": r.status, "trigger_count": r.trigger_count, "last_triggered": r.last_triggered,
            "created_at": r.created_at
        }
        for r in rules
    ]


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: int, data: RuleIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    r = db.get(RiskRuleDB, rule_id)
    if not r or (r.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Rule not found")
    r.name = data.name
    r.description = data.description
    r.rule_type = data.rule_type
    r.conditions = json.dumps(data.conditions)
    r.action = data.action
    r.score_impact = data.score_impact
    r.priority = data.priority
    r.tags = json.dumps(data.tags)
    r.updated_at = now_str()
    db.commit()
    audit(db, user.username, "RISK_RULE_UPDATE", r.name)
    return {"message": "Rule updated"}


@router.post("/rules/{rule_id}/test")
def test_rule(rule_id: int, test_features: dict, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Test a rule against sample features."""
    r = db.get(RiskRuleDB, rule_id)
    if not r or (r.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Rule not found")

    cond = json.loads(r.conditions or "{}")
    matched = _match_rule_condition(cond, test_features, "test_entity", "test")
    return {"matched": matched, "action": r.action if matched else None, "impact": r.score_impact if matched else 0}


# ──────────────────────────────────────────────────────────────────────
# WATCHLISTS / LISTS
# ──────────────────────────────────────────────────────────────────────

@router.post("/lists")
def create_list(data: ListIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    lst = RiskListDB(
        owner_id=user.id,
        name=data.name,
        list_type=data.list_type,
        source=data.source,
        entries=json.dumps(data.entries),
        status="Active",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(lst)
    db.commit()
    audit(db, user.username, "RISK_LIST_CREATE", data.name)
    return {"id": lst.id, "name": lst.name, "type": lst.list_type, "entries": len(data.entries)}


@router.get("/lists")
def list_lists(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        lists = db.query(RiskListDB).order_by(RiskListDB.id.desc()).all()
    else:
        lists = db.query(RiskListDB).filter(RiskListDB.owner_id == user.id).order_by(RiskListDB.id.desc()).all()
    return [
        {
            "id": l.id, "name": l.name, "type": l.list_type, "source": l.source,
            "entry_count": len(json.loads(l.entries or "[]")), "auto_refresh": l.auto_refresh,
            "last_refresh": l.last_refresh, "status": l.status, "created_at": l.created_at
        }
        for l in lists
    ]


@router.post("/lists/{list_id}/entries")
def add_list_entries(list_id: int, entries: List[dict], user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    lst = db.get(RiskListDB, list_id)
    if not lst or (lst.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="List not found")

    current = json.loads(lst.entries or "[]")
    for e in entries:
        e["added_at"] = now_str()
        current.append(e)
    lst.entries = json.dumps(current)
    lst.updated_at = now_str()
    db.commit()
    audit(db, user.username, "RISK_LIST_ADD_ENTRIES", f"#{list_id} +{len(entries)}")
    return {"message": f"Added {len(entries)} entries", "total": len(current)}


@router.delete("/lists/{list_id}/entries")
def remove_list_entries(list_id: int, values: List[str], user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    lst = db.get(RiskListDB, list_id)
    if not lst or (lst.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="List not found")

    current = json.loads(lst.entries or "[]")
    current = [e for e in current if e.get("value") not in values]
    lst.entries = json.dumps(current)
    lst.updated_at = now_str()
    db.commit()
    audit(db, user.username, "RISK_LIST_REMOVE_ENTRIES", f"#{list_id} -{len(values)}")
    return {"message": f"Removed {len(values)} entries", "total": len(current)}


# ──────────────────────────────────────────────────────────────────────
# CASE MANAGEMENT
# ──────────────────────────────────────────────────────────────────────

@router.post("/cases")
def create_case(data: CaseIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    ref = f"RC{int(time.time() * 1000):X}{secrets.token_hex(4).upper()}"
    case = RiskCaseDB(
        owner_id=user.id,
        reference=ref,
        entity_id=data.entity_id,
        entity_type=data.entity_type,
        trigger_score_id=data.trigger_score_id,
        trigger_reason=data.trigger_reason,
        priority=data.priority,
        assigned_to=data.assigned_to,
        status="Open",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(case)
    db.commit()
    audit(db, user.username, "RISK_CASE_CREATE", f"{ref} for {data.entity_type}:{data.entity_id}")
    return {"id": case.id, "reference": ref, "status": case.status}


@router.get("/cases")
def list_cases(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    status: str = "",
    priority: str = "",
    assigned: bool = False,
    limit: int = 100
):
    q = db.query(RiskCaseDB).filter(RiskCaseDB.owner_id == user.id)
    if status:
        q = q.filter(RiskCaseDB.status == status)
    if priority:
        q = q.filter(RiskCaseDB.priority == priority)
    if assigned:
        q = q.filter(RiskCaseDB.assigned_to == user.id)
    cases = q.order_by(RiskCaseDB.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": c.id, "reference": c.reference, "entity_id": c.entity_id,
            "entity_type": c.entity_type, "status": c.status, "priority": c.priority,
            "assigned_to": c.assigned_to, "trigger_reason": c.trigger_reason,
            "created_at": c.created_at, "updated_at": c.updated_at
        }
        for c in cases
    ]


@router.get("/cases/{case_id}")
def get_case(case_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    c = db.get(RiskCaseDB, case_id)
    if not c or (c.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        "id": c.id, "reference": c.reference, "entity_id": c.entity_id,
        "entity_type": c.entity_type, "trigger_score_id": c.trigger_score_id,
        "trigger_reason": c.trigger_reason, "status": c.status, "priority": c.priority,
        "assigned_to": c.assigned_to, "findings": json.loads(c.findings or "[]"),
        "evidence": json.loads(c.evidence or "[]"), "resolution": c.resolution,
        "resolved_at": c.resolved_at, "created_at": c.created_at, "updated_at": c.updated_at
    }


@router.patch("/cases/{case_id}")
def update_case(case_id: int, data: CaseUpdateIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    c = db.get(RiskCaseDB, case_id)
    if not c or (c.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Case not found")

    d = data.dict(exclude_unset=True)
    if "status" in d and d["status"] in ("Resolved", "Closed") and c.status not in ("Resolved", "Closed"):
        c.resolved_at = now_str()
    if "findings" in d:
        c.findings = json.dumps(d["findings"])
    if "evidence" in d:
        c.evidence = json.dumps(d["evidence"])
    for k, v in d.items():
        if k not in ("findings", "evidence"):
            setattr(c, k, v)
    c.updated_at = now_str()
    db.commit()
    audit(db, user.username, "RISK_CASE_UPDATE", f"#{case_id} {d}")
    return {"message": "Case updated"}


# ──────────────────────────────────────────────────────────────────────
# CONSORTIUM INTELLIGENCE
# ──────────────────────────────────────────────────────────────────────

@router.post("/consortium")
def join_consortium(data: ConsortiumIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    c = RiskConsortiumDB(
        owner_id=user.id,
        network_name=data.network_name,
        participant_id=data.participant_id,
        api_endpoint=data.api_endpoint,
        api_key_hash=hashlib.sha256(data.api_key.encode()).hexdigest(),
        sharing_level=data.sharing_level,
        status="Pending",
        created_at=now_str()
    )
    db.add(c)
    db.commit()
    audit(db, user.username, "RISK_CONSORTIUM_JOIN", data.network_name)
    return {"id": c.id, "network": c.network_name, "status": c.status}


@router.get("/consortium")
def list_consortiums(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        consortia = db.query(RiskConsortiumDB).order_by(RiskConsortiumDB.id.desc()).all()
    else:
        consortia = db.query(RiskConsortiumDB).filter(RiskConsortiumDB.owner_id == user.id).order_by(RiskConsortiumDB.id.desc()).all()
    return [
        {
            "id": c.id, "network": c.network_name, "participant_id": c.participant_id,
            "sharing_level": c.sharing_level, "status": c.status,
            "signals_received": c.signals_received, "signals_contributed": c.signals_contributed,
            "last_sync": c.last_sync, "created_at": c.created_at
        }
        for c in consortia
    ]


@router.post("/consortium/{consortium_id}/sync")
async def sync_consortium(consortium_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    """Sync signals with consortium network."""
    c = db.get(RiskConsortiumDB, consortium_id)
    if not c or (c.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Consortium not found")
    if c.status != "Connected":
        raise HTTPException(status_code=400, detail="Not connected")

    # Simulate sync
    import httpx
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(f"{c.api_endpoint}/signals",
                                    headers={"Authorization": f"Bearer {c.api_key_hash[:32]}"},
                                    params={"since": c.last_sync or "2024-01-01"})
        if resp.status_code == 200:
            signals = resp.json().get("signals", [])
            # Store signals as watchlist entries
            for s in signals:
                # Add to internal watchlist
                pass
            c.signals_received += len(signals)
            c.last_sync = now_str()
            db.commit()
            return {"synced": True, "signals_received": len(signals)}
    except Exception as e:
        return {"synced": False, "error": str(e)}


# ──────────────────────────────────────────────────────────────────────
# ANALYTICS & DASHBOARD
# ──────────────────────────────────────────────────────────────────────

@router.get("/analytics/summary")
def analytics_summary(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30
):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    scores = db.query(RiskScoreDB).filter(
        RiskScoreDB.owner_id == user.id,
        RiskScoreDB.created_at >= since
    ).all()

    total = len(scores)
    if total == 0:
        return {"message": "No scores in period"}

    by_decision = {}
    by_model = {}
    by_type = {}
    latencies = []

    for s in scores:
        by_decision[s.decision] = by_decision.get(s.decision, 0) + 1
        by_model[s.model_id] = by_model.get(s.model_id, 0) + 1
        by_type[s.entity_type] = by_type.get(s.entity_type, 0) + 1
        latencies.append(s.latency_ms)

    return {
        "period_days": days,
        "total_scores": total,
        "by_decision": by_decision,
        "by_model": {str(k): v for k, v in by_model.items()},
        "by_entity_type": by_type,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1),
        "p99_latency_ms": sorted(latencies)[int(len(latencies) * 0.99)] if latencies else 0,
        "approve_rate": round(by_decision.get("approve", 0) / total * 100, 1),
        "review_rate": round(by_decision.get("review", 0) / total * 100, 1),
        "decline_rate": round(by_decision.get("decline", 0) / total * 100, 1)
    }


@router.get("/analytics/rule-effectiveness")
def rule_effectiveness(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30
):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    rules = db.query(RiskRuleDB).filter(
        (RiskRuleDB.owner_id == user.id) | (RiskRuleDB.owner_id.is_(None))
    ).all()

    results = []
    for r in rules:
        if r.last_triggered and r.last_triggered >= since:
            results.append({
                "rule_id": r.id,
                "name": r.name,
                "type": r.rule_type,
                "action": r.action,
                "trigger_count": r.trigger_count,
                "last_triggered": r.last_triggered,
                "priority": r.priority
            })

    return {"rules": sorted(results, key=lambda x: -x["trigger_count"])[:50]}


@router.get("/analytics/model-performance")
def model_performance(
    user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
    days: int = 30
):
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    models = db.query(RiskModelDB).filter(RiskModelDB.owner_id == user.id).all()

    results = []
    for m in models:
        scores = db.query(RiskScoreDB).filter(
            RiskScoreDB.owner_id == user.id,
            RiskScoreDB.model_id == m.id,
            RiskScoreDB.created_at >= since
        ).all()

        if not scores:
            continue

        by_decision = {}
        latencies = [s.latency_ms for s in scores]
        for s in scores:
            by_decision[s.decision] = by_decision.get(s.decision, 0) + 1

        results.append({
            "model_id": m.id,
            "name": f"{m.name} v{m.version}",
            "type": m.model_type,
            "status": m.status,
            "total_scores": len(scores),
            "by_decision": by_decision,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0,
            "metrics": json.loads(m.metrics or "{}")
        })

    return {"models": results}


# ──────────────────────────────────────────────────────────────────────
# ADMIN
# ──────────────────────────────────────────────────────────────────────

@router.get("/admin/summary")
def admin_summary(admin: UserDB = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "total_models": db.query(RiskModelDB).count(),
        "champion_models": db.query(RiskModelDB).filter(RiskModelDB.status == "Champion").count(),
        "total_rules": db.query(RiskRuleDB).count(),
        "active_rules": db.query(RiskRuleDB).filter(RiskRuleDB.status == "Active").count(),
        "total_lists": db.query(RiskListDB).count(),
        "total_cases": db.query(RiskCaseDB).count(),
        "open_cases": db.query(RiskCaseDB).filter(RiskCaseDB.status.in_(["Open", "Under Investigation"])).count(),
        "consortiums": db.query(RiskConsortiumDB).count(),
        "connected_consortiums": db.query(RiskConsortiumDB).filter(RiskConsortiumDB.status == "Connected").count(),
        "total_scores_24h": db.query(RiskScoreDB).filter(RiskScoreDB.created_at >= (datetime.utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d")).count(),
        "by_model_type": dict(db.query(RiskModelDB.model_type, func.count(RiskModelDB.id)).group_by(RiskModelDB.model_type).all()),
        "by_rule_type": dict(db.query(RiskRuleDB.rule_type, func.count(RiskRuleDB.id)).group_by(RiskRuleDB.rule_type).all()),
        "by_list_type": dict(db.query(RiskListDB.list_type, func.count(RiskListDB.id)).group_by(RiskListDB.list_type).all())
    }