"""
RMG LedgerCore API - Immutable audit ledger for regulated financial infrastructure.
Multi-party consensus, regulatory reporting, asset tokenization, privacy-preserving transactions.
"""
import hashlib
import json
import secrets
import time
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Session

from main import Base, UserDB, audit, client_ip, engine, get_current_user, get_db, now_str, require_admin, rate_hit, rate_ok

router = APIRouter(prefix="/api/ledgercore", tags=["LedgerCore"])


# ──────────────────────────────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────────────────────────────

class LedgerNetworkDB(Base):
    """Consortium ledger network: participants, consensus params, governance."""
    __tablename__ = "ledger_networks"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    consensus = Column(String, default="BFT")  # BFT | PoS
    validator_count = Column(Integer, default=4)
    block_time_ms = Column(Integer, default=500)
    governance_threshold = Column(Float, default=0.67)
    status = Column(String, default="Provisioning")  # Provisioning | Active | Paused | Decommissioned
    created_at = Column(String)
    updated_at = Column(String)


class LedgerParticipantDB(Base):
    """Network participants (validator nodes)."""
    __tablename__ = "ledger_participants"
    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("ledger_networks.id"), index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    name = Column(String)
    endpoint = Column(String)  # host:port for consensus
    pub_key = Column(String)   # validator public key
    stake = Column(Float, default=0.0)
    status = Column(String, default="Pending")  # Pending | Active | Jailed | Removed
    joined_at = Column(String)
    __table_args__ = (UniqueConstraint("network_id", "endpoint", name="uq_network_endpoint"),)


class LedgerAssetDB(Base):
    """Assets issued on the ledger: tokens, stablecoins, CBDCs, securities."""
    __tablename__ = "ledger_assets"
    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("ledger_networks.id"), index=True)
    creator_id = Column(Integer, ForeignKey("users.id"))
    symbol = Column(String, index=True)
    name = Column(String)
    standard = Column(String)  # ERC20 | ERC1400 | FA2 | Custom
    decimals = Column(Integer, default=18)
    total_supply = Column(Float, default=0.0)
    asset_metadata = Column(Text, default="{}")  # JSON: issuer, jurisdiction, compliance rules
    status = Column(String, default="Active")  # Active | Frozen | Redeemed
    created_at = Column(String)


class LedgerTransactionDB(Base):
    """Immutable transaction log (append-only, cryptographically chained)."""
    __tablename__ = "ledger_transactions"
    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("ledger_networks.id"), index=True)
    block_height = Column(Integer, index=True)
    tx_hash = Column(String, unique=True, index=True)
    prev_hash = Column(String)
    merkle_root = Column(String)
    sender = Column(String)
    receiver = Column(String)
    asset_id = Column(Integer, ForeignKey("ledger_assets.id"))
    amount = Column(Float)
    payload = Column(Text, default="{}")  # JSON: memo, compliance data, ZK proof
    status = Column(String, default="Finalized")  # Finalized | Reverted
    created_at = Column(String, index=True)


class LedgerGovernanceDB(Base):
    """On-chain governance proposals and votes."""
    __tablename__ = "ledger_governance"
    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("ledger_networks.id"), index=True)
    proposer_id = Column(Integer, ForeignKey("users.id"))
    title = Column(String)
    description = Column(Text)
    proposal_type = Column(String)  # ParameterChange | Upgrade | Emergency | Treasury
    changes = Column(Text)  # JSON: parameter changes
    voting_start = Column(String)
    voting_end = Column(String)
    quorum = Column(Float, default=0.67)
    status = Column(String, default="Voting")  # Voting | Passed | Rejected | Executed | Expired
    votes_for = Column(Float, default=0.0)
    votes_against = Column(Float, default=0.0)
    created_at = Column(String)
    executed_at = Column(String, nullable=True)


Base.metadata.create_all(bind=engine)


# ──────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS
# ──────────────────────────────────────────────────────────────────────

class NetworkIn(BaseModel):
    name: str
    consensus: str = "BFT"
    validator_count: int = 4
    block_time_ms: int = 500
    governance_threshold: float = 0.67


class ParticipantIn(BaseModel):
    name: str
    endpoint: str
    pub_key: str
    stake: float = 0.0


class AssetIn(BaseModel):
    symbol: str
    name: str
    standard: str = "ERC20"
    decimals: int = 18
    metadata: dict = {}


class TransferIn(BaseModel):
    asset_id: int
    receiver: str
    amount: float
    memo: str = ""


class ProposalIn(BaseModel):
    title: str
    description: str
    proposal_type: str  # ParameterChange | Upgrade | Emergency | Treasury
    changes: dict
    voting_duration_hours: int = 72


class VoteIn(BaseModel):
    proposal_id: int
    support: bool  # true = for, false = against
    voting_power: float


# ──────────────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────────────

def _hash_block(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def _tx_hash(network_id: int, block_height: int, sender: str, receiver: str, amount: float, ts: str) -> str:
    raw = f"{network_id}:{block_height}:{sender}:{receiver}:{amount}:{ts}"
    return _hash_block(raw)


def _require_network_admin(db: Session, network_id: int, user: UserDB):
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")
    if net.owner_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Not network owner")
    return net


def _get_participant(db: Session, network_id: int, user: UserDB):
    p = db.query(LedgerParticipantDB).filter(
        LedgerParticipantDB.network_id == network_id,
        LedgerParticipantDB.user_id == user.id
    ).first()
    if not p:
        raise HTTPException(status_code=403, detail="Not a participant in this network")
    if p.status != "Active":
        raise HTTPException(status_code=403, detail="Participant not active")
    return p


# ──────────────────────────────────────────────────────────────────────
# NETWORK MANAGEMENT
# ──────────────────────────────────────────────────────────────────────

@router.post("/networks")
def create_network(data: NetworkIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if db.query(LedgerNetworkDB).filter(LedgerNetworkDB.name == data.name).first():
        raise HTTPException(status_code=400, detail="Network name already exists")
    if data.consensus not in ("BFT", "PoS"):
        raise HTTPException(status_code=400, detail="Consensus must be BFT or PoS")
    if data.validator_count < 4 or data.validator_count > 50:
        raise HTTPException(status_code=400, detail="Validator count 4-50")
    if not 0.5 < data.governance_threshold <= 1.0:
        raise HTTPException(status_code=400, detail="Governance threshold 0.5-1.0")

    net = LedgerNetworkDB(
        name=data.name,
        owner_id=user.id,
        consensus=data.consensus,
        validator_count=data.validator_count,
        block_time_ms=data.block_time_ms,
        governance_threshold=data.governance_threshold,
        status="Provisioning",
        created_at=now_str(),
        updated_at=now_str()
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    # Add creator as first participant
    part = LedgerParticipantDB(
        network_id=net.id,
        user_id=user.id,
        name=f"{user.first_name} {user.last_name}",
        endpoint="localhost:26656",
        pub_key=secrets.token_hex(32),
        stake=1000000.0,
        status="Active",
        joined_at=now_str()
    )
    db.add(part)
    db.commit()

    audit(db, user.username, "LEDGER_NETWORK_CREATE", net.name)
    return {"id": net.id, "name": net.name, "status": net.status, "participant_id": part.id}


@router.get("/networks")
def list_networks(user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        nets = db.query(LedgerNetworkDB).order_by(LedgerNetworkDB.id.desc()).all()
    else:
        # Networks user owns or participates in
        owned = db.query(LedgerNetworkDB).filter(LedgerNetworkDB.owner_id == user.id).all()
        participant_nets = db.query(LedgerNetworkDB).join(LedgerParticipantDB).filter(
            LedgerParticipantDB.user_id == user.id
        ).all()
        nets = {n.id: n for n in owned + participant_nets}.values()

    return [
        {
            "id": n.id, "name": n.name, "consensus": n.consensus,
            "validator_count": n.validator_count, "block_time_ms": n.block_time_ms,
            "governance_threshold": n.governance_threshold, "status": n.status,
            "participants": db.query(LedgerParticipantDB).filter(LedgerParticipantDB.network_id == n.id).count(),
            "assets": db.query(LedgerAssetDB).filter(LedgerAssetDB.network_id == n.id).count(),
            "created_at": n.created_at, "updated_at": n.updated_at
        }
        for n in nets
    ]


@router.get("/networks/{network_id}")
def get_network(network_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")
    if net.owner_id != user.id and user.role != "admin":
        # Check if user is participant
        part = db.query(LedgerParticipantDB).filter(
            LedgerParticipantDB.network_id == network_id,
            LedgerParticipantDB.user_id == user.id
        ).first()
        if not part:
            raise HTTPException(status_code=403, detail="Not a participant")

    participants = db.query(LedgerParticipantDB).filter(LedgerParticipantDB.network_id == network_id).all()
    assets = db.query(LedgerAssetDB).filter(LedgerAssetDB.network_id == network_id).all()
    recent_tx = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).order_by(LedgerTransactionDB.id.desc()).limit(20).all()

    return {
        "network": {
            "id": net.id, "name": net.name, "consensus": net.consensus,
            "validator_count": net.validator_count, "block_time_ms": net.block_time_ms,
            "governance_threshold": net.governance_threshold, "status": net.status,
            "owner": net.owner_id, "created_at": net.created_at, "updated_at": net.updated_at
        },
        "participants": [
            {"id": p.id, "name": p.name, "endpoint": p.endpoint, "pub_key": p.pub_key[:16] + "...",
             "stake": p.stake, "status": p.status, "joined_at": p.joined_at}
            for p in participants
        ],
        "assets": [
            {"id": a.id, "symbol": a.symbol, "name": a.name, "standard": a.standard,
             "decimals": a.decimals, "total_supply": a.total_supply, "status": a.status}
            for a in assets
        ],
        "recent_transactions": [
            {"hash": t.tx_hash[:16] + "...", "block": t.block_height, "sender": t.sender[:16] + "...",
             "receiver": t.receiver[:16] + "...", "asset": t.asset_id, "amount": t.amount, "at": t.created_at}
            for t in recent_tx
        ]
    }


@router.patch("/networks/{network_id}")
def update_network(network_id: int, data: NetworkIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = _require_network_admin(db, network_id, user)
    net.consensus = data.consensus
    net.validator_count = data.validator_count
    net.block_time_ms = data.block_time_ms
    net.governance_threshold = data.governance_threshold
    net.updated_at = now_str()
    db.commit()
    audit(db, user.username, "LEDGER_NETWORK_UPDATE", net.name)
    return {"message": "Network updated"}


# ──────────────────────────────────────────────────────────────────────
# PARTICIPANTS
# ──────────────────────────────────────────────────────────────────────

@router.post("/networks/{network_id}/participants")
def add_participant(network_id: int, data: ParticipantIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = _require_network_admin(db, network_id, user)
    if db.query(LedgerParticipantDB).filter(
        LedgerParticipantDB.network_id == network_id,
        LedgerParticipantDB.endpoint == data.endpoint
    ).first():
        raise HTTPException(status_code=400, detail="Endpoint already registered")

    p = LedgerParticipantDB(
        network_id=network_id,
        user_id=None,  # external participant
        name=data.name,
        endpoint=data.endpoint,
        pub_key=data.pub_key,
        stake=data.stake,
        status="Pending",
        joined_at=now_str()
    )
    db.add(p)
    db.commit()
    audit(db, user.username, "LEDGER_PARTICIPANT_ADD", f"{net.name} -> {data.name}")
    return {"id": p.id, "name": p.name, "status": p.status}


@router.patch("/networks/{network_id}/participants/{participant_id}")
def update_participant(network_id: int, participant_id: int, data: ParticipantIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_network_admin(db, network_id, user)
    p = db.get(LedgerParticipantDB, participant_id)
    if not p or p.network_id != network_id:
        raise HTTPException(status_code=404, detail="Participant not found")
    p.name = data.name
    p.endpoint = data.endpoint
    p.pub_key = data.pub_key
    p.stake = data.stake
    db.commit()
    audit(db, user.username, "LEDGER_PARTICIPANT_UPDATE", f"#{participant_id}")
    return {"message": "Updated"}


@router.post("/networks/{network_id}/participants/{participant_id}/activate")
def activate_participant(network_id: int, participant_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_network_admin(db, network_id, user)
    p = db.get(LedgerParticipantDB, participant_id)
    if not p or p.network_id != network_id:
        raise HTTPException(status_code=404, detail="Participant not found")
    p.status = "Active"
    db.commit()
    audit(db, user.username, "LEDGER_PARTICIPANT_ACTIVATE", f"#{participant_id}")
    return {"message": "Participant activated"}


# ──────────────────────────────────────────────────────────────────────
# ASSETS
# ──────────────────────────────────────────────────────────────────────

@router.post("/networks/{network_id}/assets")
def create_asset(network_id: int, data: AssetIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_network_admin(db, network_id, user)
    if db.query(LedgerAssetDB).filter(
        LedgerAssetDB.network_id == network_id,
        LedgerAssetDB.symbol == data.symbol.upper()
    ).first():
        raise HTTPException(status_code=400, detail="Symbol already exists on this network")

    a = LedgerAssetDB(
        network_id=network_id,
        creator_id=user.id,
        symbol=data.symbol.upper(),
        name=data.name,
        standard=data.standard,
        decimals=data.decimals,
        total_supply=0.0,
        asset_metadata=json.dumps(data.metadata),
        status="Active",
        created_at=now_str()
    )
    db.add(a)
    db.commit()
    audit(db, user.username, "LEDGER_ASSET_CREATE", f"{a.symbol} on network {network_id}")
    return {"id": a.id, "symbol": a.symbol, "name": a.name, "standard": a.standard}


@router.get("/networks/{network_id}/assets")
def list_assets(network_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")
    if net.owner_id != user.id and user.role != "admin":
        part = db.query(LedgerParticipantDB).filter(
            LedgerParticipantDB.network_id == network_id,
            LedgerParticipantDB.user_id == user.id
        ).first()
        if not part:
            raise HTTPException(status_code=403, detail="Not a participant")

    assets = db.query(LedgerAssetDB).filter(LedgerAssetDB.network_id == network_id).all()
    return [
        {
            "id": a.id, "symbol": a.symbol, "name": a.name, "standard": a.standard,
            "decimals": a.decimals, "total_supply": a.total_supply, "status": a.status,
            "metadata": json.loads(a.asset_metadata or "{}"), "created_at": a.created_at
        }
        for a in assets
    ]


@router.post("/networks/{network_id}/assets/{asset_id}/mint")
def mint_asset(network_id: int, asset_id: int, data: TransferIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_network_admin(db, network_id, user)
    asset = db.get(LedgerAssetDB, asset_id)
    if not asset or asset.network_id != network_id:
        raise HTTPException(status_code=404, detail="Asset not found")

    # Simulate minting transaction
    block_height = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).count() + 1

    tx_hash = _tx_hash(network_id, block_height, "SYSTEM_MINT", data.receiver, data.amount, now_str())
    prev = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).order_by(LedgerTransactionDB.id.desc()).first()
    prev_hash = prev.tx_hash if prev else "0" * 64

    tx = LedgerTransactionDB(
        network_id=network_id,
        block_height=block_height,
        tx_hash=tx_hash,
        prev_hash=prev_hash,
        merkle_root=_hash_block(f"{tx_hash}{data.amount}{data.receiver}"),
        sender="SYSTEM_MINT",
        receiver=data.receiver,
        asset_id=asset_id,
        amount=data.amount,
        payload=json.dumps({"memo": data.memo, "type": "mint"}),
        status="Finalized",
        created_at=now_str()
    )
    db.add(tx)
    asset.total_supply += data.amount
    db.commit()

    audit(db, user.username, "LEDGER_MINT", f"{asset.symbol} {data.amount} -> {data.receiver}")
    return {"tx_hash": tx_hash, "block": block_height, "new_supply": asset.total_supply}


@router.post("/networks/{network_id}/transfer")
def transfer_asset(network_id: int, data: TransferIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _get_participant(db, network_id, user)  # must be active participant
    asset = db.get(LedgerAssetDB, data.asset_id)
    if not asset or asset.network_id != network_id:
        raise HTTPException(status_code=404, detail="Asset not found")

    block_height = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).count() + 1

    tx_hash = _tx_hash(network_id, block_height, user.username, data.receiver, data.amount, now_str())
    prev = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).order_by(LedgerTransactionDB.id.desc()).first()
    prev_hash = prev.tx_hash if prev else "0" * 64

    tx = LedgerTransactionDB(
        network_id=network_id,
        block_height=block_height,
        tx_hash=tx_hash,
        prev_hash=prev_hash,
        merkle_root=_hash_block(f"{tx_hash}{data.amount}{data.receiver}"),
        sender=user.username,
        receiver=data.receiver,
        asset_id=data.asset_id,
        amount=data.amount,
        payload=json.dumps({"memo": data.memo, "type": "transfer"}),
        status="Finalized",
        created_at=now_str()
    )
    db.add(tx)
    db.commit()

    audit(db, user.username, "LEDGER_TRANSFER", f"{asset.symbol} {data.amount} -> {data.receiver}")
    return {"tx_hash": tx_hash, "block": block_height, "status": "Finalized"}


# ──────────────────────────────────────────────────────────────────────
# GOVERNANCE
# ──────────────────────────────────────────────────────────────────────

@router.post("/networks/{network_id}/proposals")
def create_proposal(network_id: int, data: ProposalIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _get_participant(db, network_id, user)
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")

    voting_start = now_str()
    from datetime import timedelta
    voting_end = (datetime.utcnow() + timedelta(hours=data.voting_duration_hours)).strftime("%Y-%m-%d %H:%M:%S")

    prop = LedgerGovernanceDB(
        network_id=network_id,
        proposer_id=user.id,
        title=data.title,
        description=data.description,
        proposal_type=data.proposal_type,
        changes=json.dumps(data.changes),
        voting_start=voting_start,
        voting_end=voting_end,
        quorum=net.governance_threshold,
        status="Voting",
        created_at=now_str()
    )
    db.add(prop)
    db.commit()
    audit(db, user.username, "LEDGER_PROPOSAL_CREATE", f"#{prop.id} {data.title}")
    return {"id": prop.id, "title": prop.title, "status": prop.status, "voting_end": voting_end}


@router.get("/networks/{network_id}/proposals")
def list_proposals(network_id: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _get_participant(db, network_id, user)
    proposals = db.query(LedgerGovernanceDB).filter(
        LedgerGovernanceDB.network_id == network_id
    ).order_by(LedgerGovernanceDB.id.desc()).all()
    return [
        {
            "id": p.id, "title": p.title, "type": p.proposal_type,
            "voting_start": p.voting_start, "voting_end": p.voting_end,
            "quorum": p.quorum, "status": p.status,
            "votes_for": p.votes_for, "votes_against": p.votes_against,
            "created_at": p.created_at, "executed_at": p.executed_at
        }
        for p in proposals
    ]


@router.post("/networks/{network_id}/proposals/{proposal_id}/vote")
def vote_proposal(network_id: int, proposal_id: int, data: VoteIn, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    _get_participant(db, network_id, user)
    prop = db.get(LedgerGovernanceDB, proposal_id)
    if not prop or prop.network_id != network_id:
        raise HTTPException(status_code=404, detail="Proposal not found")
    if prop.status != "Voting":
        raise HTTPException(status_code=400, detail="Proposal not in voting period")
    if prop.voting_end < now_str():
        prop.status = "Expired"
        db.commit()
        raise HTTPException(status_code=400, detail="Voting period ended")

    # Simple voting: weight = participant stake
    part = db.query(LedgerParticipantDB).filter(
        LedgerParticipantDB.network_id == network_id,
        LedgerParticipantDB.user_id == user.id
    ).first()
    weight = part.stake if part else data.voting_power

    if data.support:
        prop.votes_for += weight
    else:
        prop.votes_against += weight

    total = prop.votes_for + prop.votes_against
    if total > 0 and prop.votes_for / total >= prop.quorum:
        prop.status = "Passed"
    elif total > 0 and prop.votes_against / total >= (1 - prop.quorum):
        prop.status = "Rejected"

    db.commit()
    audit(db, user.username, "LEDGER_VOTE", f"#{proposal_id} {'for' if data.support else 'against'}")
    return {"status": prop.status, "votes_for": prop.votes_for, "votes_against": prop.votes_against}


# ──────────────────────────────────────────────────────────────────────
# EXPLORER / READ-ONLY
# ──────────────────────────────────────────────────────────────────────

@router.get("/networks/{network_id}/transactions")
def list_transactions(network_id: int, limit: int = 100, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")
    if net.owner_id != user.id and user.role != "admin":
        part = db.query(LedgerParticipantDB).filter(
            LedgerParticipantDB.network_id == network_id,
            LedgerParticipantDB.user_id == user.id
        ).first()
        if not part:
            raise HTTPException(status_code=403, detail="Not a participant")

    txs = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id
    ).order_by(LedgerTransactionDB.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "hash": t.tx_hash, "block": t.block_height, "sender": t.sender,
            "receiver": t.receiver, "asset_id": t.asset_id, "amount": t.amount,
            "payload": json.loads(t.payload or "{}"), "status": t.status, "at": t.created_at
        }
        for t in txs
    ]


@router.get("/networks/{network_id}/blocks/{block_height}")
def get_block(network_id: int, block_height: int, user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    net = db.get(LedgerNetworkDB, network_id)
    if not net:
        raise HTTPException(status_code=404, detail="Network not found")
    if net.owner_id != user.id and user.role != "admin":
        part = db.query(LedgerParticipantDB).filter(
            LedgerParticipantDB.network_id == network_id,
            LedgerParticipantDB.user_id == user.id
        ).first()
        if not part:
            raise HTTPException(status_code=403, detail="Not a participant")

    txs = db.query(LedgerTransactionDB).filter(
        LedgerTransactionDB.network_id == network_id,
        LedgerTransactionDB.block_height == block_height
    ).all()
    return {
        "height": block_height,
        "tx_count": len(txs),
        "transactions": [
            {"hash": t.tx_hash, "sender": t.sender, "receiver": t.receiver,
             "asset_id": t.asset_id, "amount": t.amount}
            for t in txs
        ]
    }


# ──────────────────────────────────────────────────────────────────────
# ADMIN OVERVIEW
# ──────────────────────────────────────────────────────────────────────

@router.get("/admin/summary")
def admin_summary(admin: UserDB = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "networks": db.query(LedgerNetworkDB).count(),
        "active_networks": db.query(LedgerNetworkDB).filter(LedgerNetworkDB.status == "Active").count(),
        "total_participants": db.query(LedgerParticipantDB).count(),
        "active_participants": db.query(LedgerParticipantDB).filter(LedgerParticipantDB.status == "Active").count(),
        "assets_issued": db.query(LedgerAssetDB).count(),
        "total_transactions": db.query(LedgerTransactionDB).count(),
        "governance_proposals": db.query(LedgerGovernanceDB).count(),
        "by_consensus": dict(db.query(LedgerNetworkDB.consensus, func.count(LedgerNetworkDB.id))
                             .group_by(LedgerNetworkDB.consensus).all())
    }