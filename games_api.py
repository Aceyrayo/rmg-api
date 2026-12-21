"""
RMG Gaming Backend — handles ReezGames and ClutchCo game logic,
user libraries, gaming profiles, created projects, and creator APIs.
"""
import hashlib
import secrets
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.requests import Request as FastAPIRequest
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Session

from main import Base, UserDB, get_db, get_current_user, now_str, client_ip, rate_ok, rate_hit, require_module_access

router = APIRouter(prefix="/api/games", tags=["gaming"])

GAME_CATALOG = [
    {
        "slug": "memory-match",
        "title": "Memory Match",
        "brand": "ReezGames",
        "genre": "Puzzle",
        "free": True,
        "version": "1.0.0",
    },
    {
        "slug": "neon-reflex",
        "title": "Neon Reflex",
        "brand": "ReezGames",
        "genre": "Arcade",
        "free": True,
        "version": "1.0.0",
    },
    {
        "slug": "color-blitz",
        "title": "Color Blitz",
        "brand": "ReezGames",
        "genre": "Reflex",
        "free": True,
        "version": "1.0.0",
    },
]


# ------------------------------------------------------------------ DATABASE MODELS
class GameScoreDB(Base):
    """Leaderboard entries for every game in every studio."""
    __tablename__ = "game_scores"
    id = Column(Integer, primary_key=True, index=True)
    brand = Column(String, index=True)            # "ReezGames" or "ClutchCo"
    game_name = Column(String, index=True)        # e.g. "Memory Match", "Neon Reflex"
    player_name = Column(String)
    score = Column(Integer)
    created_at = Column(String)


class StudioFeedbackDB(Base):
    """Player feedback routed to the correct studio."""
    __tablename__ = "studio_feedback"
    id = Column(Integer, primary_key=True, index=True)
    studio = Column(String, index=True)
    feedback = Column(Text)
    email = Column(String, nullable=True)
    created_at = Column(String)


class UserGameDB(Base):
    """Games added or downloaded into a user's personal library."""
    __tablename__ = "user_games"
    __table_args__ = (UniqueConstraint("user_id", "game_slug", name="uq_user_game"),)
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    game_slug = Column(String, index=True)
    brand = Column(String)
    downloaded = Column(Integer, default=0)
    added_at = Column(String)


class GamingProfileDB(Base):
    """Per-user gaming account profile."""
    __tablename__ = "gaming_profiles"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, unique=True, index=True)
    gamer_tag = Column(String, unique=True, index=True)
    bio = Column(String, default="")
    favorite_studio = Column(String, default="ReezGames")
    created_at = Column(String)
    updated_at = Column(String)


class CreatedGameProjectDB(Base):
    """Games and engine projects created by a logged-in gamer/creator."""
    __tablename__ = "gaming_projects"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    title = Column(String)
    engine = Column(String, default="Reez Engine")
    genre = Column(String, default="Arcade")
    status = Column(String, default="Draft")  # Draft | Published
    notes = Column(Text, default="")
    created_at = Column(String)


class CreatorApiKeyDB(Base):
    """API keys scoped to game creators for publishing and game integrations."""
    __tablename__ = "gaming_creator_keys"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    label = Column(String)
    prefix = Column(String)
    key_hash = Column(String)
    status = Column(String, default="Active")  # Active | Revoked
    created_at = Column(String)


# ------------------------------------------------------------------ PYDANTIC MODELS
class ScoreIn(BaseModel):
    brand: str
    game_name: str
    player_name: str
    score: int


class ScoreOut(BaseModel):
    rank: int
    player_name: str
    score: int
    game_name: str
    date: str


class FeedbackIn(BaseModel):
    studio: str
    feedback: str
    email: str = ""


class LibraryAddIn(BaseModel):
    mark_downloaded: bool = False


class GamingAccountIn(BaseModel):
    gamer_tag: str
    bio: str = ""
    favorite_studio: str = "ReezGames"


class GameProjectIn(BaseModel):
    title: str
    engine: str = "Reez Engine"
    genre: str = "Arcade"
    status: str = "Draft"
    notes: str = ""


class CreatorKeyIn(BaseModel):
    label: str


# ------------------------------------------------------------------ HELPERS
def require_gaming_profile(user: UserDB, db: Session) -> GamingProfileDB:
    profile = db.query(GamingProfileDB).filter(GamingProfileDB.user_id == user.id).first()
    if not profile:
        raise HTTPException(status_code=403, detail="Gaming account setup required")
    return profile


# ------------------------------------------------------------------ LEADERBOARD & FEEDBACK
@router.post("/score")
def submit_score(data: ScoreIn, request: Request, db: Session = Depends(get_db)):
    """Record a new player score for a game."""
    if data.brand not in ("ReezGames", "ClutchCo"):
        raise HTTPException(status_code=400, detail="Unknown studio brand")

    ip = client_ip(request)
    if not rate_ok(f"score:{ip}", 20, 60):
        raise HTTPException(status_code=429, detail="Too many score submissions. Please slow down.")
    rate_hit(f"score:{ip}")

    name = data.player_name.strip()[:50] or "Anonymous Player"
    rec = GameScoreDB(
        brand=data.brand,
        game_name=data.game_name.strip()[:80] or "Memory Match",
        player_name=name,
        score=data.score,
        created_at=now_str(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {"status": "success", "message": "Score recorded!", "id": rec.id}


@router.get("/leaderboard", response_model=list[ScoreOut])
def get_leaderboard(
    brand: str,
    game_name: str = "",
    limit: int = 10,
    db: Session = Depends(get_db),
):
    """Return top scores for a studio (and optional game)."""
    if brand not in ("ReezGames", "ClutchCo"):
        raise HTTPException(status_code=400, detail="Unknown studio brand")

    q = db.query(GameScoreDB).filter(GameScoreDB.brand == brand)
    if game_name:
        q = q.filter(GameScoreDB.game_name == game_name)

    order_col = GameScoreDB.score.desc() if game_name in ("Neon Reflex", "Color Blitz") else GameScoreDB.score.asc()
    rows = q.order_by(order_col).limit(max(1, min(limit, 50))).all()
    return [
        ScoreOut(
            rank=i + 1,
            player_name=r.player_name,
            score=r.score,
            game_name=r.game_name,
            date=r.created_at[:10],
        )
        for i, r in enumerate(rows)
    ]


@router.post("/feedback")
def submit_feedback(data: FeedbackIn, db: Session = Depends(get_db)):
    """Send feedback to a specific studio."""
    if data.studio not in ("ReezGames", "ClutchCo"):
        raise HTTPException(status_code=400, detail="Unknown studio")
    if not data.feedback or not data.feedback.strip():
        raise HTTPException(status_code=400, detail="Feedback cannot be empty")

    rec = StudioFeedbackDB(
        studio=data.studio,
        feedback=data.feedback.strip()[:1000],
        email=data.email.strip()[:100] if data.email else None,
        created_at=now_str(),
    )
    db.add(rec)
    db.commit()
    return {"status": "success", "message": f"Thanks! Your {data.studio} feedback has been received."}


# ------------------------------------------------------------------ GAMING ACCOUNT
@router.get("/account/me")
def get_gaming_account(current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db), request: FastAPIRequest = None):  # noqa: F811
    require_module_access(request, current_user, db)  # ensure user has access to gaming features
    profile = db.query(GamingProfileDB).filter(GamingProfileDB.user_id == current_user.id).first()
    return {
        "authenticated": True,
        "has_gaming_account": profile is not None,
        "profile": None
        if not profile
        else {
            "gamer_tag": profile.gamer_tag,
            "bio": profile.bio,
            "favorite_studio": profile.favorite_studio,
            "created_at": profile.created_at,
        },
    }


@router.post("/account/create")
def create_gaming_account(
    payload: GamingAccountIn,
    current_user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tag = payload.gamer_tag.strip()
    if len(tag) < 3 or len(tag) > 24:
        raise HTTPException(status_code=400, detail="Gamer tag must be between 3 and 24 characters")
    if payload.favorite_studio not in ("ReezGames", "ClutchCo"):
        raise HTTPException(status_code=400, detail="Invalid studio selection")

    existing_for_user = db.query(GamingProfileDB).filter(GamingProfileDB.user_id == current_user.id).first()
    if existing_for_user:
        existing_for_user.gamer_tag = tag
        existing_for_user.bio = payload.bio.strip()[:240]
        existing_for_user.favorite_studio = payload.favorite_studio
        existing_for_user.updated_at = now_str()
        db.commit()
        return {"status": "updated", "gamer_tag": existing_for_user.gamer_tag}

    taken = db.query(GamingProfileDB).filter(GamingProfileDB.gamer_tag.ilike(tag)).first()
    if taken:
        raise HTTPException(status_code=400, detail="That gamer tag is already taken")

    rec = GamingProfileDB(
        user_id=current_user.id,
        gamer_tag=tag,
        bio=payload.bio.strip()[:240],
        favorite_studio=payload.favorite_studio,
        created_at=now_str(),
        updated_at=now_str(),
    )
    db.add(rec)
    db.commit()
    return {"status": "created", "gamer_tag": rec.gamer_tag}


# ------------------------------------------------------------------ CATALOG & MY LIBRARY
@router.get("/catalog")
def list_game_catalog():
    return GAME_CATALOG


@router.get("/my-library")
def get_my_library(current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    owned = db.query(UserGameDB).filter(UserGameDB.user_id == current_user.id).all()
    owned_map = {row.game_slug: row for row in owned}
    my_games = []
    available = []
    for item in GAME_CATALOG:
        row = owned_map.get(item["slug"])
        if row:
            my_games.append({**item, "downloaded": bool(row.downloaded), "added_at": row.added_at})
        else:
            available.append({**item, "downloaded": False})
    return {"my_library": my_games, "available_games": available}


@router.post("/library/{game_slug}/add")
def add_game_to_library(
    game_slug: str,
    payload: LibraryAddIn = LibraryAddIn(),
    current_user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    game = next((g for g in GAME_CATALOG if g["slug"] == game_slug), None)
    if not game:
        raise HTTPException(status_code=404, detail="Game not found in catalog")

    existing = db.query(UserGameDB).filter(
        UserGameDB.user_id == current_user.id,
        UserGameDB.game_slug == game_slug,
    ).first()

    if existing:
        if payload.mark_downloaded:
            existing.downloaded = 1
        db.commit()
        return {"status": "ok", "game_slug": game_slug, "downloaded": bool(existing.downloaded)}

    rec = UserGameDB(
        user_id=current_user.id,
        game_slug=game_slug,
        brand=game["brand"],
        downloaded=1 if payload.mark_downloaded else 0,
        added_at=now_str(),
    )
    db.add(rec)
    db.commit()
    return {"status": "added", "game_slug": game_slug, "downloaded": bool(rec.downloaded)}


# ------------------------------------------------------------------ CREATED PROJECTS & CREATOR APIS
@router.get("/projects")
def list_created_projects(current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    require_gaming_profile(current_user, db)
    rows = (
        db.query(CreatedGameProjectDB)
        .filter(CreatedGameProjectDB.user_id == current_user.id)
        .order_by(CreatedGameProjectDB.id.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "title": r.title,
            "engine": r.engine,
            "genre": r.genre,
            "status": r.status,
            "notes": r.notes,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.post("/projects")
def create_game_project(
    payload: GameProjectIn,
    current_user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_gaming_profile(current_user, db)
    title = payload.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="Game/project title is required")
    status = payload.status if payload.status in ("Draft", "Published") else "Draft"
    rec = CreatedGameProjectDB(
        user_id=current_user.id,
        title=title[:80],
        engine=payload.engine.strip()[:40] or "Reez Engine",
        genre=payload.genre.strip()[:40] or "Arcade",
        status=status,
        notes=payload.notes.strip()[:500],
        created_at=now_str(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {
        "id": rec.id,
        "title": rec.title,
        "engine": rec.engine,
        "genre": rec.genre,
        "status": rec.status,
        "notes": rec.notes,
        "created_at": rec.created_at,
    }


@router.delete("/projects/{project_id}")
def delete_game_project(
    project_id: int,
    current_user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_gaming_profile(current_user, db)
    rec = (
        db.query(CreatedGameProjectDB)
        .filter(CreatedGameProjectDB.id == project_id, CreatedGameProjectDB.user_id == current_user.id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail="Project not found")
    db.delete(rec)
    db.commit()
    return {"message": "Project deleted"}


@router.get("/creator-keys")
def list_creator_keys(current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    require_gaming_profile(current_user, db)
    rows = (
        db.query(CreatorApiKeyDB)
        .filter(CreatorApiKeyDB.user_id == current_user.id)
        .order_by(CreatorApiKeyDB.id.desc())
        .all()
    )
    return [
        {"id": k.id, "label": k.label, "prefix": k.prefix, "status": k.status, "created_at": k.created_at}
        for k in rows
    ]


@router.post("/creator-keys")
def create_creator_key(
    payload: CreatorKeyIn,
    current_user: UserDB = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_gaming_profile(current_user, db)
    active_count = (
        db.query(CreatorApiKeyDB)
        .filter(CreatorApiKeyDB.user_id == current_user.id, CreatorApiKeyDB.status == "Active")
        .count()
    )
    if active_count >= 5:
        raise HTTPException(status_code=400, detail="Maximum of 5 active creator API keys allowed")
    raw_key = "rzg_live_" + secrets.token_urlsafe(24)
    rec = CreatorApiKeyDB(
        user_id=current_user.id,
        label=payload.label.strip()[:50] or "Game SDK Key",
        prefix=raw_key[:14] + "…",
        key_hash=hashlib.sha256(raw_key.encode()).hexdigest(),
        status="Active",
        created_at=now_str(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {
        "id": rec.id,
        "label": rec.label,
        "prefix": rec.prefix,
        "status": rec.status,
        "created_at": rec.created_at,
        "api_key": raw_key,
    }




@router.get("/hub-summary")
def get_hub_summary(brand: str = "ReezGames", db: Session = Depends(get_db)):
    """Return real DB-backed community members, scores, projects, and recent activity."""
    if brand not in ("ReezGames", "ClutchCo"):
        raise HTTPException(status_code=400, detail="Unknown studio brand")

    profiles = (
        db.query(GamingProfileDB, UserDB)
        .join(UserDB, UserDB.id == GamingProfileDB.user_id)
        .order_by(GamingProfileDB.updated_at.desc())
        .limit(12)
        .all()
    )
    members = [
        {
            "gamer_tag": p.gamer_tag,
            "favorite_studio": p.favorite_studio,
            "bio": p.bio,
            "updated_at": p.updated_at,
        }
        for p, _u in profiles
    ]

    scores = (
        db.query(GameScoreDB)
        .filter(GameScoreDB.brand == brand)
        .order_by(GameScoreDB.id.desc())
        .limit(6)
        .all()
    )
    recent_scores = [
        {
            "player_name": s.player_name,
            "game_name": s.game_name,
            "score": s.score,
            "date": s.created_at[:10],
        }
        for s in scores
    ]

    total_profiles = db.query(GamingProfileDB).count()
    total_scores = db.query(GameScoreDB).filter(GameScoreDB.brand == brand).count()
    total_projects = db.query(CreatedGameProjectDB).count()
    library_entries = db.query(UserGameDB).filter(UserGameDB.brand == brand).count()

    return {
        "brand": brand,
        "catalog_count": len(GAME_CATALOG),
        "community_members_count": total_profiles,
        "scores_count": total_scores,
        "projects_count": total_projects,
        "library_entries_count": library_entries,
        "members": members,
        "recent_scores": recent_scores,
    }