"""
Playbooks Router

CRUD endpoints for playbook persistence and versioning.
"""

import json
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import String, cast, desc, func, or_, select, update
from sqlalchemy.orm import Session, selectinload

from api.auth import get_api_key
from api.database import get_db
from api.orm_models import Playbook, PlaybookVersion, Tag
from api.parsers.markdown_parser import MarkdownParser
from api.schemas import (
    PLAYBOOK_TITLE_MAX,
    PlaybookCreate,
    PlaybookDetail,
    PlaybookSummary,
    PlaybookUpdate,
    PlaybookVersionOut,
    ShareResponse,
    SharedPlaybookResponse,
    TagOut,
)
from api.services.tags import get_or_create_tag, normalize_tag
from api.services.timestamps import as_naive_utc, next_updated_at, utcnow

router = APIRouter(dependencies=[Depends(get_api_key)])
shared_router = APIRouter()
SHARE_TOKEN_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _parse_graph_json(content_markdown: str) -> Dict[str, Any]:
    try:
        parser = MarkdownParser()
        graph = parser.parse(content_markdown)
        return graph.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse content: {exc}") from exc


def _serialize_graph(graph_json: Optional[Dict[str, Any]]) -> Optional[str]:
    if graph_json is None:
        return None
    return json.dumps(graph_json)


def _deserialize_graph(graph_json: Optional[str]) -> Optional[Dict[str, Any]]:
    if not graph_json:
        return None
    try:
        return json.loads(graph_json)
    except json.JSONDecodeError:
        return None


def _node_count_from_graph(graph_json: Optional[str]) -> int:
    graph = _deserialize_graph(graph_json)
    if not graph:
        return 0
    nodes = graph.get("nodes") or []
    return len(nodes)


def _tags_out(tags: List[Tag]) -> List[TagOut]:
    return [TagOut(id=tag.id, name=tag.name) for tag in tags]


def _build_summary(playbook: Playbook) -> PlaybookSummary:
    return PlaybookSummary(
        id=playbook.id,
        title=playbook.title,
        description=playbook.description,
        category=playbook.category,
        tags=_tags_out(playbook.tags),
        node_count=_node_count_from_graph(playbook.graph_json),
        created_at=playbook.created_at,
        updated_at=playbook.updated_at,
    )


def _build_detail(playbook: Playbook, versions_count: int = 0) -> PlaybookDetail:
    return PlaybookDetail(
        id=playbook.id,
        title=playbook.title,
        description=playbook.description,
        category=playbook.category,
        content_markdown=playbook.content_markdown,
        graph_json=_deserialize_graph(playbook.graph_json),
        tags=_tags_out(playbook.tags),
        node_count=_node_count_from_graph(playbook.graph_json),
        created_at=playbook.created_at,
        updated_at=playbook.updated_at,
        versions_count=versions_count,
        share_token=playbook.share_token,
    )


def _get_versions_count(db: Session, playbook_id: int) -> int:
    count = db.query(func.count(PlaybookVersion.id)).filter(PlaybookVersion.playbook_id == playbook_id).scalar()
    return int(count or 0)


def _ensure_playbook(db: Session, playbook_id: int) -> Playbook:
    playbook = (
        db.query(Playbook)
        .options(selectinload(Playbook.tags))
        .filter(Playbook.id == playbook_id, Playbook.is_deleted.is_(False))
        .first()
    )
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return playbook


def _matches_updated_at(expected: datetime):
    """Condition matching the stored version, as text.

    SQLAlchemy binds a datetime with six fractional digits, while SQLite's
    ``CURRENT_TIMESTAMP`` writes whole seconds. A row created before writes set
    the timestamp in Python therefore needs the second-resolution text
    comparison as well, or its precondition could never match.
    """
    matches = [Playbook.updated_at == expected]
    if expected.microsecond == 0:
        matches.append(
            cast(Playbook.updated_at, String) == expected.strftime("%Y-%m-%d %H:%M:%S")
        )
    return or_(*matches)


# Bounded retries for a compare-and-set write that lost a race. Each retry
# starts a fresh transaction, so it reads the version the other writer committed.
_ADVANCE_ATTEMPTS = 8


def _advance_playbook(db: Session, playbook_id: int, **values: Any) -> datetime:
    """Apply ``values`` and move ``updated_at`` strictly forward in one write.

    Share, revoke and soft delete used to read the stored timestamp, compute the
    next one in Python and commit later. A concurrent PUT committing in between
    could then be overwritten by an older timestamp, which reopened the #46
    precondition race. This writes only if ``updated_at`` still equals the value
    just read (the same conditional UPDATE the edit path uses), and re-reads and
    retries when another writer got there first.
    """
    for _ in range(_ADVANCE_ATTEMPTS):
        current = db.execute(
            select(Playbook.updated_at).where(Playbook.id == playbook_id, Playbook.is_deleted.is_(False))
        ).scalar_one_or_none()
        if current is None:
            db.rollback()
            raise HTTPException(status_code=404, detail="Playbook not found")
        bumped = next_updated_at(current)
        result = db.execute(
            update(Playbook)
            .where(Playbook.id == playbook_id, _matches_updated_at(as_naive_utc(current)))
            .values(updated_at=bumped, **values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            db.commit()
            return bumped
        db.rollback()
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="Playbook is being changed by another request; retry",
    )


@router.post("/playbooks", response_model=PlaybookDetail, status_code=status.HTTP_201_CREATED)
def create_playbook(payload: PlaybookCreate, db: Session = Depends(get_db)):
    graph_json = _parse_graph_json(payload.content_markdown)
    now = utcnow()
    playbook = Playbook(
        title=payload.title.strip(),
        description=payload.description,
        category=payload.category,
        content_markdown=payload.content_markdown,
        graph_json=_serialize_graph(graph_json),
        created_at=now,
        updated_at=now,
    )

    if payload.tags:
        playbook.tags = [get_or_create_tag(db, name) for name in payload.tags]

    db.add(playbook)
    db.commit()
    db.refresh(playbook)
    return _build_detail(playbook, versions_count=0)


@router.get("/playbooks", response_model=List[PlaybookSummary])
def list_playbooks(
    response: Response,
    db: Session = Depends(get_db),
    category: Optional[str] = Query(default=None),
    tag: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    sort: str = Query(default="updated", pattern="^(created|updated|title)$"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    version_counts = (
        db.query(
            PlaybookVersion.playbook_id.label("playbook_id"),
            func.count(PlaybookVersion.id).label("versions_count"),
        )
        .group_by(PlaybookVersion.playbook_id)
        .subquery()
    )

    query = (
        db.query(Playbook, func.coalesce(version_counts.c.versions_count, 0).label("versions_count"))
        .options(selectinload(Playbook.tags))
        .outerjoin(version_counts, version_counts.c.playbook_id == Playbook.id)
        .filter(Playbook.is_deleted.is_(False))
    )

    if category:
        query = query.filter(Playbook.category == category)

    if search:
        like_query = f"%{search}%"
        query = query.filter(
            or_(
                Playbook.title.ilike(like_query),
                Playbook.content_markdown.ilike(like_query),
            )
        )

    if tag:
        query = query.join(Playbook.tags).filter(Tag.name == normalize_tag(tag))

    sort_column = {
        "created": Playbook.created_at,
        "updated": Playbook.updated_at,
        "title": Playbook.title,
    }.get(sort, Playbook.updated_at)

    response.headers["X-Total-Count"] = str(query.order_by(None).count())
    query = query.order_by(
        sort_column.asc() if order == "asc" else sort_column.desc(),
        Playbook.id.asc(),
    )
    playbooks = query.offset(offset).limit(limit).all()
    return [_build_summary(playbook) for playbook, _ in playbooks]


@router.get("/playbooks/{playbook_id}", response_model=PlaybookDetail)
def get_playbook(playbook_id: int, db: Session = Depends(get_db)):
    playbook = _ensure_playbook(db, playbook_id)
    return _build_detail(playbook, versions_count=_get_versions_count(db, playbook_id))


@router.put("/playbooks/{playbook_id}", response_model=PlaybookDetail)
def update_playbook(playbook_id: int, payload: PlaybookUpdate, db: Session = Depends(get_db)):
    playbook = _ensure_playbook(db, playbook_id)

    # Parse new content before taking the write, so an unparseable payload never
    # leaves a bumped timestamp behind.
    content_changed = payload.content_markdown is not None and payload.content_markdown != playbook.content_markdown
    new_graph_json = _serialize_graph(_parse_graph_json(payload.content_markdown)) if content_changed else None

    # Optimistic concurrency for read-then-write callers (hotwash-mcp sends the
    # updated_at it read during its ownership check). Omitted by the web UI; the
    # check then runs against the version read in this request.
    expected = (
        as_naive_utc(payload.expected_updated_at)
        if payload.expected_updated_at is not None
        else as_naive_utc(playbook.updated_at)
    )
    bumped = next_updated_at(playbook.updated_at)

    # The precondition check and the bump are one conditional UPDATE, so two
    # writers that read the same version cannot both pass. Doing it here also
    # makes a tags-only write advance updated_at: SQLAlchemy's onupdate fires
    # only when a playbooks column changes, which is the #46 race.
    updated = db.execute(
        update(Playbook)
        .where(Playbook.id == playbook_id, _matches_updated_at(expected))
        .values(updated_at=bumped)
        .execution_options(synchronize_session=False)
    )
    if updated.rowcount != 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Playbook changed since it was read; re-read before retrying",
        )

    # Pin the ORM object to the value the conditional UPDATE just wrote so the
    # later flush of the other columns does not carry a stale timestamp.
    playbook.updated_at = bumped

    if content_changed:
        max_version = (
            db.query(func.max(PlaybookVersion.version_number))
            .filter(PlaybookVersion.playbook_id == playbook.id)
            .scalar()
        )
        next_version = (max_version or 0) + 1
        version = PlaybookVersion(
            playbook_id=playbook.id,
            version_number=next_version,
            content_markdown=playbook.content_markdown,
            graph_json=playbook.graph_json,
            change_summary=None,
        )
        db.add(version)

        playbook.content_markdown = payload.content_markdown
        playbook.graph_json = new_graph_json

    if payload.title is not None:
        playbook.title = payload.title.strip()
    if payload.description is not None:
        playbook.description = payload.description
    if payload.category is not None:
        playbook.category = payload.category

    if payload.tags is not None:
        playbook.tags = [get_or_create_tag(db, name) for name in payload.tags]

    db.commit()
    db.refresh(playbook)
    return _build_detail(playbook, versions_count=_get_versions_count(db, playbook_id))


@router.delete("/playbooks/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_playbook(playbook_id: int, db: Session = Depends(get_db)):
    # A soft delete is a write: advance the timestamp with the same
    # compare-and-set as an edit, so neither a stale nor a concurrent writer can
    # land a lower updated_at after it.
    _advance_playbook(db, playbook_id, is_deleted=True)
    return None


@router.post("/playbooks/{playbook_id}/duplicate", response_model=PlaybookDetail, status_code=status.HTTP_201_CREATED)
def duplicate_playbook(playbook_id: int, db: Session = Depends(get_db)):
    playbook = _ensure_playbook(db, playbook_id)

    # " (Copy)" must not push the title past the write bound.
    suffix = " (Copy)"
    base = playbook.title or ""
    if len(base) + len(suffix) > PLAYBOOK_TITLE_MAX:
        base = base[: PLAYBOOK_TITLE_MAX - len(suffix)]
    now = utcnow()
    duplicate = Playbook(
        title=f"{base}{suffix}",
        description=playbook.description,
        category=playbook.category,
        content_markdown=playbook.content_markdown,
        graph_json=playbook.graph_json,
        created_at=now,
        updated_at=now,
    )
    duplicate.tags = list(playbook.tags)

    db.add(duplicate)
    db.commit()
    db.refresh(duplicate)
    return _build_detail(duplicate, versions_count=0)


@router.get("/playbooks/{playbook_id}/versions", response_model=List[PlaybookVersionOut])
def list_versions(playbook_id: int, db: Session = Depends(get_db)):
    _ensure_playbook(db, playbook_id)
    versions = (
        db.query(PlaybookVersion)
        .filter(PlaybookVersion.playbook_id == playbook_id)
        .order_by(desc(PlaybookVersion.version_number))
        .all()
    )

    return [
        PlaybookVersionOut(
            version_number=version.version_number,
            content_markdown=version.content_markdown,
            graph_json=_deserialize_graph(version.graph_json),
            change_summary=version.change_summary,
            created_at=version.created_at,
        )
        for version in versions
    ]


@router.get("/playbooks/{playbook_id}/versions/{version_number}", response_model=PlaybookVersionOut)
def get_version(playbook_id: int, version_number: int, db: Session = Depends(get_db)):
    _ensure_playbook(db, playbook_id)
    version = (
        db.query(PlaybookVersion)
        .filter(
            PlaybookVersion.playbook_id == playbook_id,
            PlaybookVersion.version_number == version_number,
        )
        .first()
    )
    if not version:
        raise HTTPException(status_code=404, detail="Version not found")

    return PlaybookVersionOut(
        version_number=version.version_number,
        content_markdown=version.content_markdown,
        graph_json=_deserialize_graph(version.graph_json),
        change_summary=version.change_summary,
        created_at=version.created_at,
    )


@router.post("/playbooks/{playbook_id}/share", response_model=ShareResponse)
def create_share_link(playbook_id: int, db: Session = Depends(get_db)):
    token = str(uuid.uuid4())
    # Compare-and-set, never a column ``onupdate`` or a read-modify-commit: the
    # share must move updated_at forward even when a PUT commits concurrently.
    _advance_playbook(db, playbook_id, share_token=token)
    return ShareResponse(share_url=f"/shared/{token}", token=token)


@router.delete("/playbooks/{playbook_id}/share", status_code=status.HTTP_204_NO_CONTENT)
def revoke_share_link(playbook_id: int, db: Session = Depends(get_db)):
    _advance_playbook(db, playbook_id, share_token=None)
    return None


@shared_router.get("/shared/{token}", response_model=SharedPlaybookResponse)
def get_shared_playbook(token: str, db: Session = Depends(get_db)):
    if not SHARE_TOKEN_RE.fullmatch(token):
        raise HTTPException(status_code=404, detail="Shared playbook not found")

    playbook = (
        db.query(Playbook)
        .options(selectinload(Playbook.tags))
        .filter(
            Playbook.share_token == token,
            Playbook.is_deleted.is_(False),
        )
        .first()
    )
    if not playbook:
        raise HTTPException(status_code=404, detail="Shared playbook not found")

    return SharedPlaybookResponse(
        **_build_detail(playbook, versions_count=_get_versions_count(db, playbook.id)).model_dump(),
        shared=True,
    )
