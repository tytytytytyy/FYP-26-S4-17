"""Detection Rules page API (UC-SU-40 to 43).

Any workspace member can view the rules. Only the owner and SOC Managers can create, edit or
delete them. alerting.py checks every new flow against the workspace's active rules.
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import DetectionRule, RuleAlert, User
from app.routers.auth import as_utc
from app.schemas import Page, Role, Rule, RuleIn, UserRef
from app.security import require_role

router = APIRouter(prefix="/api/rules", tags=["rules"])

CUSTOMER_ROLES = (Role.owner, Role.soc_manager, Role.senior_analyst, Role.analyst, Role.it_admin)
MANAGER_ROLES = (Role.owner, Role.soc_manager)

can_view = require_role(*CUSTOMER_ROLES)
can_manage = require_role(*MANAGER_ROLES)

GONE = "This rule no longer exists"  # UC-SU-43 5a


def check_workspace_active(user: User) -> None:
    """Precondition of UC-SU-40, 42, 43 and 44: the workspace has an active trial or subscription."""
    ws = user.workspace
    trial_over = (
        ws.plan == "trial" and ws.trial_ends_at and as_utc(ws.trial_ends_at) < datetime.now(UTC)
    )
    if ws.plan == "read_only" or trial_over:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Your trial has ended. Subscribe to a plan to change settings"
        )


def get_own_rule(db: Session, user: User, rule_id: int) -> DetectionRule:
    rule = db.get(DetectionRule, rule_id)
    # Another workspace's rule gets the same 404, so ids from other customers are not revealed.
    if rule is None or rule.workspace_id != user.workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, GONE)
    return rule


def check_name_free(db: Session, user: User, name: str, rule_id: int | None = None) -> None:
    taken = db.scalars(
        select(DetectionRule.id).where(
            DetectionRule.workspace_id == user.workspace_id,
            func.lower(DetectionRule.name) == name.lower(),
            DetectionRule.id != (rule_id or 0),
        )
    ).first()
    if taken is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A rule with this name already exists")


def alert_counts(db: Session, rule_ids: list[int]) -> dict[int, int]:
    if not rule_ids:
        return {}
    rows = db.execute(
        select(RuleAlert.rule_id, func.count())
        .where(RuleAlert.rule_id.in_(rule_ids))
        .group_by(RuleAlert.rule_id)
    )
    return dict(rows.all())


def to_out(db: Session, rule: DetectionRule, count: int) -> Rule:
    creator = db.get(User, rule.created_by_id) if rule.created_by_id else None
    return Rule(
        id=rule.id,
        name=rule.name,
        description=rule.description,
        conditions=rule.conditions,
        match=rule.match,
        severity=rule.severity,
        attack_category=rule.attack_category,
        is_active=rule.is_active,
        alerts_triggered=count,
        created_by=UserRef(id=creator.id, name=creator.name) if creator else None,
        created_at=as_utc(rule.created_at),
        updated_at=as_utc(rule.updated_at),
    )


def apply(rule: DetectionRule, body: RuleIn) -> None:
    rule.name = body.name
    rule.description = body.description or None
    rule.conditions = [c.model_dump() for c in body.conditions]
    rule.match = body.match
    rule.severity = body.severity.value
    rule.attack_category = body.attack_category
    rule.is_active = body.is_active


@router.get("")
def list_rules(user: User = Depends(can_view), db: Session = Depends(get_db)) -> Page[Rule]:
    rules = list(
        db.scalars(
            select(DetectionRule)
            .where(DetectionRule.workspace_id == user.workspace_id)
            .order_by(func.lower(DetectionRule.name))
        )
    )
    counts = alert_counts(db, [r.id for r in rules])
    # A workspace has few rules, so the page is always the whole list.
    return Page[Rule](items=[to_out(db, r, counts.get(r.id, 0)) for r in rules], total=len(rules))


@router.get("/{rule_id}")
def get_rule(rule_id: int, user: User = Depends(can_view), db: Session = Depends(get_db)) -> Rule:
    rule = get_own_rule(db, user, rule_id)
    return to_out(db, rule, alert_counts(db, [rule.id]).get(rule.id, 0))


@router.post("", status_code=status.HTTP_201_CREATED)
def create_rule(body: RuleIn, user: User = Depends(can_manage), db: Session = Depends(get_db)) -> Rule:
    check_workspace_active(user)
    check_name_free(db, user, body.name)
    rule = DetectionRule(workspace_id=user.workspace_id, created_by_id=user.id)
    apply(rule, body)
    db.add(rule)
    db.flush()
    audit.record(db, user, "Detection rule created", f"Rule {rule.id}: {rule.name}")
    db.commit()
    return to_out(db, rule, 0)


@router.put("/{rule_id}")
def update_rule(
    rule_id: int, body: RuleIn, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> Rule:
    check_workspace_active(user)
    rule = get_own_rule(db, user, rule_id)
    check_name_free(db, user, body.name, rule.id)
    apply(rule, body)
    rule.updated_at = datetime.now(UTC)
    # Alerts it already raised keep their copied rule name (UC-SU-42 post-condition 2).
    audit.record(db, user, "Detection rule updated", f"Rule {rule.id}: {rule.name}")
    db.commit()
    return to_out(db, rule, alert_counts(db, [rule.id]).get(rule.id, 0))


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: int, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> Response:
    check_workspace_active(user)
    rule = get_own_rule(db, user, rule_id)
    # Alerts it raised stay in the queue and keep the rule's name (UC-SU-43 post-condition 2).
    for link in db.scalars(select(RuleAlert).where(RuleAlert.rule_id == rule.id)):
        link.rule_id = None
    audit.record(db, user, "Detection rule deleted", f"Rule {rule.id}: {rule.name}")
    db.delete(rule)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
