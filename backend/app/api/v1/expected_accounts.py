"""Approved expected-account rules that suppress, but never delete, evidence."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.account_lifecycle import ExpectedAccountRule
from app.schemas.common import Page
from app.schemas.lifecycle import (
    ExpectedAccountRuleCreate,
    ExpectedAccountRuleOut,
    ExpectedAccountRuleUpdate,
)
from app.security import Principal, require_roles
from app.services.audit import log_action

router = APIRouter(prefix="/expected-accounts", tags=["expected-accounts"])
_RULE_READER = require_roles("admin", "security_analyst", "auditor")
_RULE_WRITER = require_roles("admin", "security_analyst")
_RULE_ADMIN = require_roles("admin")

Database = Annotated[Session, Depends(get_db)]
RuleReader = Annotated[Principal, Depends(_RULE_READER)]
RuleWriter = Annotated[Principal, Depends(_RULE_WRITER)]
RuleAdmin = Annotated[Principal, Depends(_RULE_ADMIN)]


@router.get("", response_model=Page[ExpectedAccountRuleOut])
def list_rules(
    db: Database,
    _: RuleReader,
    active: bool | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    query = db.query(ExpectedAccountRule)
    if active is not None:
        query = query.filter(ExpectedAccountRule.active.is_(active))
    total = query.count()
    items = (
        query.order_by(ExpectedAccountRule.created_at.desc(), ExpectedAccountRule.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=ExpectedAccountRuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: ExpectedAccountRuleCreate,
    db: Database,
    principal: RuleWriter,
):
    rule = ExpectedAccountRule(
        name=body.name,
        description=body.description,
        scope=body.scope,
        target=body.target,
        account_name_glob=body.account_name_glob,
        match_principal_types=(
            [item.value for item in body.match_principal_types]
            if body.match_principal_types is not None
            else None
        ),
        approved_by=body.approved_by,
        approved_at=datetime.now(UTC),
        expires_at=body.expires_at,
        active=True,
    )
    db.add(rule)
    db.flush()
    log_action(
        db,
        "expected_account.create",
        actor_id=principal.id,
        actor_email=principal.email,
        subject_type="expected_account_rule",
        subject_id=str(rule.id),
        context={"glob": body.account_name_glob, "approved_by": body.approved_by},
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=ExpectedAccountRuleOut)
def update_rule(
    rule_id: uuid.UUID,
    body: ExpectedAccountRuleUpdate,
    db: Database,
    principal: RuleAdmin,
):
    rule = db.get(ExpectedAccountRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    changes = body.model_dump(exclude_unset=True)
    for field_name, value in changes.items():
        setattr(rule, field_name, value)
    log_action(
        db,
        "expected_account.update",
        actor_id=principal.id,
        actor_email=principal.email,
        subject_type="expected_account_rule",
        subject_id=str(rule_id),
        context={"fields": sorted(changes)},
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def deactivate_rule(
    rule_id: uuid.UUID,
    db: Database,
    principal: RuleAdmin,
) -> Response:
    rule = db.get(ExpectedAccountRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.active = False
    log_action(
        db,
        "expected_account.deactivate",
        actor_id=principal.id,
        actor_email=principal.email,
        subject_type="expected_account_rule",
        subject_id=str(rule_id),
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
