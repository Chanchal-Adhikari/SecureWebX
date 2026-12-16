from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import get_current_user
from ..models import Finding, Scan, ScanLog, User
from ..scanner import engine
from ..scanner.common import SEVERITIES
from ..schemas import Counts, FindingOut, LogOut, ScanCreate, ScanDetail, ScanSummary

router = APIRouter(prefix="/api/scans", tags=["scans"])

ACTIVE_STATUSES = ("queued", "running")


def _counts_for(db: Session, scan_id: int) -> Counts:
    rows = db.query(Finding.severity, func.count(Finding.id)).filter(Finding.scan_id == scan_id) \
             .group_by(Finding.severity).all()
    by_sev = {sev: 0 for sev in SEVERITIES}
    by_sev.update({sev: n for sev, n in rows if sev in by_sev})
    compliance = db.query(func.count(Finding.id)).filter(Finding.scan_id == scan_id,
                                                          Finding.compliance.is_(True)).scalar() or 0
    return Counts(**by_sev, compliance=compliance, total=sum(by_sev.values()))


def _get_owned_scan(db: Session, scan_id: int, user: User) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found.")
    return scan


@router.post("", response_model=ScanDetail, status_code=status.HTTP_201_CREATED)
def create_scan(body: ScanCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    existing = db.query(Scan).filter(Scan.user_id == user.id, Scan.status.in_(ACTIVE_STATUSES)).first()
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"Scan #{existing.id} is already {existing.status}. Stop it before starting a new one.")

    scan = Scan(user_id=user.id, target_url=body.target_url.strip(), depth=body.depth, status="queued")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    engine.start_scan_thread(scan.id)
    return _detail(db, scan, since_log=0, since_finding=0)


@router.get("", response_model=list[ScanSummary])
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user),
              limit: int = Query(20, ge=1, le=100)):
    rows = db.query(Scan).filter(Scan.user_id == user.id).order_by(Scan.id.desc()).limit(limit).all()
    return [ScanSummary(id=s.id, target_url=s.target_url, depth=s.depth, status=s.status, progress=s.progress,
                        score=s.score, counts=_counts_for(db, s.id), created_at=s.created_at,
                        finished_at=s.finished_at) for s in rows]


def _detail(db: Session, scan: Scan, since_log: int, since_finding: int) -> ScanDetail:
    logs = db.query(ScanLog).filter(ScanLog.scan_id == scan.id, ScanLog.seq > since_log) \
             .order_by(ScanLog.seq).all()
    findings = db.query(Finding).filter(Finding.scan_id == scan.id, Finding.id > since_finding) \
                 .order_by(Finding.id).all()
    max_log_seq = db.query(func.max(ScanLog.seq)).filter(ScanLog.scan_id == scan.id).scalar() or 0
    max_finding_id = db.query(func.max(Finding.id)).filter(Finding.scan_id == scan.id).scalar() or 0
    return ScanDetail(
        id=scan.id, target_url=scan.target_url, depth=scan.depth, status=scan.status, progress=scan.progress,
        pages_crawled=scan.pages_crawled, requests_made=scan.requests_made, checks_run=scan.checks_run,
        checks_total=scan.checks_total, score=scan.score, error=scan.error, counts=_counts_for(db, scan.id),
        created_at=scan.created_at, started_at=scan.started_at, finished_at=scan.finished_at,
        findings=[FindingOut.model_validate(f) for f in findings],
        logs=[LogOut.model_validate(l) for l in logs],
        next_log_seq=max_log_seq, last_finding_id=max_finding_id,
    )


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, since_log: int = Query(0, ge=0), since_finding: int = Query(0, ge=0),
            db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(db, scan_id, user)
    return _detail(db, scan, since_log, since_finding)


@router.post("/{scan_id}/stop", status_code=status.HTTP_202_ACCEPTED)
def stop_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(db, scan_id, user)
    if scan.status not in ACTIVE_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Scan is already {scan.status}.")
    engine.request_stop(scan_id)
    return {"stopped": True}





@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(db, scan_id, user)
    if scan.status in ACTIVE_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, "Stop the scan before deleting it.")
    db.delete(scan)
    db.commit()
    return None
