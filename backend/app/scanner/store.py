"""Bridges the scanner (running in a background thread) to the database.

Each running scan gets its own SQLAlchemy session — sessions are not
thread-safe to share, and the API routes read the same rows through their
own short-lived sessions (SQLite WAL mode lets that happen concurrently).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..models import Finding, Scan, ScanLog
from .common import FindingData
from .scoring import compute_score


@dataclass
class ScanStore:
    scan_id: int
    session_factory: callable
    _seq: int = field(default=0, init=False)
    _start: float = field(default_factory=time.time, init=False)
    _counts: dict[str, int] = field(default_factory=lambda: {k: 0 for k in
                                     ("critical", "high", "medium", "low", "zeroday", "compliance")}, init=False)

    def log(self, level: str, message: str) -> None:
        self._seq += 1
        db = self.session_factory()
        try:
            db.add(ScanLog(scan_id=self.scan_id, seq=self._seq, t=round(time.time() - self._start, 2),
                           level=level, message=message[:2000]))
            db.commit()
        finally:
            db.close()

    def add_finding(self, f: FindingData) -> None:
        db = self.session_factory()
        try:
            db.add(Finding(scan_id=self.scan_id, check_id=f.check_id, severity=f.severity, title=f.title,
                           description=f.description, remediation=f.remediation, endpoint=f.endpoint,
                           parameter=f.parameter, evidence=f.evidence, owasp=f.owasp, cwe=f.cwe, cve=f.cve,
                           module=f.module, compliance=f.compliance))
            db.commit()
        finally:
            db.close()
        self._counts[f.severity] = self._counts.get(f.severity, 0) + 1
        if f.compliance:
            self._counts["compliance"] += 1

    def update(self, **fields) -> None:
        db = self.session_factory()
        try:
            db.query(Scan).filter(Scan.id == self.scan_id).update(fields)
            db.commit()
        finally:
            db.close()

    def finish(self, status: str, error: str | None = None) -> None:
        from datetime import datetime, timezone
        counts_total = {k: v for k, v in self._counts.items() if k != "compliance"}
        score = compute_score(counts_total) if status == "completed" else None
        db = self.session_factory()
        try:
            db.query(Scan).filter(Scan.id == self.scan_id).update({
                "status": status, "error": error, "score": score, "progress": 100,
                "finished_at": datetime.now(timezone.utc),
            })
            db.commit()
        finally:
            db.close()
