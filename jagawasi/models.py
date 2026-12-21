from dataclasses import dataclass


@dataclass
class Result:
    """Raw outcome of one check. status: pass | fail | skip."""
    id: str
    status: str
    evidence: str = ""
