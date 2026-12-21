"""Transparent risk scoring: 100 points minus a fixed weight per failed check."""
WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
ORDER = ["critical", "high", "medium", "low", "info"]


def grade(score: int) -> str:
    for limit, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= limit:
            return letter
    return "F"


def score_findings(findings: list[dict]) -> dict:
    """findings: dicts with status, severity, category. Returns overall + per-category."""
    failed = [f for f in findings if f["status"] == "fail"]
    total = max(0, 100 - sum(WEIGHTS[f["severity"]] for f in failed))
    cats: dict[str, int] = {}
    for f in findings:
        cats.setdefault(f["category"], 100)
    for f in failed:
        cats[f["category"]] = max(0, cats[f["category"]] - WEIGHTS[f["severity"]] * 2)
    counts = {s: sum(1 for f in failed if f["severity"] == s) for s in ORDER}
    g = grade(total)
    if counts["critical"] or g in ("D", "F"):
        outcome = "Fail"
    elif g == "C" or counts["high"]:
        outcome = "Conditional pass"
    else:
        outcome = "Pass"
    return {"score": total, "grade": g, "outcome": outcome, "categories": cats, "counts": counts}
