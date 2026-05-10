def calculate_ghost_score(ml_score: float, rule_score: float, rag_score: float) -> float:
    ghost_score = (0.45 * ml_score) + (0.30 * rule_score) + (0.25 * rag_score)
    return min(100.0, max(0.0, ghost_score))

def get_severity(ghost_score: float) -> str:
    if ghost_score < 40:
        return "LOW"
    elif ghost_score < 70:
        return "MEDIUM"
    elif ghost_score < 85:
        return "HIGH"
    else:
        return "CRITICAL"
