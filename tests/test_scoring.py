from ghosttrace.ml.scoring import calculate_ghost_score, get_severity

def test_calculate_ghost_score():
    ml_score = 100
    rule_score = 100
    rag_score = 100
    
    score = calculate_ghost_score(ml_score, rule_score, rag_score)
    assert score == 100.0
    
    score = calculate_ghost_score(0, 0, 0)
    assert score == 0.0

def test_severity():
    assert get_severity(10.0) == "LOW"
    assert get_severity(50.0) == "MEDIUM"
    assert get_severity(80.0) == "HIGH"
    assert get_severity(95.0) == "CRITICAL"
