from ghosttrace.rules.rule_engine import evaluate_rules

def test_evaluate_rules():
    features = {
        "file_activity_count": 2,
        "max_cpu_percent": 90.0,
        "avg_memory_percent": 10.0
    }
    process_list = [
        {"name": "bash", "parent_name": "python3"},
        {"name": "wget", "parent_name": "bash"}
    ]
    
    score, hits = evaluate_rules(features, process_list)
    assert score > 0
    
    hit_str = " ".join(hits)
    assert "SHELL_SPAWNED_BY_SCRIPT" in hit_str
    assert "DOWNLOADER_COMMAND_USED" in hit_str
    assert "TEMP_DIRECTORY_WRITE" in hit_str
    assert "HIGH_RESOURCE_SPIKE" in hit_str
