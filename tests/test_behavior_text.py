from ghosttrace.features.behavior_text import generate_behavior_text

def test_generate_behavior_text():
    process_list = [
        {"name": "bash", "parent_name": "python3"},
        {"name": "curl", "parent_name": "bash"}
    ]
    network_conns = [1, 2]
    file_events = 1
    system_stats = {}
    
    text = generate_behavior_text(process_list, network_conns, file_events, system_stats)
    assert "python3 spawned bash." in text
    assert "Opened 2 network connections." in text
    assert "Modified 1 files" in text
