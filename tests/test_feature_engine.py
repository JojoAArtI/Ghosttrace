from ghosttrace.features.feature_engine import extract_features

def test_extract_features():
    system_stats = {"process_count": 100, "network_connection_count": 10}
    process_list = [
        {"name": "bash", "parent_name": "python", "cpu_percent": 1.0, "memory_percent": 2.0},
        {"name": "curl", "parent_name": "bash", "cpu_percent": 0.5, "memory_percent": 1.0}
    ]
    network_conns = [{"lport": 8080}]
    file_events = 5
    
    features = extract_features(system_stats, process_list, network_conns, file_events)
    assert features["shell_spawn_indicator"] == 1
    assert features["downloader_command_indicator"] == 1
    assert features["open_port_count"] == 1
    assert features["file_activity_count"] == 5
