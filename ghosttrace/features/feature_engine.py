import hashlib

def extract_features(system_stats, process_list, network_conns, file_events):
    unique_procs = set([p.get('name', 'unknown') for p in process_list])
    
    open_ports = set()
    for c in network_conns:
        if c.get("lport"):
            open_ports.add(c.get("lport"))
            
    avg_cpu = sum(p.get("cpu_percent", 0) for p in process_list) / len(process_list) if process_list else 0
    max_cpu = max([p.get("cpu_percent", 0) for p in process_list]) if process_list else 0
    avg_mem = sum(p.get("memory_percent", 0) for p in process_list) / len(process_list) if process_list else 0
    
    # Process chains string for hashing (basic encoding)
    chain_str = ""
    for p in process_list:
        pname = p.get('name', '')
        parent = p.get('parent_name', '')
        if pname and parent:
            chain_str += f"{parent}->{pname};"
            
    chain_hash = int(hashlib.md5(chain_str.encode()).hexdigest(), 16) % 1000

    shell_spawn_indicator = 1 if "bash" in unique_procs or "sh" in unique_procs else 0
    downloader_indicator = 1 if "curl" in unique_procs or "wget" in unique_procs else 0
    
    return {
        "process_count": system_stats.get("process_count", 0),
        "unique_process_count": len(unique_procs),
        "network_connection_count": system_stats.get("network_connection_count", 0),
        "open_port_count": len(open_ports),
        "file_activity_count": file_events,
        "avg_cpu_percent": avg_cpu,
        "max_cpu_percent": max_cpu,
        "avg_memory_percent": avg_mem,
        "shell_spawn_indicator": shell_spawn_indicator,
        "downloader_command_indicator": downloader_indicator,
        "encoded_process_chain_hash_bucket": chain_hash
    }

def vectorize_features(f: dict) -> list:
    return [
        f.get("process_count", 0),
        f.get("unique_process_count", 0),
        f.get("network_connection_count", 0),
        f.get("open_port_count", 0),
        f.get("file_activity_count", 0),
        f.get("avg_cpu_percent", 0.0),
        f.get("max_cpu_percent", 0.0),
        f.get("avg_memory_percent", 0.0),
        f.get("shell_spawn_indicator", 0),
        f.get("downloader_command_indicator", 0),
        f.get("encoded_process_chain_hash_bucket", 0)
    ]
