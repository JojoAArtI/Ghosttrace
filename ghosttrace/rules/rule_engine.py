def evaluate_rules(features: dict, process_list: list) -> tuple[float, list[str]]:
    score = 0.0
    hits = []
    
    unique_procs = set([p.get('name', '') for p in process_list])
    
    # Check SHELL_SPAWNED_BY_SCRIPT
    script_procs = {"python", "python3", "node", "ruby", "perl", "php"}
    shell_procs = {"bash", "sh", "zsh"}
    
    for p in process_list:
        pname = p.get('name', '')
        parent = p.get('parent_name', '')
        if parent in script_procs and pname in shell_procs:
            score += 15
            hits.append(f"SHELL_SPAWNED_BY_SCRIPT: {parent} spawned {pname}")
            
    # DOWNLOADER_COMMAND_USED
    if "curl" in unique_procs or "wget" in unique_procs:
        score += 20
        hits.append("DOWNLOADER_COMMAND_USED: curl or wget detected")
        
    # CHMOD_AFTER_DOWNLOAD (simplification: if chmod and downloader both exist)
    if ("chmod" in unique_procs) and ("curl" in unique_procs or "wget" in unique_procs):
        score += 20
        hits.append("CHMOD_AFTER_DOWNLOAD: chmod and downloader seen together")
        
    # TEMP_DIRECTORY_WRITE
    if features.get("file_activity_count", 0) > 0:
        score += 10
        hits.append("TEMP_DIRECTORY_WRITE: file activity in monitored path")
        
    # HIGH_RESOURCE_SPIKE
    if features.get("max_cpu_percent", 0) > 80.0 or features.get("avg_memory_percent", 0) > 80.0:
        score += 10
        hits.append("HIGH_RESOURCE_SPIKE: High CPU or Memory usage")

    # RARE_PROCESS_CHAIN, UNUSUAL_PORT would ideally need baseline state passed.
    # We will approximate or skip if baseline state not fully tracked in memory.
    # For MVP, rely on ML score for rare indicators.

    return min(100.0, score), hits
