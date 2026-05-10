def generate_behavior_text(process_list, network_conns, file_events, system_stats):
    chains = []
    for p in process_list:
        pname = p.get('name', '')
        parent = p.get('parent_name', '')
        cmd = p.get('cmdline', [])
        if parent and pname:
            chains.append(f"{parent} spawned {pname}.")

    unique_chains = list(set(chains))
    
    text = " ".join(unique_chains[:5]) # limit to 5 to avoid huge strings
    
    if network_conns:
        text += f" Opened {len(network_conns)} network connections."
        
    if file_events > 0:
        text += f" Modified {file_events} files in monitored paths."
        
    return text.strip()
