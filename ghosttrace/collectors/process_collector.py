import psutil

def get_processes():
    procs = []
    for p in psutil.process_iter(['pid', 'name', 'ppid', 'cmdline', 'cpu_percent', 'memory_percent', 'create_time', 'username']):
        try:
            pinfo = p.info
            # try to get parent name
            parent = psutil.Process(pinfo['ppid']) if pinfo['ppid'] else None
            pinfo['parent_name'] = parent.name() if parent else ""
            procs.append(pinfo)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
    return procs
