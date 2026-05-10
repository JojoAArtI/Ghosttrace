import psutil

def get_system_stats():
    try:
        net_conns = psutil.net_connections(kind='all')
        conn_count = len(net_conns)
    except psutil.AccessDenied:
        conn_count = 0
    except Exception:
        conn_count = 0

    return {
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "memory_percent": psutil.virtual_memory().percent,
        "process_count": len(psutil.pids()),
        "network_connection_count": conn_count
    }
