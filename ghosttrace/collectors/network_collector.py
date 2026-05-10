import psutil

def get_network_connections():
    conns = []
    try:
        for c in psutil.net_connections(kind='all'):
            try:
                conns.append({
                    "fd": c.fd,
                    "family": c.family.name if hasattr(c.family, 'name') else str(c.family),
                    "type": c.type.name if hasattr(c.type, 'name') else str(c.type),
                    "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                    "lport": c.laddr.port if c.laddr else None,
                    "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
                    "rport": c.raddr.port if c.raddr else None,
                    "status": c.status,
                    "pid": c.pid
                })
            except Exception:
                pass
    except psutil.AccessDenied:
        # Ignore and do not crash
        pass
    except Exception:
        pass
    return conns
