# Persistence Behavior

Persistence techniques allow adversaries to maintain access to systems across restarts or changed credentials.

**Indicators:**
- Modifications to `cron` jobs or `/etc/crontab`.
- Unrecognized modifications to shell profiles (`.bashrc`, `.profile`).
- Creation of unexpected startup services or systemd units.

**Possible MITRE ATT&CK Mapping:**
- Persistence (TA0003)
- Boot or Logon Initialization Scripts (T1037)
