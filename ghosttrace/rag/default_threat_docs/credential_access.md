# Credential Access Behavior

This behavior indicates attempts to steal account names and passwords to gain unauthorized access.

**Indicators:**
- Direct access to SSH keys (`~/.ssh/`).
- Access to browser credential stores or cookies.
- Attempts to read `/etc/shadow` or other secured password files.

**Possible MITRE ATT&CK Mapping:**
- Credential Access (TA0006)
- Unsecured Credentials (T1552)
