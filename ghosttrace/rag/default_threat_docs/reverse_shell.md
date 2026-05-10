# Reverse Shell Behavior

A reverse shell establishes a connection from the victim machine back to the attacker's system. This allows the attacker to execute commands interactively.

**Indicators:**
- Shell process (bash, sh, zsh) opens an outbound network connection.
- Use of uncommon or non-standard ports.
- Interactive shells connected to remote hosts without an explicit user session (like SSH).

**Possible MITRE ATT&CK Mapping:**
- Command and Scripting Interpreter (T1059)
- Reverse Shell (T1059.004)
- External Remote Services (T1133)
