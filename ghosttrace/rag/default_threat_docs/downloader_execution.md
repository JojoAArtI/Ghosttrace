# Script-Based Downloader Execution

This behavior resembles an ingress tool transfer where a script spawns a shell and uses a downloader like `curl` or `wget` to retrieve a payload from an external source. Typically, the payload is then made executable using `chmod`.

**Indicators:**
- Script process (python, node, ruby) launches a shell (bash, sh).
- Downloader command execution (curl, wget).
- File execution preparation via `chmod`.

**Possible MITRE ATT&CK Mapping:**
- Command and Scripting Interpreter (T1059)
- Ingress Tool Transfer (T1105)
- User Execution (T1204)
