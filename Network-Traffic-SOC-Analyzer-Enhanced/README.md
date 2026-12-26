# Network Traffic SOC Analyzer Enhanced

An offline Streamlit SOC portfolio app using synthetic network event CSVs.

## Setup on Windows (PowerShell, no activation needed)
Open this extracted project folder in VS Code. Then:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Detection rules
- Port scan: distinct destination ports per source/target within a time window.
- Authentication failures: repeated `auth_failure` events or `failed_login` actions.
- Large allowed transfer: summed bytes in window above threshold. **Not proof of exfiltration**; CSV lacks traffic direction.
- High DNS request volume: many port 53 events. **Not DNS tunneling detection**.
- Unusual allowed port: allowed connection to a port outside a basic allowlist. **Low severity and highly environment dependent**.

The included CSV contains synthetic examples for each. Tune thresholds in the sidebar. One alert per source/target/rule is generated. No live capture or scanning.

## CSV schema
`timestamp,source_ip,destination_ip,destination_port,protocol,bytes,action,event_type`

Use ISO timestamps, valid IPs, numeric bytes and ports. Do not upload confidential logs to public GitHub repositories.

## Tests
`python -m unittest discover -s tests -v`

## Limitations
These are simple training heuristics. They can produce false positives and do not establish intent. The app cannot inspect packet payloads, DNS query names, actual network direction, or threat intelligence.

## References
- https://attack.mitre.org/techniques/T1046/
- https://docs.streamlit.io/
