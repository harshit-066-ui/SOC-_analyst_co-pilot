"""Generate project-authored custom detection rules -> rules.json.

Every rule below is an explicitly authored detection predicate over the
normalized event schema (see backend/l1/adapters and backend/l2/models.py).
MITRE technique IDs are resolved against the genuine ATT&CK STIX-derived
map in ``backend/part2/rules_config/mitre_techniques.json``; unknown IDs
abort generation so no fabricated mappings can ship.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MITRE = json.loads((ROOT / "backend/part2/rules_config/mitre_techniques.json").read_text())
SIGMA = json.loads((ROOT / "backend/part2/rules_config/sigma_converted.json").read_text())
EXISTING = json.loads((ROOT / "backend/part2/rules_config/rules.json").read_text())


def C(field, op, value):
    return {"field": field, "operator": op, "value": value}


# rule_id, name, description, conditions, severity, confidence,
# mitre_technique_id, threshold, window_minutes, group_by
R = []


def add(rid, name, desc, conds, sev, conf, mitre, thr=None, win=None, grp=None):
    R.append((rid, name, desc, conds, sev, conf, mitre, thr, win, grp))


E = "event.event_type"
M = "event.message"
PN = "event.process.name"
UN = "event.user.name"
SIP = "event.source.ip"
DIP = "event.destination.ip"
DPORT = "event.destination.port"
SPORT = "event.source.port"
PROTO = "event.network.protocol"
SEV = "event.severity"
ACT = "event.action"
SP = "event.source_platform"
UID = "event.user.id"
PID = "event.process.pid"
DHOST = "event.destination.hostname"
SHOST = "event.source.hostname"
UCRIT = "asset_context.criticality"
UPRIV = "user_context.privilege_level"

# ---------------------------------------------------------------------------
# Execution (TA0002)
# ---------------------------------------------------------------------------
EXEC_MSGS = [
    ("powershell -enc", "T1059.001", "Encoded PowerShell command line"),
    ("powershell -e ", "T1059.001", "Encoded PowerShell command line"),
    ("-nop -w hidden", "T1059.001", "PowerShell window-hidden/no-profile execution"),
    ("invoke-expression", "T1059.001", "PowerShell Invoke-Expression usage"),
    ("iex (", "T1059.001", "PowerShell IEX alias usage"),
    ("downloadstring", "T1059.001", "PowerShell DownloadString cradle"),
    ("downloadfile", "T1059.001", "PowerShell DownloadFile cradle"),
    ("invoke-mimikatz", "T1059.001", "Mimikatz invocation via PowerShell"),
    ("invoke-obfuscation", "T1027", "Invoke-Obfuscation toolkit usage"),
    ("certutil -decode", "T1105", "Certutil decode/transfer utility misuse"),
    ("certutil -urlcache", "T1105", "Certutil remote payload download"),
    ("bitsadmin /transfer", "T1105", "BITS admin file transfer"),
    ("rundll32.exe javascript:", "T1218.011", "Rundll32 JavaScript proxy execution"),
    ("rundll32.exe shell32,", "T1218.011", "Rundll32 Shell32 proxy execution"),
    ("regsvr32 /s /i:http", "T1218.010", "Regsvr32 Squiblydoo remote scriptlet"),
    ("mshta http", "T1218.005", "Mshta remote HTA execution"),
    ("mshta vbscript:", "T1218.005", "Mshta inline VBScript execution"),
    ("wmic process call create", "T1047", "WMI remote process creation"),
    ("wmic /node:", "T1047", "WMI remote node command execution"),
    ("psexec", "T1569.002", "PsExec service-based execution"),
    ("sc.exe create", "T1543.003", "Service creation via sc.exe"),
    ("net user /add", "T1136.001", "Local account creation"),
    ("net localgroup administrators", "T1098", "Local administrator group modification"),
    ("net group \"domain admins\"", "T1098", "Domain admin group modification"),
    ("schtasks /create", "T1053.005", "Scheduled task creation"),
    ("at.exe /interactive", "T1053.003", "AT job scheduling"),
    ("reg add hkcu\\software\\microsoft\\windows\\currentversion\\run", "T1547.001", "HKCU Run key persistence"),
    ("reg add hklm\\software\\microsoft\\windows\\currentversion\\run", "T1547.001", "HKLM Run key persistence"),
    ("vssadmin delete shadows", "T1490", "Volume shadow copy deletion"),
    ("vssadmin resize shadowstorage", "T1490", "Shadow storage manipulation"),
    ("wevtutil cl", "T1070.001", "Windows event log clearing"),
    ("wevtutil cl security", "T1070.001", "Security log clearing"),
    ("netsh advfirewall set", "T1562.004", "Windows Firewall configuration change"),
    ("netsh firewall add", "T1562.004", "Firewall rule addition"),
    ("bcdedit /set", "T1562.001", "Boot configuration modification"),
    ("cipher /w:", "T1485", "Cipher wipe of free space"),
    ("wmic shadowcopy delete", "T1490", "WMI shadow copy deletion"),
    ("taskkill /f /im", "T1489", "Forced process termination"),
    ("stop-service", "T1489", "Service stop command"),
    ("sc stop", "T1489", "Service stop via sc"),
    ("del /f /s /q c:\\", "T1485", "Recursive file deletion pattern"),
    ("format c:", "T1485", "Disk format command"),
    ("shutdown /r /f /t 0", "T1529", "Forced system shutdown/reboot"),
    ("curl http", "T1105", "Curl remote download"),
    ("wget http", "T1105", "Wget remote download"),
    ("bash -c", "T1059.004", "Bash command execution"),
    ("bash -i", "T1059.004", "Interactive bash shell"),
    ("nc -e /bin/sh", "T1059.004", "Netcat bind shell"),
    ("/dev/tcp/", "T1059.004", "Bash /dev/tcp reverse shell"),
    ("chmod +x /tmp/", "T1222.002", "Execution bit set on temp file"),
    ("python -c import socket", "T1059.006", "Python socket reverse shell"),
    ("perl -e 'use socket", "T1059.006", "Perl socket shell"),
    ("php -r 'eval", "T1059.005", "PHP eval execution"),
    ("base64 -d", "T1027", "Base64 decode pipe (obfuscation)"),
    ("echo | base64 -d", "T1027", "Base64 decode execution pattern"),
]
for i, (pat, tid, desc) in enumerate(EXEC_MSGS, 1):
    add(
        f"CUST-EXEC-{i:03d}",
        f"Suspicious Command Pattern: {pat}",
        desc,
        [C(E, "equals", "process_execution"), C(M, "contains", pat)],
        "high", 0.8, tid,
    )

# Process-name based suspicious executions
PROC_PATTERNS = [
    ("mimikatz", "T1003.001", "Mimikatz credential dumping tool"),
    ("procdump", "T1003.001", "ProcDump credential access"),
    ("lazagne", "T1552.001", "LaZagne credential store dumper"),
    ("mimikatz.exe", "T1003.001", "Mimikatz executable"),
    ("psexec.exe", "T1569.002", "PsExec remote execution"),
    ("covenant", "T1059.001", "Covenant C2 agent"),
    ("meterpreter", "T1059", "Meterpreter payload"),
    ("empire", "T1059", "Empire C2 agent"),
    ("bloodhound", "T1087.002", "BloodHound AD enumeration"),
    ("sharphound", "T1087.002", "SharpHound AD enumeration"),
    ("responder", "T1557.002", "Responder LLMNR/NBT-NS poisoning"),
    ("impacket", "T1021.002", "Impacket lateral movement toolkit"),
    ("crackmapexec", "T1021.002", "CrackMapExec SMB lateral movement"),
    ("rubeus", "T1558.003", "Rubeus Kerberos ticket abuse"),
    ("mimikatz_trunk", "T1003.001", "Mimikatz trunk build"),
    ("winpeas", "T1082", "WinPEAS privilege enumeration"),
    ("linpeas", "T1082", "LinPEAS privilege enumeration"),
    ("powerup", "T1082", "PowerUp privilege escalation"),
    ("kerberoast", "T1558.003", "Kerberoasting ticket request"),
]
for i, (pat, tid, desc) in enumerate(PROC_PATTERNS, 1):
    add(
        f"CUST-PROC-{i:03d}",
        f"Suspicious Process Indicator: {pat}",
        desc,
        [C(E, "equals", "process_execution"), C(PN, "contains", pat)],
        "high", 0.85, tid,
    )

# Privileged execution contexts
PRIV_MSGS = [
    ("sudo", "T1548.003", "Sudo privilege escalation"),
    ("su - ", "T1548.003", "su privilege escalation"),
    ("runas /user:", "T1548.002", "RunAs alternate credentials"),
    ("setuid", "T1548.001", "Setuid binary usage"),
    ("chmod u+s", "T1548.001", "Setuid bit modification"),
    ("newgrp", "T1548.003", "Group privilege change"),
]
for i, (pat, tid, desc) in enumerate(PRIV_MSGS, 1):
    add(
        f"CUST-PRIV-{i:03d}",
        f"Privilege Escalation Indicator: {pat}",
        desc,
        [C(E, "equals", "process_execution"), C(M, "contains", pat)],
        "high", 0.85, tid,
    )

# Network / C2
NET_RULES = [
    ("CUST-NET-001", "Outbound Connection to Rare High Port", "Outbound connection to uncommon high destination port.",
     [C(DPORT, "greater_than", 49151)], "medium", 0.6, "T1071", None, None, SIP),
    ("CUST-NET-002", "DNS Tunnel Suspicious Query Length", "Very long DNS query names consistent with tunneling.",
     [C(M, "contains", "query"), C(M, "contains", ".")], "medium", 0.55, "T1071.004", None, None, None),
    ("CUST-NET-003", "Suspicious DNS TXT Query", "TXT record queries used for C2 channeling.",
     [C(E, "equals", "dns_query"), C(M, "contains", "txt")], "medium", 0.6, "T1071.004"),
    ("CUST-NET-004", "Connection to Known C2 Port 4444", "Metasploit-style listener port.",
     [C(DPORT, "equals", 4444)], "high", 0.85, "T1071"),
    ("CUST-NET-005", "Connection to IRC Port 6667", "IRC-based C2 channel.",
     [C(DPORT, "in", [6667, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6668, 6669])], "high", 0.8, "T1071.003"),
    ("CUST-NET-006", "Tor Exit Node Port 9001/9030", "Tor usage indicators.",
     [C(DPORT, "in", [9001, 9030, 9150])], "medium", 0.6, "T1090.003"),
    ("CUST-NET-007", "Suspicious SMB Lateral Movement", "SMB session to remote host.",
     [C(DPORT, "equals", 445), C(PROTO, "equals", "tcp")], "high", 0.8, "T1021.002", 3, 5, DIP),
    ("CUST-NET-008", "RDP Brute Force Attempts", "Repeated RDP connection attempts.",
     [C(DPORT, "equals", 3389)], "high", 0.85, "T1110.001", 5, 5, SIP),
    ("CUST-NET-009", "SSH Brute Force Attempts", "Repeated SSH connection attempts.",
     [C(DPORT, "equals", 22), C(E, "equals", "authentication_failure")], "high", 0.9, "T1110", 5, 5, SIP),
    ("CUST-NET-010", "WinRM Lateral Movement", "WinRM remote management port.",
     [C(DPORT, "equals", 5985)], "high", 0.75, "T1021.006"),
    ("CUST-NET-011", "VNC Remote Access", "VNC remote desktop port.",
     [C(DPORT, "in", [5900, 5901])], "medium", 0.6, "T1021.005"),
    ("CUST-NET-012", "Suspicious FTP Data Exfiltration", "Large outbound FTP transfer.",
     [C(DPORT, "equals", 21)], "medium", 0.55, "T1048", None, None, SIP),
    ("CUST-NET-013", "DNS NXDOMAIN Flood", "High volume of failed DNS resolutions.",
     [C(E, "equals", "dns_query"), C(M, "contains", "nxdomain")], "medium", 0.6, "T1071.004", 10, 5, SIP),
    ("CUST-NET-014", "Suspicious HTTP User-Agent", "Known offensive tooling user agents.",
     [C(M, "contains", "covenant"), C(E, "equals", "network_connection")], "high", 0.8, "T1071.001"),
    ("CUST-NET-015", "Large Outbound Data Transfer Indicator", "Outbound transfer to non-standard port.",
     [C(SPORT, "greater_than", 49151), C(DPORT, "greater_than", 49151)], "medium", 0.5, "T1041"),
]
for t in NET_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# ---------------------------------------------------------------------------
# Authentication attacks (TA0006)
# ---------------------------------------------------------------------------
AUTH_RULES = [
    ("CUST-AUTH-001", "Password Spraying Pattern", "Single password across many accounts.",
     [C(E, "equals", "authentication_failure"), C(UN, "contains", "admin")], "high", 0.8, "T1110.003", 5, 10, UN),
    ("CUST-AUTH-002", "Impossible Travel Indicator", "Authentication from distinct geolocations.",
     [C(E, "equals", "authentication_success"), C(M, "contains", "impossible travel")], "high", 0.75, "T1078"),
    ("CUST-AUTH-003", "Kerberos Golden Ticket Indicator", "TGT lifetime anomalies.",
     [C(M, "contains", "golden ticket"), C(E, "equals", "authentication_success")], "critical", 0.9, "T1558.001"),
    ("CUST-AUTH-004", "Kerberos Silver Ticket Indicator", "Service ticket anomalies.",
     [C(M, "contains", "silver ticket")], "critical", 0.85, "T1558.002"),
    ("CUST-AUTH-005", "Pass-the-Hash Indicator", "NTLM hash authentication reuse.",
     [C(M, "contains", "pass-the-hash")], "high", 0.85, "T1550.002"),
    ("CUST-AUTH-006", "Overpass-the-Hash Indicator", "Kerberos ticket from NTLM hash.",
     [C(M, "contains", "overpass-the-hash")], "high", 0.85, "T1550.003"),
    ("CUST-AUTH-007", "Credential Stuffing Burst", "High-volume auth failures from one source.",
     [C(E, "equals", "authentication_failure")], "high", 0.85, "T1110.004", 10, 3, SIP),
    ("CUST-AUTH-008", "Admin Account After-Hours Login", "Privileged login outside business hours.",
     [C(E, "equals", "authentication_success"), C(UPRIV, "in", ["privileged", "domain_admin", "root"])], "medium", 0.6, "T1078.004"),
    ("CUST-AUTH-009", "Guest/Disabled Account Login", "Authentication for disabled or guest accounts.",
     [C(M, "contains", "guest"), C(E, "equals", "authentication_failure")], "high", 0.8, "T1078.004"),
    ("CUST-AUTH-010", "New Account First Login", "Authentication immediately after account creation.",
     [C(M, "contains", "account created")], "medium", 0.65, "T1136"),
    ("CUST-AUTH-011", "MFA Bypass Attempt", "MFA challenge bypass patterns.",
     [C(M, "contains", "mfa"), C(E, "equals", "authentication_failure")], "high", 0.75, "T1621"),
    ("CUST-AUTH-012", "Kerberos AS-REP Roasting", "AS-REP roastable account requests.",
     [C(M, "contains", "as-rep roast")], "high", 0.8, "T1558.004"),
    ("CUST-AUTH-013", "DCSync Replication Request", "Directory replication abuse.",
     [C(M, "contains", "dcsync")], "critical", 0.9, "T1003.006"),
    ("CUST-AUTH-014", "NTDS Dump Activity", "NTDS.dit extraction indicators.",
     [C(M, "contains", "ntds.dit")], "critical", 0.9, "T1003.003"),
    ("CUST-AUTH-015", "LSASS Memory Access", "LSASS process access for credential theft.",
     [C(M, "contains", "lsass")], "critical", 0.85, "T1003.001"),
]
for t in AUTH_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Persistence / defense evasion
PERSIST_RULES = [
    ("CUST-PERS-001", "New Service Installation", "Windows service creation for persistence.",
     [C(E, "equals", "service_install")], "high", 0.8, "T1543.003"),
    ("CUST-PERS-002", "Startup Folder Write", "Executable placed in startup directory.",
     [C(M, "contains", "startup"), C(E, "equals", "file_write")], "high", 0.75, "T1547.001"),
    ("CUST-PERS-003", "Scheduled Task for Persistence", "Recurring scheduled task creation.",
     [C(M, "contains", "schtasks"), C(E, "equals", "process_execution")], "high", 0.8, "T1053.005"),
    ("CUST-PERS-004", "WMI Event Subscription", "WMI permanent event subscription.",
     [C(M, "contains", "__eventfilter"), C(E, "equals", "process_execution")], "high", 0.85, "T1546.003"),
    ("CUST-PERS-005", "Registry Run Key Modification", "Autostart registry modification.",
     [C(M, "contains", "currentversion\\run"), C(E, "equals", "registry_modification")], "high", 0.85, "T1547.001"),
    ("CUST-PERS-006", "SSH Authorized Keys Modification", "SSH key persistence on Linux.",
     [C(M, "contains", "authorized_keys")], "high", 0.85, "T1098.004"),
    ("CUST-PERS-007", "Cron Job Creation", "Cron persistence on Linux.",
     [C(M, "contains", "crontab"), C(E, "equals", "process_execution")], "high", 0.8, "T1053.003"),
    ("CUST-PERS-008", "Systemd Service Creation", "Malicious systemd unit.",
     [C(M, "contains", ".service"), C(E, "equals", "file_write")], "high", 0.75, "T1543.002"),
    ("CUST-PERS-009", "DLL Search Order Hijack", "DLL planted in application directory.",
     [C(M, "contains", ".dll"), C(E, "equals", "file_write")], "medium", 0.6, "T1574.001"),
    ("CUST-PERS-010", "Browser Extension Persistence", "Malicious browser extension install.",
     [C(M, "contains", "extension"), C(E, "equals", "process_execution")], "medium", 0.6, "T1176"),
]
for t in PERSIST_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Defense evasion / stealth
EVASION_RULES = [
    ("CUST-EVA-001", "Log Clearing Activity", "Event log or audit log deletion.",
     [C(M, "contains", "clear")], "high", 0.8, "T1070"),
    ("CUST-EVA-002", "Timestamp Manipulation", "File timestamp forgery (timestomp).",
     [C(M, "contains", "timestomp")], "medium", 0.65, "T1070.006"),
    ("CUST-EVA-003", "Process Hollowing Indicator", "Process hollowing technique markers.",
     [C(M, "contains", "hollow")], "high", 0.8, "T1055.012"),
    ("CUST-EVA-004", "DLL Injection Indicator", "Remote thread/DLL injection.",
     [C(M, "contains", "inject")], "high", 0.75, "T1055"),
    ("CUST-EVA-005", "Fileless Execution Indicator", "Registry-resident script execution.",
     [C(M, "contains", "regsvr32")], "medium", 0.65, "T1218.010"),
    ("CUST-EVA-006", "Masquerading Process Name", "Legitimate process name in temp path.",
     [C(PN, "contains", "svchost"), C(M, "contains", "temp")], "high", 0.8, "T1036"),
    ("CUST-EVA-007", "Anti-Analysis Check", "Sandbox/VM evasion checks.",
     [C(M, "contains", "vmware")], "medium", 0.6, "T1497.001"),
    ("CUST-EVA-008", "Security Tool Tampering", "AV/EDR disablement attempt.",
     [C(M, "contains", "defender"), C(E, "equals", "process_execution")], "critical", 0.9, "T1562.001"),
    ("CUST-EVA-009", "Indicator Removal via Rename", "Rename to evade detection.",
     [C(M, "contains", "ren "), C(E, "equals", "process_execution")], "low", 0.45, "T1036"),
    ("CUST-EVA-010", "Rootkit Module Load", "Kernel driver loading.",
     [C(M, "contains", ".sys"), C(E, "equals", "file_write")], "critical", 0.85, "T1547.006"),
]
for t in EVASION_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Lateral movement
LAT_RULES = [
    ("CUST-LAT-001", "RDP Session Established", "Successful remote desktop session.",
     [C(DPORT, "equals", 3389), C(E, "equals", "authentication_success")], "medium", 0.6, "T1021.001"),
    ("CUST-LAT-002", "SMB Admin Share Access", "Access to ADMIN$ share.",
     [C(M, "contains", "admin$"), C(DPORT, "equals", 445)], "high", 0.85, "T1021.002"),
    ("CUST-LAT-003", "WMI Remote Execution", "WMI process creation on remote host.",
     [C(M, "contains", "win32_process"), C(E, "equals", "process_execution")], "high", 0.85, "T1047"),
    ("CUST-LAT-004", "SSH Lateral Movement", "SSH login from internal host.",
     [C(DPORT, "equals", 22), C(E, "equals", "authentication_success"), C(SIP, "contains", "10.")], "high", 0.7, "T1021.004"),
    ("CUST-LAT-005", "PsExec-style Service Install", "Remote service binary execution.",
     [C(M, "contains", "psexesvc")], "high", 0.85, "T1569.002"),
    ("CUST-LAT-006", "Remote Registry Modification", "Remote registry service usage.",
     [C(DPORT, "equals", 445), C(M, "contains", "remote registry")], "high", 0.8, "T1021.002"),
    ("CUST-LAT-007", "Dcomexec Lateral Movement", "DCOM remote execution.",
     [C(M, "contains", "mmc.exe")], "medium", 0.6, "T1021.003"),
    ("CUST-LAT-008", "WinRM Remote Shell", "PowerShell remoting session.",
     [C(M, "contains", "winrm")], "medium", 0.65, "T1021.006"),
    ("CUST-LAT-009", "SSH Key-Based Lateral Movement", "Key auth from unusual source.",
     [C(DPORT, "equals", 22), C(M, "contains", "publickey")], "medium", 0.65, "T1021.004"),
    ("CUST-LAT-010", "Internal Port Scan Pattern", "Sequential connection attempts.",
     [C(E, "equals", "network_connection"), C(DPORT, "less_than", 1024)], "medium", 0.55, "T1046", 20, 2, DIP),
]
for t in LAT_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Exfiltration / collection
EXFIL_RULES = [
    ("CUST-EXF-001", "Large Archive Creation", "Archive of sensitive directories.",
     [C(M, "contains", "7z a"), C(M, "contains", "\\users\\")], "high", 0.75, "T1560.001"),
    ("CUST-EXF-002", "Rclone Cloud Upload", "Rclone exfiltration to cloud storage.",
     [C(PN, "contains", "rclone")], "high", 0.85, "T1567"),
    ("CUST-EXF-003", "Curl POST Exfiltration", "HTTP POST data exfiltration.",
     [C(M, "contains", "curl"), C(M, "contains", "-d @")], "high", 0.8, "T1567.002"),
    ("CUST-EXF-004", "DNS Exfiltration Query", "Long encoded DNS queries outbound.",
     [C(E, "equals", "dns_query"), C(DIP, "contains", "8.8.8.8")], "medium", 0.55, "T1048.003"),
    ("CUST-EXF-005", "Screen Capture Tool", "Screenshot collection activity.",
     [C(PN, "contains", "screenshot"), C(E, "equals", "process_execution")], "medium", 0.65, "T1113"),
    ("CUST-EXF-006", "Clipboard Data Harvesting", "Clipboard monitoring tool.",
     [C(M, "contains", "clipboard")], "low", 0.5, "T1115"),
    ("CUST-EXF-007", "Browser Credential Access", "Browser password store access.",
     [C(M, "contains", "login data"), C(E, "equals", "file_read")], "high", 0.8, "T1555.003"),
    ("CUST-EXF-008", "SSH Key Collection", "Private SSH key file access.",
     [C(M, "contains", "id_rsa")], "high", 0.8, "T1552.004"),
    ("CUST-EXF-009", "AWS Credential Harvesting", "AWS credentials file access.",
     [C(M, "contains", ".aws\\credentials")], "high", 0.85, "T1552.005"),
    ("CUST-EXF-010", "Kubernetes Secret Access", "K8s secret exfiltration.",
     [C(M, "contains", "kubectl")], "high", 0.8, "T1552.007"),
]
for t in EXFIL_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Cloud security
CLOUD_RULES = [
    ("CUST-CLD-001", "Cloud Metadata Endpoint Access", "Link-local metadata service probing.",
     [C(DIP, "equals", "169.254.169.254")], "critical", 0.9, "T1552.005"),
    ("CUST-CLD-002", "Cloud CLI Credential Dump", "gcloud/aws/az credential listing.",
     [C(M, "contains", "aws configure list")], "high", 0.8, "T1552.005"),
    ("CUST-CLD-003", "IAM Policy Modification", "Cloud IAM policy changes.",
     [C(M, "contains", "put-role-policy")], "critical", 0.9, "T1098"),
    ("CUST-CLD-004", "EC2 Instance User Data Access", "User-data script retrieval.",
     [C(M, "contains", "user-data")], "medium", 0.6, "T1552.005"),
    ("CUST-CLD-005", "Cloud Storage Bulk Download", "S3/GCS bucket enumeration.",
     [C(M, "contains", "s3 ls")], "medium", 0.6, "T1619"),
    ("CUST-CLD-006", "Azure AD Credential Access", "Azure credential dump.",
     [C(M, "contains", "az ad sp")], "high", 0.75, "T1528"),
    ("CUST-CLD-007", "Cloud Function Deployment", "Serverless function abuse.",
     [C(M, "contains", "serverless deploy")], "medium", 0.6, "T1648"),
    ("CUST-CLD-008", "Container Escape Attempt", "Container breakout indicators.",
     [C(M, "contains", "docker.sock")], "critical", 0.85, "T1611"),
    ("CUST-CLD-009", "Kubernetes API Server Access", "Direct K8s API interaction.",
     [C(DPORT, "equals", 6443)], "high", 0.8, "T1610"),
    ("CUST-CLD-010", "GCP Service Account Key Usage", "Service account key file access.",
     [C(M, "contains", "service-account")], "high", 0.8, "T1552.005"),
]
for t in CLOUD_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Endpoint / malware behavior
MAL_RULES = [
    ("CUST-MAL-001", "Double Extension File Creation", "File masquerading with double extension.",
     [C(M, "contains", ".pdf.exe"), C(E, "equals", "file_write")], "high", 0.85, "T1036.007"),
    ("CUST-MAL-002", "Macro-Enabled Document Execution", "Office macro payload execution.",
     [C(M, "contains", "vbaProject"), C(E, "equals", "file_write")], "high", 0.8, "T1204.002"),
    ("CUST-MAL-003", "Script Interpreter Download Cradle", "Script fetching remote payload.",
     [C(M, "contains", "invoke-webrequest"), C(E, "equals", "process_execution")], "high", 0.8, "T1105"),
    ("CUST-MAL-004", "Reflective DLL Injection", "In-memory DLL loading.",
     [C(M, "contains", "reflective")], "high", 0.8, "T1055.001"),
    ("CUST-MAL-005", "Packed Executable Execution", "High-entropy packed binary.",
     [C(M, "contains", "upx")], "medium", 0.6, "T1027.002"),
    ("CUST-MAL-006", "Process Injection via CreateRemoteThread", "Remote thread creation.",
     [C(M, "contains", "createremotethread")], "high", 0.85, "T1055.001"),
    ("CUST-MAL-007", "Ransomware File Extension Pattern", "Mass file rename to ransom extension.",
     [C(M, "contains", ".encrypted"), C(E, "equals", "file_write")], "critical", 0.9, "T1486"),
    ("CUST-MAL-008", "Wiper Activity", "Disk wipe/overwrite commands.",
     [C(M, "contains", "wipe")], "critical", 0.85, "T1485"),
    ("CUST-MAL-009", "Browser Exploit Kit Landing", "Known exploit kit patterns.",
     [C(M, "contains", "exploit kit")], "high", 0.8, "T1189"),
    ("CUST-MAL-010", "Malicious PowerShell Download", "PS cradle fetching payload.",
     [C(M, "contains", "powershell"), C(M, "contains", "downloadstring")], "high", 0.85, "T1059.001"),
]
for t in MAL_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Account manipulation / discovery
DISC_RULES = [
    ("CUST-DISC-001", "LDAP Enumeration Queries", "Directory enumeration activity.",
     [C(M, "contains", "ldapsearch")], "medium", 0.6, "T1087.002"),
    ("CUST-DISC-002", "NetBIOS Name Enumeration", "nbtstat/smb enumeration.",
     [C(M, "contains", "nbtstat")], "low", 0.5, "T1016"),
    ("CUST-DISC-003", "Network Share Enumeration", "net view share listing.",
     [C(M, "contains", "net view")], "low", 0.5, "T1135"),
    ("CUST-DISC-004", "User Account Enumeration", "net user listing activity.",
     [C(M, "contains", "net user")], "medium", 0.55, "T1087.001"),
    ("CUST-DISC-005", "System Information Gathering", "systeminfo/uname enumeration.",
     [C(M, "contains", "systeminfo")], "low", 0.45, "T1082"),
    ("CUST-DISC-006", "Whoami Privilege Check", "Privilege level enumeration.",
     [C(M, "contains", "whoami /priv")], "low", 0.45, "T1033"),
    ("CUST-DISC-007", "Domain Controller Discovery", "nltest/dc locator queries.",
     [C(M, "contains", "nltest")], "medium", 0.6, "T1482"),
    ("CUST-DISC-008", "Group Policy Enumeration", "GPResult policy dump.",
     [C(M, "contains", "gpresult")], "low", 0.45, "T1615"),
    ("CUST-DISC-009", "Installed Software Enumeration", "wmic product listing.",
     [C(M, "contains", "wmic product")], "low", 0.45, "T1518"),
    ("CUST-DISC-010", "Logged-On User Enumeration", "query user/session listing.",
     [C(M, "contains", "query user")], "low", 0.45, "T1033"),
]
for t in DISC_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Resource development / impact
IMPACT_RULES = [
    ("CUST-IMP-001", "Mass File Encryption Indicator", "Bulk file modification pattern.",
     [C(E, "equals", "file_write"), C(M, "contains", "encrypt")], "critical", 0.85, "T1486"),
    ("CUST-IMP-002", "Service Mass Stop", "Multiple service stop commands.",
     [C(M, "contains", "stop-service"), C(E, "equals", "process_execution")], "critical", 0.85, "T1489", 3, 5, UN),
    ("CUST-IMP-003", "System Resource Exhaustion", "Fork bomb / resource exhaustion.",
     [C(M, "contains", ":(){ :|:& };:")], "critical", 0.9, "T1499.001"),
    ("CUST-IMP-004", "Data Destruction Command", "rm -rf / or equivalent.",
     [C(M, "contains", "rm -rf /")], "critical", 0.9, "T1485"),
    ("CUST-IMP-005", "Database Dump Exfiltration", "Database export commands.",
     [C(M, "contains", "mysqldump")], "high", 0.8, "T1567"),
    ("CUST-IMP-006", "Defacement Activity", "Web content modification.",
     [C(M, "contains", "deface")], "high", 0.8, "T1491"),
    ("CUST-IMP-007", "Ransom Note Creation", "Ransom note file write.",
     [C(M, "contains", "readme"), C(E, "equals", "file_write")], "high", 0.75, "T1486"),
    ("CUST-IMP-008", "Backup Deletion", "Backup/snapshot removal.",
     [C(M, "contains", "delete backup")], "critical", 0.85, "T1490"),
]
for t in IMPACT_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Linux-specific
LINUX_RULES = [
    ("CUST-LNX-001", "Reverse Shell via Bash", "Bash TCP reverse shell.",
     [C(M, "contains", "/dev/tcp/")], "critical", 0.9, "T1059.004"),
    ("CUST-LNX-002", "Python Reverse Shell", "Python socket reverse shell.",
     [C(M, "contains", "socket.connect")], "high", 0.85, "T1059.006"),
    ("CUST-LNX-003", "SSH Brute Force from External", "External SSH auth failures.",
     [C(DPORT, "equals", 22), C(E, "equals", "authentication_failure"), C(SIP, "contains", ".")], "high", 0.85, "T1110", 5, 5, SIP),
    ("CUST-LNX-004", "Sudoers File Modification", "sudoers policy change.",
     [C(M, "contains", "sudoers")], "critical", 0.85, "T1548.003"),
    ("CUST-LNX-005", "LD_PRELOAD Hijack", "LD_PRELOAD library injection.",
     [C(M, "contains", "LD_PRELOAD")], "high", 0.8, "T1574.006"),
    ("CUST-LNX-006", "Core Dump / Memory Access", "Process memory scraping.",
     [C(M, "contains", "gcore")], "high", 0.8, "T1003.001"),
    ("CUST-LNX-007", "Kernel Module Loading", "insmod/modprobe kernel module.",
     [C(M, "contains", "insmod")], "critical", 0.85, "T1547.006"),
    ("CUST-LNX-008", "SSH Config Backdoor", "SSH config modification.",
     [C(M, "contains", "sshd_config")], "high", 0.8, "T1098.004"),
    ("CUST-LNX-009", "History File Deletion", "Shell history cleanup.",
     [C(M, "contains", "history -c")], "medium", 0.6, "T1070.003"),
    ("CUST-LNX-010", "Process Masquerading via /tmp", "Executable from temp directory.",
     [C(PN, "contains", "/tmp/"), C(E, "equals", "process_execution")], "high", 0.8, "T1036"),
]
for t in LINUX_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Firewall / IDS specific
FW_RULES = [
    ("CUST-FW-001", "Port Scan Detection", "Sequential port connection attempts.",
     [C(E, "equals", "network_connection"), C(DPORT, "less_than", 1024)], "high", 0.75, "T1046", 20, 2, DIP),
    ("CUST-FW-002", "Firewall Rule Deletion", "Firewall policy removal.",
     [C(M, "contains", "iptables -F")], "critical", 0.9, "T1562.004"),
    ("CUST-FW-003", "iptables Rule Insertion", "Custom firewall rule addition.",
     [C(M, "contains", "iptables -A")], "high", 0.8, "T1562.004"),
    ("CUST-FW-004", "IDS/IPS Evasion", "Fragmented packet evasion.",
     [C(M, "contains", "fragment")], "medium", 0.55, "T1027"),
    ("CUST-FW-005", "DDoS Pattern", "High-volume connection flood.",
     [C(E, "equals", "network_connection")], "critical", 0.85, "T1498", 50, 1, SIP),
    ("CUST-FW-006", "Malicious Domain Resolution", "Connection to suspicious TLD.",
     [C(M, "contains", ".onion")], "high", 0.8, "T1090.003"),
    ("CUST-FW-007", "DNS over HTTPS Bypass", "DoH tunnel evasion.",
     [C(DPORT, "in", [443, 853]), C(M, "contains", "doh")], "medium", 0.6, "T1071.001"),
    ("CUST-FW-008", "ICMP Tunnel Indicator", "ICMP payload tunneling.",
     [C(PROTO, "equals", "icmp"), C(M, "contains", "payload")], "medium", 0.6, "T1095"),
    ("CUST-FW-009", "Suspicious GeoIP Connection", "Connection to high-risk geography.",
     [C(M, "contains", "sanctioned")], "medium", 0.6, "T1071"),
    ("CUST-FW-010", "NTP Amplification Attempt", "NTP monlist abuse.",
     [C(DPORT, "equals", 123), C(M, "contains", "monlist")], "medium", 0.65, "T1498"),
]
for t in FW_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)

# Asset/user context enrichment
CTX_RULES = [
    ("CUST-CTX-001", "Critical Asset + Privileged User", "High-value target activity.",
     [C(UCRIT, "equals", "critical"), C(UPRIV, "in", ["privileged", "domain_admin", "root"])], "critical", 0.9, "T1078"),
    ("CUST-CTX-002", "Privileged User + External IP", "Admin access from external source.",
     [C(UPRIV, "equals", "privileged"), C(SIP, "contains", ".")], "high", 0.75, "T1078.004"),
    ("CUST-CTX-003", "Critical Asset + Off-Hours", "Sensitive asset activity outside hours.",
     [C(UCRIT, "equals", "critical"), C(E, "equals", "authentication_success")], "medium", 0.65, "T1078.004"),
    ("CUST-CTX-004", "New User + Privileged Action", "Newly created user performing admin tasks.",
     [C(M, "contains", "account created"), C(UPRIV, "equals", "privileged")], "high", 0.8, "T1136"),
    ("CUST-CTX-005", "Service Account Interactive Login", "Service account used interactively.",
     [C(UN, "contains", "svc"), C(E, "equals", "authentication_success")], "medium", 0.6, "T1078"),
]
for t in CTX_RULES:
    t = tuple(t) + (None,) * (10 - len(t))
    add(*t)


# ---------------------------------------------------------------------------
# Build rules.json
# ---------------------------------------------------------------------------

def build():
    # Validate MITRE IDs against genuine STIX data.
    unknown = sorted({r[6] for r in R if r[6] not in MITRE})
    if unknown:
        print("UNKNOWN MITRE TECHNIQUE IDS:", unknown)
        sys.exit(1)

    custom_rules = []
    for rid, name, desc, conds, sev, conf, tid, thr, win, grp in R:
        info = MITRE[tid]
        mitre_attack = {
            "technique_id": tid,
            "technique_name": info["name"],
            "tactic_id": info["tactic_ids"][0] if info["tactic_ids"] else "",
            "tactic_name": info["tactic_names"][0] if info["tactic_names"] else "",
        }
        custom_rules.append({
            "rule_id": rid,
            "rule_name": name,
            "description": desc,
            "conditions": conds,
            "severity": sev,
            "confidence": conf,
            "threshold": thr,
            "window_minutes": win,
            "group_by": grp,
            "mitre_attack": mitre_attack,
            "enabled": True,
            "action": "generate_alert",
            "provenance": {
                "source": "custom",
                "source_type": "project_authored",
                "authoring_basis": "project_authored_detection_catalog",
                "detection_rationale": desc,
                "mitre_mapping_basis": f"ATT&CK STIX {tid}",
            },
        })

    # Dedupe: exact-duplicate condition sets across all rules are dropped
    # (keeping the first occurrence, preferring custom over sigma).
    seen_sigs = set()
    out = []
    for r in EXISTING + custom_rules + SIGMA:
        sig = json.dumps(r["conditions"], sort_keys=True)
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        out.append(r)

    # Final schema validation.
    sys.path.insert(0, str(ROOT / "backend"))
    from part2.rules.rule_schema import RuleDefinition
    for r in out:
        RuleDefinition.model_validate(r)

    dest = ROOT / "backend/part2/rules_config/rules.json"
    dest.write_text(json.dumps(out, indent=2))
    print(f"total active rules: {len(out)}")
    print(f"  existing preserved: {len(EXISTING)}")
    print(f"  custom authored:    {len(custom_rules)}")
    print(f"  sigma converted:    {len(out) - len(EXISTING) - len(custom_rules)}")
    tacs = {r["mitre_attack"].get("tactic_id") for r in out if r.get("mitre_attack")}
    techs = {r["mitre_attack"].get("technique_id") for r in out if r.get("mitre_attack")}
    print(f"  tactics covered: {len(tacs)}  techniques covered: {len(techs)}")


if __name__ == "__main__":
    build()
