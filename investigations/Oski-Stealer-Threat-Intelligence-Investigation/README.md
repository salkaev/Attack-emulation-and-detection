# Threat Intelligence & Malware Triage Report — Oski / Stealc Infostealer

| Field | Details |
| :--- | :--- |
| **Platform / Case** | CyberDefenders — Oski Lab |
| **Incident Type** | Malware Triage / Threat Intelligence (Infostealer) |
| **Report Date** | November 30, 2026 |
| **Target Sample** | `VPN.exe` / `VPN.exe.bin` (`311.50 KB`, PE32 executable) |
| **SHA-256** | `a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb` |
| **Malware Family** | Oski / Stealc Infostealer |
| **Tools Used** | VirusTotal, Recorded Future Triage, ANY.RUN Sandbox |

---

## 1. Executive Summary

An accountant received a phishing email titled *"Urgent New Order"* containing a fraudulent invoice (PowerPoint file) that triggered a SIEM alert for downloading a suspicious executable (`a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb`). Threat intelligence triage across **VirusTotal**, **Recorded Future Triage**, and **ANY.RUN** confirmed the payload is a credential-harvesting infostealer (**Oski / Stealc**, flagged by `62/71` security vendors on VirusTotal).

Key findings:
- **Sample Provenance:** Compiled on **`2022-09-28 17:40:46 UTC`** (first seen in the wild in September 2023) and exhibiting anti-analysis behaviors (`checks-cpu-name`, `detect-debug-environment`, `idle`, `self-delete`).
- **C2 & Staging Infrastructure:** Communicates with `http://171.22.28.221/5c06c05b7b34e8e6.php` and fetches external helper libraries from the same host — starting with **`sqlite3.dll`** (`http://171.22.28.221/9e226a84ec50246d/sqlite3.dll`) to parse local browser credential databases.
- **Configuration & Obfuscation:** Uses an RC4 key (`5329514621441247975720749009`) to decrypt its Base64-encoded strings/configuration.
- **Credential Theft & Anti-Forensics:** Targets web browser password stores (**MITRE `T1555` / `T1555.003`**) and sensitive files (`T1552.001`). After exfiltration, it spawns `cmd.exe` with a **5-second delay** (`timeout /t 5`) to delete its own binary (`VPN.exe`) and wipe all dropped `.dll` files from **`C:\ProgramData`**.

---

## 2. Investigation Walkthrough

### Q1. Malware Creation Timestamp
**Question:** *Determining the creation time of the malware can provide insights into its origin. What was the time of malware creation?*  
**Answer:** `2022-09-28 17:40`

Querying the sample hash (`a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb`) on **VirusTotal** under **Details → History** revealed the PE compilation timestamp:
- **Creation Time:** `2022-09-28 17:40:46 UTC`
- **First Submission:** `2023-09-23 22:02:55 UTC`
- **First Seen In The Wild:** `2023-09-23 22:33:33 UTC`

![VirusTotal Details History showing creation timestamp](screenshots/01-virustotal-history-creation-time.png)

---

### Q2. Command and Control (C2) Server
**Question:** *Identifying the command and control (C2) server that the malware communicates with can help trace back to the attacker. Which C2 server does the malware in the PPT file communicate with?*  
**Answer:** `http://171.22.28.221/5c06c05b7b34e8e6.php`

Under **Behavior → Memory Pattern Urls** (and corroborated by **Relations → Contacted URLs**) on VirusTotal, the primary C2 gate was identified as:
- `http://171.22.28.221/5c06c05b7b34e8e6.php`

Memory patterns also revealed UPX (`http://upx.sf.net`) and OpenSSL (`https://www.openssl.org/`) references consistent with packed infostealer builds.

![VirusTotal Memory Pattern URLs showing C2 endpoint](screenshots/02-virustotal-memory-pattern-urls.png)

---

### Q3. First Library Requested Post-Infection
**Question:** *Identifying the initial actions of the malware post-infection can provide insights into its primary objectives. What is the first library that the malware requests post-infection?*  
**Answer:** `sqlite3.dll`

Under **Relations → Contacted URLs** on VirusTotal (`62/71` detections, sample filename `VPN.exe.bin`), the malware requests a remote SQLite library immediately after establishing C2 contact:
- `http://171.22.28.221/9e226a84ec50246d/sqlite3.dll`

Infostealers such as Oski and Stealc download legitimate third-party DLLs (`sqlite3.dll`, NSS libraries, etc.) on demand into `C:\ProgramData` to keep the initial payload lightweight while reading encrypted SQLite browser databases (passwords, cookies, autofill data).

![VirusTotal Relations Contacted URLs showing sqlite3.dll](screenshots/03-virustotal-relations-contacted-urls.png)

---

### Q4. RC4 Decryption Key
**Question:** *By examining the provided Recorded Future Triage report, what RC4 key is used by the malware to decrypt its base64-encoded string?*  
**Answer:** `5329514621441247975720749009`

Inspecting the extracted malware configuration in the **Recorded Future Triage** report revealed the plaintext RC4 key (`rc4.plain`) used to decrypt internal Base64-encoded strings and C2 parameters:

```text
rc4.plain: 5329514621441247975720749009
```

![Recorded Future Triage malware configuration showing RC4 key](screenshots/04-triage-rc4-decryption-key.png)

---

### Q5. Primary MITRE ATT&CK Technique for Password Theft
**Question:** *By examining the MITRE ATT&CK techniques displayed in the Any.run sandbox report, identify the main MITRE technique (not sub-techniques) the malware uses to steal the user's password.*  
**Answer:** `T1555`

In the **ANY.RUN** process details (`PID 3484`, marked **Malicious**, Danger score `9`), the sandbox flagged credential harvesting from web browsers under sub-technique **`T1555.003`** (*Credentials from Password Stores: Credentials from Web Browsers*), whose parent technique is **`T1555`** (*Credentials from Password Stores*).

Additional notable findings in the same view:
- **`T1552.001`** — *Unsecured Credentials: Credentials In Files*
- **`T1070.004`** — *Indicator Removal: File Deletion* (`Starts CMD.EXE for self-deleting`)
- **`STEALC detected by memory dumps`** — memory signatures link this sample to the **Stealc** stealer family (closely related in architecture and behavior to Oski).

![ANY.RUN process details showing MITRE ATT&CK T1555.003 and Stealc detection](screenshots/05-anyrun-process-details-mitre.png)

---

### Q6–Q7. Target Directory for DLL Cleanup & Self-Deletion Delay
**Question Q6:** *By examining the child processes displayed in the Any.run sandbox report, which directory does the malware target for the deletion of all DLL files?*  
**Answer Q6:** `C:\ProgramData`

**Question Q7:** *Understanding the malware's behavior post-data exfiltration can give insights into its evasion techniques. By analyzing the child processes, after successfully exfiltrating the user's data, how many seconds does it take for the malware to self-delete?*  
**Answer Q7:** `5`

Examining the spawned child process `cmd.exe` (started at `+29031ms` under user `admin`) in **ANY.RUN** revealed the exact cleanup and self-deletion command:

```cmd
"C:\Windows\system32\cmd.exe" /c timeout /t 5 & del /f /q "C:\Users\admin\AppData\Local\Temp\VPN.exe" & del "C:\ProgramData\*.dll" & exit
```

This command waits **`5` seconds** (`timeout /t 5`) to allow the main stealer process to exit cleanly, forcefully deletes the payload (`%TEMP%\VPN.exe`), and removes all downloaded helper DLLs from **`C:\ProgramData`** to minimize forensic artifacts.

![ANY.RUN child cmd.exe process showing 5-second timeout and C:\ProgramData\*.dll deletion](screenshots/06-anyrun-cmd-self-delete-cleanup.png)

---

## 3. Attack Chain Summary

1. **Initial Delivery:** Phishing email (*"Urgent New Order"*) containing a malicious PowerPoint invoice triggers download of the stealer payload (`VPN.exe`).
2. **Execution & Anti-Analysis:** The PE32 binary checks CPU/debugging artifacts (`checks-cpu-name`, `detect-debug-environment`) and decrypts internal strings/C2 config using RC4 key `5329514621441247975720749009`.
3. **Staging Helper Modules:** Connects to C2 (`http://171.22.28.221/5c06c05b7b34e8e6.php`) and downloads `sqlite3.dll` (`http://171.22.28.221/9e226a84ec50246d/sqlite3.dll`) into `C:\ProgramData`.
4. **Collection & Exfiltration:** Extracts browser credentials (`T1555.003`) and sensitive files (`T1552.001`) and exfiltrates data to `171.22.28.221`.
5. **Cleanup & Defense Evasion:** Spawns `cmd.exe /c timeout /t 5` to wait 5 seconds, delete `%TEMP%\VPN.exe`, and wipe `C:\ProgramData\*.dll` (`T1070.004`).

---

## 4. Indicators of Compromise (IOCs)

### Network Indicators
| Type | Value | Context |
| :--- | :--- | :--- |
| IPv4 | `171.22.28.221` | C2 and DLL staging server |
| URL | `http://171.22.28.221/5c06c05b7b34e8e6.php` | Primary C2 check-in / exfiltration endpoint |
| URL | `http://171.22.28.221/9e226a84ec50246d/sqlite3.dll` | Remote `sqlite3.dll` download URL |

### Host & Malware Indicators
| Type | Value | Context |
| :--- | :--- | :--- |
| SHA-256 | `a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb` | Stealer PE32 binary (`VPN.exe` / `VPN.exe.bin`, `311.50 KB`) |
| RC4 Key | `5329514621441247975720749009` | Plaintext RC4 key (`rc4.plain`) for Base64 string decryption |
| File Path | `C:\Users\<user>\AppData\Local\Temp\VPN.exe` | Observed execution path in sandbox |
| Directory | `C:\ProgramData\*.dll` | Staging folder for downloaded DLLs (`sqlite3.dll`), wiped post-exfiltration |
| Command Line | `cmd.exe /c timeout /t 5 & del /f /q "...\VPN.exe" & del "C:\ProgramData\*.dll" & exit` | Post-exfiltration self-deletion and artifact cleanup |

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | Phishing: Spearphishing Attachment | `T1566.001` | Malicious PowerPoint invoice sent via *"Urgent New Order"* email |
| **Execution** | Command and Scripting Interpreter: Windows Command Shell | `T1059.003` | Spawning `cmd.exe` for delayed cleanup and self-deletion |
| **Defense Evasion** | Indicator Removal: File Deletion | `T1070.004` | Self-deletion of `VPN.exe` and `del "C:\ProgramData\*.dll"` after 5s timeout |
| **Defense Evasion** | Virtualization/Sandbox Evasion | `T1497` | Behavior tags `checks-cpu-name`, `detect-debug-environment`, `idle` |
| **Defense Evasion** | Deobfuscate/Decode Files or Information | `T1140` | RC4 decryption (`5329514621441247975720749009`) of Base64-encoded strings |
| **Credential Access** | Credentials from Password Stores: Credentials from Web Browsers | `T1555.003` (`T1555`) | Harvesting saved browser passwords using downloaded `sqlite3.dll` |
| **Credential Access** | Unsecured Credentials: Credentials In Files | `T1552.001` | Collecting credentials and personal data from local files |
| **Command and Control** | Ingress Tool Transfer | `T1105` | Downloading `sqlite3.dll` from `171.22.28.221` |
| **Command and Control** | Application Layer Protocol: Web Protocols | `T1071.001` | HTTP C2 communication to `http://171.22.28.221/5c06c05b7b34e8e6.php` |

---

## 6. Containment & Detection Recommendations

1. **Immediate Containment:**
   - Isolate the affected accountant workstation and block `171.22.28.221` at perimeter firewalls, web proxies, and DNS/EDR policies.
   - Force immediate password resets and active session/cookie revocation for all corporate and personal accounts stored in the user's browsers (infostealers exfiltrate session tokens alongside saved passwords).
2. **Threat Hunting & Scoping:**
   - Search EDR/proxy logs across the environment for HTTP requests to `171.22.28.221`, downloads of `sqlite3.dll` over HTTP, or executions matching SHA-256 `a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb`.
   - Quarantine the *"Urgent New Order"* phishing email across all mailboxes.
3. **Detection Engineering (Sigma / SIEM / EDR):**
   - Alert on `cmd.exe` command lines combining `timeout /t` with `del` targeting `%TEMP%\*.exe` or `C:\ProgramData\*.dll` (high-confidence infostealer cleanup pattern).
   - Monitor non-browser processes originating from `%TEMP%` or `%APPDATA%` accessing browser `Login Data` / `Cookies` files or writing `.dll` files directly to the root of `C:\ProgramData\`.
