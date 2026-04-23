// Rule Name: Detect File Encryption Activity - Potential Ransomware
// MITRE ATT&CK: T1486 - Data Encrypted for Impact
// Tactic: Impact
// Severity: High
// Author: [Muatez Mhgoub Margani] 
// Description: Detects rapid file modification events indicating ransomware encryption.
// Reference: https://attack.mitre.org/techniques/T1486/

let timeframe = 10m;
let threshold = 20;
SecurityEvent
| where TimeGenerated > ago(timeframe)
// 4663 = An attempt was made to access an object
| where EventID == 4663 and ObjectType == "File" 
| where ObjectName endswith ".docx" or ObjectName endswith ".pdf" or ObjectName endswith ".xlsx"
// استبعد العمليات الطبيعية زي الويندوز أبديت
| where ProcessName !has "svchost.exe" and ProcessName !has "MsMpEng.exe"
| summarize FileChanges = count() by Computer, Account, ProcessName, bin(TimeGenerated, 5m)
| where FileChanges > threshold
| extend AlertMessage = strcat("Potential Ransomware: ", FileChanges, " files modified in 5 minutes on ", Computer)
| project TimeGenerated, Computer, Account, ProcessName, FileChanges, AlertMessage
