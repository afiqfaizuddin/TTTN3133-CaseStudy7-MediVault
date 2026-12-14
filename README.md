# Flaw 5: Missing Authorization Check on Images (BOLA / IDOR)

Case Study 7: MediVault Diagnostic Imaging & DICOM Medical Vault (TTTN3133, group Nice Try).

`GET /pacs/image/download?study_uid=...` checks that the user is logged in but never checks that the
doctor is assigned to the study, so any doctor can read any patient's scan by changing `study_uid`.

| | |
|---|---|
| Topic | C3 Access Control |
| 7 Pernicious Kingdoms | Encapsulation |
| OWASP Top 10 2021 | A01 Broken Access Control (API1:2023 BOLA) |
| CWE | CWE-862, CWE-639 |

All data is fictitious. The demo is a small Java HTTP server that reproduces the endpoint logic.

## Layout
- `vulnerable/VulnerableImageServer.java`: the flawed endpoint (port 8081)
- `patched/PatchedImageServer.java`, `patched/StudyAccessPolicy.java`: the fixed endpoint (port 8082)
- `test_flaw5.bat` (Windows) and `test_flaw5.sh` (Linux/Mac): replay the attack
- `docs/`: attack and fix diagrams

## Run (needs JDK 11+)
```
javac -d out vulnerable\*.java patched\*.java
```
Terminal 1: `java -cp out VulnerableImageServer`\n
Terminal 2: `java -cp out PatchedImageServer`\n
Terminal 3: \n
- for VulnerableImageServer:
  - dr.Aisha access S-1001 (own study) `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8081/pacs/image/download?study_uid=S-1001"`
  - dr.Aisha access S-2002 (other doctor's study) `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8081/pacs/image/download?study_uid=S-2002"`
  - no session `curl.exe -i -H "Cookie: SESSION=" "http://localhost:8081/pacs/image/download?study_uid=S-1001"`
  - malformed study_uid `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8081/pacs/image/download?study_uid=S-3003"`
- for PatchedImageServer:
  - dr.Aisha access S-1001 (own study) `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8082/pacs/image/download?study_uid=S-1001"`
  - dr.Aisha access S-2002 (other doctor's study) `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8082/pacs/image/download?study_uid=S-2002"`
  - no session `curl.exe -i -H "Cookie: SESSION=" "http://localhost:8082/pacs/image/download?study_uid=S-1001"`
  - malformed study_uid `curl.exe -i -H "Cookie: SESSION=tok-dr-aisha" "http://localhost:8082/pacs/image/download?study_uid=S-3003"`

## Expected results (Dr. Aisha, assigned to S-1001)
| Request | Vulnerable (8081) | Patched (8082) |
|---|---|---|
| Own study S-1001 | 200 | 200 |
| Other doctor's study S-2002 | **200 (leak)** | **404, logged as DENIED** |
| No session | 401 | 401 |
| Malformed study_uid | 404 | 400 |

## The fix
Authorization on every request (deny by default), whitelist validation of `study_uid`, identical 404 for
"forbidden" and "missing", and an audit log of ALLOWED/DENIED decisions.
