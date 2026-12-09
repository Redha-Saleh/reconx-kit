# recon report — 127.0.0.1
_generated 2026-12-09 19:03_

## Open ports
| port | type | service |
|---|---|---|
| 8094 | HTTP | BaseHTTP/0.6 Python/3.13.18 |

## Confirmed web vulnerabilities
_none_

## Ranked findings
| score | type | detail |
|---|---|---|
| 0 | cve | install nmap for version scan |

## Suggested next steps

### [8094] BaseHTTP/0.6 Python/3.13.18
- `whatweb http://127.0.0.1:8094`  — fingerprint tech/CMS
- `gobuster dir -u http://127.0.0.1:8094 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`  — hidden dirs/files
- `feroxbuster -u http://127.0.0.1:8094 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt`  — recursive dir brute
- `nikto -h http://127.0.0.1:8094`  — known web issues
- `nmap -p8094 --script http-enum,http-shellshock,http-git 127.0.0.1`  — enum + shellshock + .git
- `curl -s http://127.0.0.1:8094/robots.txt`  — hidden paths
- `sqlmap -u 'http://127.0.0.1:8094/page?id=1' --batch --dbs`  — automate SQLi on a param
