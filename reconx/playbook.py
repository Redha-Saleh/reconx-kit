"""
playbook.py — per-service next steps: tools + ready commands + why.
Deterministic methodology (eJPT style). This is your brain when AI is off.

Three tables you can edit:
  BANNER_CVES : banner substring -> famous version-specific exploit note
  PLAYBOOK    : port -> generic tool steps
  WEB_STEPS   : tried on every HTTP port   (+ CMS auto-detect)

{h} = target host, {p} = port (filled automatically).
"""
from __future__ import annotations

from . import ui
from .net import get

# --------------------------------------------------------------------------- #
# Banner-aware famous CVEs/exploits. (substring in banner/server, lowercased)
# --------------------------------------------------------------------------- #
BANNER_CVES = [
    ("vsftpd 2.3.4",   "vsftpd 2.3.4 BACKDOOR (CVE-2011-2523) — metasploit vsftpd_234_backdoor, or ':)' smiley login then nc {h} 6200"),
    ("proftpd 1.3.5",  "ProFTPd 1.3.5 mod_copy (CVE-2015-3306) — SITE CPFR/CPTO to copy files -> webshell"),
    ("proftpd 1.3.3",  "ProFTPd 1.3.3c BACKDOOR — metasploit proftpd_133c_backdoor"),
    ("openssh 7.2",    "OpenSSH <7.7 user enum (CVE-2018-15473) — enumerate valid usernames"),
    ("openssh 7.3",    "OpenSSH <7.7 user enum (CVE-2018-15473)"),
    ("openssh 7.4",    "OpenSSH <7.7 user enum (CVE-2018-15473)"),
    ("openssh 6.",     "OpenSSH 6.x: user enum + check weak/known keys"),
    ("samba 3.",       "Samba 3.x usermap_script (CVE-2007-2447) RCE — metasploit usermap_script"),
    ("samba 4.5", "Samba <4.6.4 is_known_pipename (CVE-2017-7494) — SambaCry RCE"),
    ("apache/2.4.49",  "Apache 2.4.49 path traversal/RCE (CVE-2021-41773)"),
    ("apache/2.4.50",  "Apache 2.4.50 path traversal/RCE (CVE-2021-42013)"),
    ("webmin",         "Webmin <1.920 RCE (CVE-2019-15107) — check /password_change.cgi"),
    ("jenkins",        "Jenkins — /script Groovy console, default/no auth RCE"),
    ("tomcat",         "Tomcat — /manager/html default creds (tomcat:tomcat) -> deploy war shell"),
    ("heartbleed",     "OpenSSL — nmap --script ssl-heartbleed -p443 {h}"),
    ("microsoft-iis/6","IIS 6.0 WebDAV (CVE-2017-7269) RCE"),
    ("exim 4.8",       "Exim <4.92 RCE (CVE-2019-10149) — check version precisely"),
]

# --------------------------------------------------------------------------- #
# port -> list of (tool, command, why)
# --------------------------------------------------------------------------- #
PLAYBOOK = {
    21: [("ftp", "ftp {h}   # anonymous / anonymous", "anonymous access"),
         ("nmap", "nmap -p21 --script ftp-anon,ftp-vsftpd-backdoor,ftp-proftpd-backdoor -sV {h}", "FTP vulns"),
         ("hydra", "hydra -L users.txt -P rockyou.txt ftp://{h}", "brute if anon fails")],
    22: [("ssh", "ssh user@{h}   # try found/known creds", "weak creds"),
         ("nmap", "nmap -p22 --script ssh-auth-methods,ssh2-enum-algos {h}", "auth methods"),
         ("ssh-user-enum", "use CVE-2018-15473 script if OpenSSH <7.7", "valid usernames"),
         ("hydra", "hydra -l <user> -P rockyou.txt ssh://{h}   # last resort", "brute (known user)")],
    23: [("telnet", "telnet {h}   # default/blank creds", "legacy auth")],
    25: [("smtp-user-enum", "smtp-user-enum -M VRFY -U users.txt -t {h}", "enumerate users"),
         ("nmap", "nmap -p25 --script smtp-commands,smtp-open-relay,smtp-enum-users {h}", "relay/users")],
    53: [("dig", "dig axfr @{h} <domain>   # zone transfer", "DNS records"),
         ("dnsrecon", "dnsrecon -d <domain> -n {h}", "subdomains/records")],
    69: [("tftp", "tftp {h}   # get/put, no auth", "TFTP file access")],
    79: [("finger", "finger @{h}   # user enum", "finger users")],
    88: [("kerbrute", "kerbrute userenum -d <domain> --dc {h} users.txt", "AD user enum (Kerberos)")],
    110: [("nc", "nc {h} 110   # USER/PASS", "POP3 creds")],
    111: [("rpcinfo", "rpcinfo -p {h}", "RPC services"),
          ("showmount", "showmount -e {h}   # NFS exports", "NFS")],
    135: [("rpcclient", "rpcclient -U '' -N {h}   # null MSRPC", "MSRPC enum"),
          ("nmap", "nmap -p135 --script msrpc-enum {h}", "RPC services")],
    139: [("enum4linux", "enum4linux -a {h}", "SMB/NetBIOS enum"),
          ("smbclient", "smbclient -N -L //{h}", "list shares (null)"),
          ("nmblookup", "nmblookup -A {h}", "NetBIOS names")],
    143: [("nc", "nc {h} 143   # IMAP creds", "IMAP")],
    161: [("snmpwalk", "snmpwalk -v2c -c public {h}", "default community"),
          ("onesixtyone", "onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt {h}", "guess community"),
          ("snmp-check", "snmp-check {h}", "structured SNMP dump")],
    389: [("ldapsearch", "ldapsearch -x -H ldap://{h} -s base namingcontexts", "LDAP base"),
          ("ldapsearch", "ldapsearch -x -H ldap://{h} -b '<basedn>'   # anonymous bind", "dump directory")],
    443: [("nmap", "nmap -p443 --script ssl-heartbleed,ssl-enum-ciphers,http-* {h}", "TLS/web vulns"),
          ("sslscan", "sslscan {h}:443", "cert/cipher info")],
    445: [("enum4linux-ng", "enum4linux-ng -A {h}", "full SMB enum"),
          ("smbmap", "smbmap -H {h}   # (and -u anonymous)", "share permissions"),
          ("smbclient", "smbclient -N //{h}/<share>", "browse share (null)"),
          ("nmap", "nmap -p445 --script smb-vuln-* {h}", "MS17-010/SambaCry etc.")],
    512: [("rsh/rlogin", "rlogin -l root {h}   # r-services trust", "r-services")],
    513: [("rlogin", "rlogin -l <user> {h}", "r-services trust")],
    514: [("rsh", "rsh {h} <cmd>", "r-services trust")],
    873: [("rsync", "rsync -av --list-only rsync://{h}/   # list modules", "rsync anon modules")],
    1099: [("nmap", "nmap -p1099 --script rmi-vuln-classloader,rmi-dumpregistry {h}", "Java RMI RCE")],
    1433: [("nmap", "nmap -p1433 --script ms-sql-info,ms-sql-empty-password {h}", "MSSQL weak auth"),
           ("impacket", "impacket-mssqlclient <user>:<pass>@{h}   # then xp_cmdshell", "MSSQL -> RCE")],
    1521: [("nmap", "nmap -p1521 --script oracle-sid-brute,oracle-enum-users {h}", "Oracle SID/users")],
    2049: [("showmount", "showmount -e {h}   # then mount -o nolock -t nfs {h}:/share /mnt", "NFS exports -> read/write")],
    2121: [("ftp", "ftp {h} 2121   # often ProFTPd", "alt FTP")],
    3128: [("curl", "curl -x http://{h}:3128 http://127.0.0.1/   # pivot internal", "Squid proxy -> SSRF/pivot"),
           ("nmap", "nmap -p3128 --script http-open-proxy {h}", "open proxy")],
    3306: [("mysql", "mysql -h {h} -u root   # blank/weak", "weak MySQL"),
           ("nmap", "nmap -p3306 --script mysql-empty-password,mysql-users {h}", "empty creds")],
    3389: [("xfreerdp", "xfreerdp /v:{h} /u:user /p:pass /cert:ignore", "RDP creds"),
           ("nmap", "nmap -p3389 --script rdp-ntlm-info,rdp-vuln-ms12-020 {h}", "info/vuln")],
    5432: [("psql", "psql -h {h} -U postgres   # weak password", "weak Postgres")],
    5900: [("vncviewer", "vncviewer {h}:5900   # no-auth / weak", "VNC access"),
           ("nmap", "nmap -p5900 --script vnc-info,realvnc-auth-bypass {h}", "VNC vulns")],
    5985: [("evil-winrm", "evil-winrm -i {h} -u <user> -p <pass>", "WinRM shell with creds")],
    6379: [("redis-cli", "redis-cli -h {h}   # INFO; CONFIG GET dir -> webshell/ssh key", "unauth Redis -> RCE")],
    8080: [("curl", "curl -s http://{h}:8080/   # check app (Tomcat/Jenkins?)", "identify app")],
    9200: [("curl", "curl http://{h}:9200/_cat/indices   # Elasticsearch", "unauth Elastic data")],
    11211: [("memcached", "nc {h} 11211   # stats / version", "unauth memcached")],
    27017: [("mongo", "mongosh {h}   # show dbs", "no-auth MongoDB")],
}

# tried on every HTTP port
WEB_STEPS = [
    ("whatweb", "whatweb http://{h}:{p}", "fingerprint tech/CMS"),
    ("gobuster", "gobuster dir -u http://{h}:{p} -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak", "hidden dirs/files"),
    ("feroxbuster", "feroxbuster -u http://{h}:{p} -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt", "recursive dir brute"),
    ("nikto", "nikto -h http://{h}:{p}", "known web issues"),
    ("nmap-http", "nmap -p{p} --script http-enum,http-shellshock,http-git {h}", "enum + shellshock + .git"),
    ("curl robots", "curl -s http://{h}:{p}/robots.txt", "hidden paths"),
    ("sqlmap", "sqlmap -u 'http://{h}:{p}/page?id=1' --batch --dbs", "automate SQLi on a param"),
]

# CMS fingerprint -> dedicated scanner
CMS_SCANNERS = [
    (("wp-content", "wordpress"), ("wpscan", "wpscan --url http://{h}:{p} --enumerate u,vp,vt --api-token <opt>", "WordPress users/plugins")),
    (("joomla", "com_content"),   ("joomscan", "joomscan --url http://{h}:{p}", "Joomla vulns")),
    (("drupal",),                 ("droopescan", "droopescan scan drupal -u http://{h}:{p}", "Drupal vulns")),
    (("/magento", "mage/"),       ("magescan", "magescan scan:all http://{h}:{p}", "Magento vulns")),
]


def _banner_cves(text: str):
    out = []
    low = text.lower()
    for sub, note in BANNER_CVES:
        if sub in low:
            out.append(("⚡CVE", note, "version-specific exploit"))
    return out


def _cms_hint(host, port):
    scheme = "https" if port in (443, 8443) else "http"
    html = get(f"{scheme}://{host}:{port}/").lower()
    out = []
    for needles, step in CMS_SCANNERS:
        if any(n in html for n in needles):
            out.append(step)
    return out


def steps_for(service, host):
    out = []
    out += _banner_cves(f"{service.server} {service.banner}")
    out += PLAYBOOK.get(service.port, [])
    if service.is_http:
        out += _cms_hint(host, service.port)
        out += [(t, c.replace("{p}", str(service.port)), w) for (t, c, w) in WEB_STEPS]
    if not out:
        out = [("nmap", f"nmap -sV -sC -p{service.port} {{h}}", "service-specific enum")]
    return [(t, c.replace("{h}", host), w) for (t, c, w) in out]


def report(services, host):
    print(ui.header("\n# Suggested next steps per port (tool + likely command)"))
    for port in sorted(services):
        svc = services[port]
        label = svc.server or svc.banner or ("HTTP" if svc.is_http else "")
        print(ui.cyan(f"\n  [{port}] ") + ui.bold(label))
        for tool, cmd, why in steps_for(svc, host):
            is_cve = tool.startswith("⚡") or tool == "CVE"
            tag = ui.red(f"{tool:14}") if is_cve else ui.yellow(f"{tool:14}")
            print(f"    - {tag} {cmd}")
            print(ui.dim(f"      ↳ {why}"))
