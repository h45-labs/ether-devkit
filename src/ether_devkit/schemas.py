"""Ether finding schemas, wordlist definitions, and validation registries."""


SUPPORTED_SCHEMAS: dict[str, dict[str, str]] = {
    "audit.misconfig": {
        "description": "Detected security misconfiguration, policy violation, or information exposure.",
        "pik": "target, check_id",
        "parent": "web.endpoint / network.service",
    },
    "credential.found": {
        "description": "Discovered authentication credential, hash, or token. Linked to host or domain.",
        "pik": "context, username",
        "parent": "network.host",
    },
    "dns.record": {
        "description": "DNS entry mapping a name to a value (A, AAAA, CNAME, MX, TXT, PTR).",
        "pik": "domain, type, value",
        "parent": "network.host",
    },
    "domain.info": {
        "description": "Whois registration data for a domain (owner, registrar, creation/expiry dates).",
        "pik": "domain",
        "parent": "None",
    },
    "entity.alias": {
        "description": "Bidirectional alias linking two identifiers that represent the same entity.",
        "pik": "source_id, target_id",
        "parent": "None",
    },
    "exploit.reference": {
        "description": "Known exploit or proof-of-concept reference from Exploit-DB, Metasploit, or CVE records.",
        "pik": "exploit_id",
        "parent": "vulnerability.found / network.service",
    },
    "file.system_object": {
        "description": "A file or directory discovered on a target host.",
        "pik": "host_ip, path",
        "parent": "network.host",
    },
    "network.host": {
        "description": "Discovered machine on the network, identified by IP. Root entity for host-centric scans.",
        "pik": "ip",
        "parent": "None",
    },
    "network.netblock": {
        "description": "An IP network range with routing/ownership data (org, ASN, CIDR).",
        "pik": "cidr",
        "parent": "None",
    },
    "network.service": {
        "description": "Listening socket/service discovered on a host (port, protocol, service name, banner).",
        "pik": "host_ip, port, protocol",
        "parent": "network.host",
    },
    "process.running": {
        "description": "A running process on a target system.",
        "pik": "host_ip, pid",
        "parent": "network.host",
    },
    "software.package": {
        "description": "An installed software package or operating system component.",
        "pik": "host_ip, package_name",
        "parent": "network.host",
    },
    "tls.certificate": {
        "description": "TLS/SSL X.509 certificate associated with a network service.",
        "pik": "fingerprint",
        "parent": "network.service",
    },
    "vulnerability.found": {
        "description": "Generic security vulnerability linked to a host or service.",
        "pik": "host_ip, vuln_id",
        "parent": "network.service / network.host",
    },
    "web.endpoint": {
        "description": "Reachable HTTP/HTTPS URL with response code and header metadata.",
        "pik": "url",
        "parent": "network.service",
    },
    "web.resource": {
        "description": "Specific web asset (JavaScript file, stylesheet, API endpoint, image) on a web endpoint.",
        "pik": "url, resource_path",
        "parent": "web.endpoint",
    },
    "web.technology": {
        "description": "Detected web framework, server daemon, CMS, library, or programming language.",
        "pik": "url, technology_name",
        "parent": "web.endpoint / network.service",
    },
    "web.vulnerability": {
        "description": "Web application flaw (SQLi, XSS, CSRF, SSRF, RCE) discovered on an endpoint.",
        "pik": "url, vuln_type, parameter",
        "parent": "web.endpoint",
    },
}

SUPPORTED_WORDLISTS: dict[str, str] = {
    "common_dirs": "Top web directories and sensitive files (raft / directory-list / common)",
    "subdomains_500": "High-frequency DNS subdomains for prefix enumeration",
    "common_params": "Frequent HTTP GET/POST parameter names for parameter fuzzing",
    "common_usernames": "Standard administrative and service account usernames",
    "common_passwords": "Default credentials, high-frequency passwords, and common dictionary entries",
}

VALID_DIFFICULTIES: set[str] = {"Beginner", "Intermediate", "Advanced"}

VALID_TIERS: set[str] = {"subprocess", "coroutine"}

VALID_MACROS: set[str] = {
    "{target}",
    "{url}",
    "{ip}",
    "{domain}",
    "{port}",
    "{cve_id}",
    "{wordlist}",
    "{wordlist:common_dirs}",
    "{wordlist:subdomains_500}",
    "{wordlist:common_params}",
    "{wordlist:common_usernames}",
    "{wordlist:common_passwords}",
}

CATEGORY_DIRECTIVES: dict[str, str] = {
    "network": "Focus on identified open ports, exposed services, transport protocol flags, default credentials risks, and flag mechanics.",
    "recon": "Analyze discovered targets, endpoints, subdomains, external network perimeter, and attack surface.",
    "web": "Highlight web application paths, HTTP status codes (200, 301, 401, 403), sensitive resources (.env, .git), and API endpoints.",
    "vulnerability": "Detail discovered vulnerability checks, severity ratings (CVSS), CVE identifiers, and actionable remediation steps.",
    "osint": "Examine registration details, ownership records, public intelligence, and DNS configurations.",
    "dns": "Assess DNS record configurations (A, AAAA, MX, TXT, SPF, DMARC), zone delegation, and mail routing misconfigurations.",
    "exploit": "Assess exploit viability, target software versions, matching CVEs, and privilege escalation vectors.",
    "database": "Analyze database technology, SQL injection vectors, database banners, privileges, and data exposure.",
    "active_directory": "Examine Active Directory authentication, Kerberos/NTLM mechanics, SMB signing enforcement, and lateral movement vectors.",
}
