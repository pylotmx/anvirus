import re
from urllib.parse import urlparse

def extract_iocs(text: str) -> dict:
    """
    Extrae Indicators of Compromise (IoCs) de una cadena de texto.
    Soporta URLs, IPv4, IPv6, Emails, Dominios y Hashes comunes.
    Deduplica y categoriza los resultados.
    """
    iocs = {
        "urls": set(),
        "domains": set(),
        "ipv4": set(),
        "ipv6": set(),
        "emails": set(),
        "hashes_md5": set(),
        "hashes_sha1": set(),
        "hashes_sha256": set(),
        "b64_strings": set(),
        "files": set()
    }
    
    # 1. Regex definitions
    regex_url = r'(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:\'".,<>?«»“”‘’]))'
    regex_ipv4 = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    # Simplified IPv6
    regex_ipv6 = r'\b(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}\b'
    regex_email = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
    
    regex_md5 = r'\b[a-fA-F0-9]{32}\b'
    regex_sha1 = r'\b[a-fA-F0-9]{40}\b'
    regex_sha256 = r'\b[a-fA-F0-9]{64}\b'
    
    # Extremely greedy basic b64 look (will produce false positives outside code contexts, but useful for logs)
    regex_b64 = r'(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
    regex_files = r'[\\/]([a-zA-Z0-9_.-]+\.(?:exe|dll|bat|vbs|ps1|apk|sh|elf|js|zip|rar))'

    # Extractors
    for match in re.finditer(regex_url, text):
        url = match.group(1)
        iocs["urls"].add(url)
        try:
            domain = urlparse(url if url.startswith('http') else 'http://' + url).netloc
            if domain:
                iocs["domains"].add(domain)
        except:
            pass

    for match in re.finditer(regex_ipv4, text):
        iocs["ipv4"].add(match.group(0))
        
    for match in re.finditer(regex_ipv6, text, re.IGNORECASE):
        iocs["ipv6"].add(match.group(0))
        
    for match in re.finditer(regex_email, text):
        iocs["emails"].add(match.group(0))
        
    for match in re.finditer(regex_md5, text):
        iocs["hashes_md5"].add(match.group(0).lower())
        
    for match in re.finditer(regex_sha1, text):
        iocs["hashes_sha1"].add(match.group(0).lower())
        
    for match in re.finditer(regex_sha256, text):
        iocs["hashes_sha256"].add(match.group(0).lower())
        
    for match in re.finditer(regex_b64, text):
        b_str = match.group(0)
        if len(b_str) > 60:  # Only arbitrary large b64
            iocs["b64_strings"].add(b_str)
            
    for match in re.finditer(regex_files, text, re.IGNORECASE):
        iocs["files"].add(match.group(1))

    # Clean domain set (remove things that are just IPs since they are tracked already)
    to_remove = []
    for d in iocs["domains"]:
        if re.match(regex_ipv4, d) or ':' in d:
            to_remove.append(d)
    for d in to_remove:
        iocs["domains"].remove(d)

    # Convert sets to sorted lists for reporting
    return {k: sorted(list(v)) for k, v in iocs.items()}
