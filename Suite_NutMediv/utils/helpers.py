import re

def defang_url(url: str) -> str:
    """Defang URL para compartir de forma segura."""
    url = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
    url = url.replace(".", "[.]")
    return url

def refang_url(url: str) -> str:
    """Refang URL para análisis."""
    url = url.replace("hxxp://", "http://").replace("hxxps://", "https://")
    url = url.replace("[.]", ".")
    return url

def is_ip_address(text: str) -> bool:
    """Verifica si el texto es una IP (IPv4)."""
    pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    return bool(re.match(pattern, text))
