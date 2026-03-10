from urllib.parse import urlparse
import settings

# Known highly targeted brands
KNOWN_BRANDS = [
    "paypal", "facebook", "microsoft", "apple", "google", "amazon", 
    "netflix", "instagram", "whatsapp", "linkedin", "banco", "chase", "wells", "citi", "bank"
]

PHISHING_KEYWORDS = [
    "login", "secure", "verify", "account", "update", "billing", 
    "support", "service", "auth", "payment", "recover", "signin",
    "security"
]

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def analyze_brand_impersonation(url: str) -> dict:
    """
    Analiza una URL en busca de suplantación de marca (Typosquatting)
    y palabras clave engañosas.
    """
    score = 0
    reasons = []
    
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    if ':' in domain:
        domain = domain.split(':')[0]
    
    # Strip common prefixes and TLDs to examine the core name
    parts = domain.split('.')
    core_parts = [p for p in parts if p not in ['www', 'com', 'org', 'net', 'co', 'uk', 'ru', 'cn', 'info', 'ly', 'bit']]
    core_string = "".join(core_parts)
    
    impersonated = None
    
    # 1. Typosquatting / Similarity (Levenshtein) against core string
    for brand in KNOWN_BRANDS:
        if brand in core_string and core_string != brand:
            score += settings.SCORING.get("brand_similarity_high", 60)
            reasons.append(f"Subcadena exacta de marca protegida encontrada ('{brand}') dentro de un dominio más largo ('{domain}').")
            impersonated = brand
            break
            
        dist = levenshtein_distance(core_string, brand)
        if 1 <= dist <= 2 and len(brand) > 4:
            score += settings.SCORING.get("brand_similarity_high", 60)
            reasons.append(f"Alta similitud tipográfica detectada (Typosquatting) con la marca '{brand}'.")
            impersonated = brand
            break
            
    # Punycode check
    if 'xn--' in domain:
        score += settings.SCORING.get("brand_similarity_high", 60)
        reasons.append("Uso de Punycode (IDN) detectado, posible ataque de caracteres homógrafos (Homoglyph).")
        
    # Keywords
    found_kws = []
    # check full url path too
    full_url_lower = url.lower()
    for kw in PHISHING_KEYWORDS:
        if kw in full_url_lower:
            found_kws.append(kw)
            
    if found_kws:
        score += settings.SCORING.get("brand_phishing_keyword_in_url", 30)
        reasons.append(f"Palabras clave de ingeniería social en la URL detectadas: {', '.join(found_kws)}")

    score = min(score, 100)
    level = "Bajo"
    if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
    if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
    if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "impersonated_brand": impersonated
    }
