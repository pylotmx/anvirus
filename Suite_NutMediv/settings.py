import random

# --- CONFIGURACIÓN DE PUNTUACIÓN DE RIESGO ---
# Cada regla suma puntos al nivel de riesgo (Maximo 100)
SCORING = {
    # Analizador de URL
    "ip_literal": 40,
    "url_long": 10,
    "many_subdomains": 20,
    "unusual_port": 20,
    "shortener": 30,
    "suspicious_keywords": 15, # Por cada palabra
    "punycode": 50,
    "many_hyphens": 10,
    "embedded_credentials": 40,
    
    # Analizador de Código
    "js_patterns": {
        'eval(': 20,
        'atob(': 15,
        'btoa(': 10,
        'unescape(': 15,
        'fromCharCode': 20,
        'document.write(': 15,
        'setTimeout(': 5,
        '<iframe': 10,
        '.submit()': 10
    },
    "hex_escapes": 15,
    "unicode_escapes": 15,
    "obfuscator_detected": 40,
    "drastic_changes": 20,
    
    # AST AST-Driven Heuristics
    "ast_eval_call": 30,
    "ast_huge_array": 40,
    
    # YARA
    "yara_match": 50,
    
    # HTML Heuristics
    "html_hidden_iframe": 30,
    "html_suspicious_form_action": 40,
    "html_excessive_scripts": 20,
    "html_meta_refresh": 30,
    "html_password_no_https": 40,
    
    # SSL/TLS Heuristics
    "ssl_self_signed": 50,
    "ssl_free_issuer": 20,
    "ssl_domain_mismatch": 60,
    "ssl_invalid_chain": 50,
    "ssl_recent_cert": 40,
    
    # HTTP Heuristics
    "http_cross_domain_redirect": 20,
    "http_excessive_redirects": 40,
    "http_missing_security_headers": 10,
    
    # Form Heuristics (Phishing)
    "form_action_empty": 30,
    "form_action_external": 40,
    "form_invisible_inputs": 30,
    "form_phishing_keywords": 50,
    
    # Brand Impersonation
    "brand_similarity_high": 60,
    "brand_phishing_keyword_in_url": 30
}

USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36'
MAX_REDIRECTS = 5

import os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
YARA_RULES_FILE = os.path.join(BASE_DIR, "core", "rules.yara")

# Límites para categorizar niveles de riesgo
RISK_LEVELS = {
    "Crítico": 80,
    "Alto": 60,
    "Medio": 30,
    "Bajo": 0
}

# --- LISTA DE BANNERS ASCII ---
# Se seleccionará uno al azar al iniciar el programa
BANNERS = [
    r"""
  ____        _ _          _   _       _   __  __          _ _       
 / ___| _   _(_) |_ ___   | \ | |_   _| |_|  \/  | ___  __| (_)_   __
 \___ \| | | | | __/ _ \  |  \| | | | | __| |\/| |/ _ \/ _` | \ \ / /
  ___) | |_| | | ||  __/  | |\  | |_| | |_| |  | |  __/ (_| | |\ V / 
 |____/ \__,_|_|\__\___|  |_| \_|\__,_|\__|_|  |_|\___|\__,_|_| \_/  
    """,
    r"""
   _____       _ __         _   __      __  __        ___     
  / ___/      (_) /____    / | / /_  __/ /_/ /_  ____/ (_)   __
  \__ \__  __/ / __/ _ \  /  |/ / / / / __/ __ \/ __  / / | / /
 ___/ / /_/ / / /_/  __/ / /|  / /_/ / /_/ / / / /_/ / /| |/ / 
/____/\__,_/_/\__/\___/ /_/ |_/\__,_/\__/_/ /_/\__,_/_/ |___/  
    """,
    r"""
 .d8888b.           d8b 888                 888b    888          888    888  888          888  
d88P  Y88b          Y8P 888                 8888b   888          888    888  888          888  
Y88b.                   888                 88888b  888          888    888  888          888  
 "Y888b.   888  888 888 888888 .d88b.       888Y88b 888 888  888 888888 88888b.  888  888 888  
    "Y88b. 888  888 888 888   d8P  Y8b      888 Y88b888 888  888 888    888 "88b 888  888 888  
      "888 888  888 888 888   88888888      888  Y88888 888  888 888    888  888 888  888 888  
Y88b  d88P Y88b 888 888 Y88b. Y8b.          888   Y8888 Y88b 888 Y88b.  888  888 Y88b 888 888  
 "Y8888P"   "Y88888 888  "Y888 "Y8888       888    Y888  "Y88888  "Y888 888  888  "Y88888 888  
    """
]

def get_random_banner():
    return random.choice(BANNERS)
