import requests
from urllib.parse import urlparse
import settings

def analyze_http(url: str) -> dict:
    """
    Analiza encabezados HTTP y redirecciones de forma pasiva y segura.
    No ejecuta JS ni descarga archivos automáticamente.
    """
    score = 0
    reasons = []
    http_info = {
        "redirect_chain": [],
        "final_url": url,
        "headers": {}
    }
    
    headers = {
        'User-Agent': getattr(settings, 'USER_AGENT', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)')
    }
    
    current_url = url
    session = requests.Session()
    session.headers.update(headers)
    
    redirect_count = 0
    max_redirects = getattr(settings, 'MAX_REDIRECTS', 5)
    
    try:
        import urllib3
        urllib3.disable_warnings() 
        
        while redirect_count < max_redirects:
            # allow_redirects=False para interceptar manualmente cada salto
            response = session.get(current_url, timeout=5, verify=False, allow_redirects=False)
            
            # Recolectar cabeceras importantes del último salto (o primero si no hay redirects)
            http_info['headers'] = {
                'Server': response.headers.get('Server', 'Desconocido'),
                'Content-Type': response.headers.get('Content-Type', 'Desconocido'),
                'X-Frame-Options': response.headers.get('X-Frame-Options', 'Falta'),
                'Set-Cookie': response.headers.get('Set-Cookie', 'Ninguno'),
                'CSP': response.headers.get('Content-Security-Policy', 'Falta')
            }
            
            if response.status_code in [301, 302, 303, 307, 308]:
                redirect_count += 1
                next_url = response.headers.get('Location')
                if not next_url:
                    break
                    
                # Manejar rutas relativas
                if next_url.startswith('/'):
                    parsed_current = urlparse(current_url)
                    next_url = f"{parsed_current.scheme}://{parsed_current.netloc}{next_url}"
                
                http_info['redirect_chain'].append({
                    "from": current_url,
                    "to": next_url,
                    "status": response.status_code
                })
                
                # Check for cross-domain redirects
                cur_domain = urlparse(current_url).netloc
                next_domain = urlparse(next_url).netloc
                if cur_domain != next_domain:
                    score += settings.SCORING.get("http_cross_domain_redirect", 20)
                    reasons.append(f"Redirección hacia un dominio diferente: {next_domain}")
                
                current_url = next_url
            else:
                break
                
        http_info['final_url'] = current_url
        
        if redirect_count >= max_redirects:
            score += settings.SCORING.get("http_excessive_redirects", 40)
            reasons.append(f"Excesivas redirecciones detectadas (>{max_redirects}). Posible cadena de evasión de análisis.")
        elif redirect_count > 0:
            reasons.append(f"Se detectaron {redirect_count} redirecciones HTTP.")
            
        # Header heuristics
        if http_info['headers']['X-Frame-Options'] == 'Falta' and http_info['headers']['CSP'] == 'Falta':
            score += settings.SCORING.get("http_missing_security_headers", 10)
            reasons.append("Faltan cabeceras de seguridad básicas (X-Frame-Options, CSP) facilitando Clickjacking.")
            
    except requests.exceptions.Timeout:
        reasons.append("Timeout al contactar el servidor HTTP.")
        score += 10
    except Exception as e:
        reasons.append(f"Error en análisis HTTP: {str(e)}")
        
    score = min(score, 100)
    level = "Bajo"
    if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
    if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
    if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "details": http_info
    }
