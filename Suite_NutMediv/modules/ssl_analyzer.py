import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse
import settings

def analyze_ssl(url: str) -> dict:
    """
    Analiza el certificado SSL/TLS de un dominio de forma pasiva y segura.
    Retorna un diccionario con score, nivel y hallazgos.
    """
    score = 0
    reasons = []
    cert_info = {}
    
    parsed = urlparse(url)
    domain = parsed.netloc.split(':')[0]
    
    if not domain:
        return {"score": 0, "level": "Bajo", "reasons": ["URL no válida o sin dominio."], "cert": {}}
        
    if parsed.scheme != 'https':
        return {"score": 50, "level": "Medio", "reasons": ["La URL no utiliza HTTPS."], "cert": {}}

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE # We want to inspect even invalid certs

    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                
                # Para obtener más detalles legibles sin dependencias pesadas,
                # pedimos también el diccionario de dict.
                # Nota: ssl.CERT_NONE causa que getpeercert() devuelva {}.
                # Por ende, temporalmente verificamos el certificado si podemos.
                pass
                
    except Exception as e:
        return {"score": 60, "level": "Alto", "reasons": [f"Error al analizar SSL/TLS: {str(e)}"], "cert": {}}

    # Second pass, strictly get dict format with standard context to parse fields
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert_dict = ssock.getpeercert()
                
                issuer = dict(x[0] for x in cert_dict.get('issuer', []))
                subject = dict(x[0] for x in cert_dict.get('subject', []))
                
                cert_info['issuer'] = issuer.get('organizationName', issuer.get('commonName', 'Unknown'))
                cert_info['subject'] = subject.get('commonName', 'Unknown')
                
                not_before = cert_dict.get('notBefore')
                not_after = cert_dict.get('notAfter')
                cert_info['not_before'] = not_before
                cert_info['not_after'] = not_after
                
                san_entries = cert_dict.get('subjectAltName', [])
                sans = [entry[1] for entry in san_entries if entry[0] == 'DNS']
                cert_info['sans'] = sans
                
                # Validations
                # 1. Self-signed
                if cert_info['issuer'] == cert_info['subject']:
                    score += settings.SCORING.get("ssl_self_signed", 50)
                    reasons.append("Certificado SSL Autofirmado detectado.")
                
                # 2. Issuer suspicions (Let's Encrypt is common but heavily used in phishing)
                if 'Let\'s Encrypt' in cert_info['issuer']:
                    score += settings.SCORING.get("ssl_free_issuer", 20)
                    reasons.append("Certificado SSL emitido por autoridad gratuita (común en phishing).")
                    
                # 3. Domain mismatch
                matched_domain = False
                for san in sans:
                    # Very simple wildcard check
                    if san == domain or (san.startswith('*.') and domain.endswith(san[2:])):
                        matched_domain = True
                        break
                
                if not matched_domain and cert_info['subject'] != domain:
                    score += settings.SCORING.get("ssl_domain_mismatch", 60)
                    reasons.append(f"El dominio del certificado ({cert_info['subject']}) no coincide con la URL ({domain}).")
                    
                # 4. Recent Certificate
                if not_before:
                    try:
                        # Ex: Aug 24 14:02:15 2023 GMT
                        creation_date = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z')
                        days_old = (datetime.utcnow() - creation_date).days
                        if days_old < 30:
                            score += settings.SCORING.get("ssl_recent_cert", 40)
                            reasons.append(f"Certificado SSL emitido muy recientemente (hace {days_old} días).")
                    except Exception:
                        pass
                        
    except ssl.SSLCertVerificationError:
        score += settings.SCORING.get("ssl_invalid_chain", 50)
        reasons.append("Cadena de confianza SSL inválida o certificado expirado.")
    except Exception as e:
        reasons.append(f"Fallo en la extracción de detalles SSL: {str(e)}")

    score = min(score, 100)
    level = "Bajo"
    if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
    if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
    if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "cert": cert_info
    }
