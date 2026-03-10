import bs4
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import settings

def analyze_phishing_forms(html: str, target_url: str) -> dict:
    """
    Analiza formularios en HTML buscando indicios heurísticos de phishing.
    Mide actions anómalos, textos engañosos y estructura del form.
    """
    score = 0
    reasons = []
    forms_info = []

    try:
        soup = BeautifulSoup(html, "html.parser")
        forms = soup.find_all('form')
        
        target_domain = urlparse(target_url).netloc if target_url else ""
        
        # Text analysis for social engineering words
        page_text = soup.get_text().lower()
        phishing_keywords = ["verifica tu cuenta", "sesión expirada", "confirma tu identidad", 
                             "actualizar pago", "cuenta suspendida", "tarjeta de crédito", 
                             "validate your account", "session expired"]
                             
        found_keywords = [kw for kw in phishing_keywords if kw in page_text]
        if found_keywords:
            score += settings.SCORING.get("form_phishing_keywords", 50)
            kw_str = ", ".join(found_keywords)
            reasons.append(f"Mensajes comunes de ingeniería social / phishing detectados: {kw_str}")

        for form in forms:
            info = {
                "action": form.get('action', ''),
                "method": form.get('method', 'GET').upper(),
                "inputs": [],
                "is_suspicious": False
            }
            
            # Action heuristics
            action = info["action"]
            if not action or action.strip() == '#' or action.lower().startswith('javascript:'):
                score += settings.SCORING.get("form_action_empty", 30)
                reasons.append("Formulario con un atributo 'action' vacío o basado en javascript (suele capturarse por JS malicioso o exfiltrarse).")
                info['is_suspicious'] = True
            elif action.startswith('http'):
                action_domain = urlparse(action).netloc
                if target_domain and action_domain and action_domain != target_domain:
                    score += settings.SCORING.get("form_action_external", 40)
                    reasons.append(f"El formulario envía datos hacia un dominio externo: {action_domain}")
                    info['is_suspicious'] = True
                    
            # Identify password/cc inputs
            inputs = form.find_all('input')
            has_password = False
            invisible_inputs = 0
            
            for inp in inputs:
                in_type = inp.get('type', 'text').lower()
                in_name = inp.get('name', '')
                in_id = inp.get('id', '')
                
                info['inputs'].append({"name": in_name, "type": in_type, "id": in_id})
                
                if in_type == 'password':
                    has_password = True
                    
                style = inp.get('style', '').lower()
                if in_type == 'hidden' or 'display: none' in style or 'visibility: hidden' in style:
                    invisible_inputs += 1
                    
            if has_password and info['method'] == 'GET':
                 score += 40
                 reasons.append("Formulario con campo de contraseña usando método GET inseguro.")
                 info['is_suspicious'] = True
                 
            if invisible_inputs > 5:
                 score += settings.SCORING.get("form_invisible_inputs", 30)
                 reasons.append(f"Demasiados inputs ocultos en un formulario ({invisible_inputs}), técnica de huella / fingerprinting.")
                 info['is_suspicious'] = True
                 
            forms_info.append(info)
            
    except Exception as e:
        reasons.append(f"Error analizando estructura de formularios: {str(e)}")

    score = min(score, 100)
    level = "Bajo"
    if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
    if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
    if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "forms": forms_info
    }
