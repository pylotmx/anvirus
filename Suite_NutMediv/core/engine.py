import urllib.parse
from utils.helpers import is_ip_address
import tldextract
import re
import os
import settings

class RiskEngine:
    def __init__(self):
        self.sus_keywords = ['login', 'verify', 'secure', 'update', 'bank', 'account', 'confirm', 'password', 'auth', 'billing']
        self.shorteners = ['bit.ly', 'goo.gl', 't.co', 'tinyurl.com', 'is.gd', 'cli.gs', 'ow.ly', 'j.mp']
        
    def analyze_url(self, url: str) -> dict:
        score = 0
        reasons = []
        
        parsed = urllib.parse.urlparse(url)
        # Use offline tldextract to ensure fast startup without internet
        extract = tldextract.TLDExtract(fetch=False) if hasattr(tldextract.TLDExtract, "fetch") else tldextract.TLDExtract(suffix_list_urls=())
        ext = extract(url)
        
        # 1. IP literal inside domain
        if is_ip_address(ext.domain):
            score += settings.SCORING["ip_literal"]
            reasons.append("Uso de IP literal en lugar de dominio (Alto riesgo).")
            
        # 2. URL extremely long
        if len(url) > 100:
            score += settings.SCORING["url_long"]
            reasons.append("La URL es inusualmente larga.")
        
        # 3. Many subdomains
        subdomains = ext.subdomain.split('.')
        if len(subdomains) > 2 and ext.subdomain:
            score += settings.SCORING["many_subdomains"]
            reasons.append(f"Exceso de subdominios detectado ({len(subdomains)} subdominios).")
            
        # 4. Unusual ports
        netloc_parts = parsed.netloc.split(':')
        if len(netloc_parts) == 2:
            port = netloc_parts[1]
            if port not in ['80', '443', '8080']:
                score += settings.SCORING["unusual_port"]
                reasons.append(f"Puerto inusual detectado: {port}.")
                
        # 5. Shorteners
        domain_full = f"{ext.domain}.{ext.suffix}"
        if domain_full in self.shorteners:
            score += settings.SCORING["shortener"]
            reasons.append("Uso de acortador de URL conocido.")
            
        # 6. Suspicious keywords
        path_query = (parsed.path + parsed.query).lower()
        found_kw = [kw for kw in self.sus_keywords if kw in path_query]
        if found_kw:
            score += settings.SCORING["suspicious_keywords"] * len(found_kw)
            reasons.append(f"Palabras clave sospechosas encontradas: {', '.join(found_kw)}.")
            
        # 7. Punycode
        if 'xn--' in url.lower():
            score += settings.SCORING["punycode"]
            reasons.append("Uso de Punycode (IDN) detectado, posible ataque homógrafo.")
            
        # 8. Character frequency (too many symbols like -, @, =)
        if url.count('-') > 4:
            score += settings.SCORING["many_hyphens"]
            reasons.append("Demasiados guiones en la URL.")
        if '@' in parsed.netloc:
            score += settings.SCORING["embedded_credentials"]
            reasons.append("Credenciales embebidas en la URL (@).")
            
        # Normalize score
        score = min(score, 100)
        
        level = "Bajo"
        if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
        if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
        if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"
        
        return {
            "score": score,
            "level": level,
            "reasons": reasons,
            "parsed": {
                "schema": parsed.scheme,
                "netloc": parsed.netloc,
                "path": parsed.path,
                "query": parsed.query,
                "fragment": parsed.fragment,
                "domain": ext.domain,
                "suffix": ext.suffix
            }
        }
    
    def analyze_code(self, code: str) -> dict:
        import subprocess
        
        score = 0
        reasons = []
        
        # JSBeautifier Integration & Obfuscation Heuristics
        beautified = code
        try:
            import jsbeautifier
            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            lines_original = len(code.splitlines())
            lines_new = len(beautified.splitlines())
            
            # Detectar si el código estaba ofuscado fuertemente minificado
            if lines_original > 0 and (lines_new / lines_original) > 3 and lines_new > 10:
                score += settings.SCORING.get("drastic_changes", 20)
                reasons.append("Código altamente minificado/ofuscado (cambio drástico en estructura tras JSBeautifier).")
                
            # Detectar firmas clásicas de ofuscadores en el código (ej. variables _0x)
            if '_0x' in code:
                score += settings.SCORING.get("obfuscator_detected", 40)
                reasons.append("Firmas de ofuscador detectadas (variables como _0x...).")
                
        except Exception:
            pass # Si falla, continuamos con el código original

        # Static checks for JS (revisamos tanto original como de-ofuscado básico)
        patterns = settings.SCORING["js_patterns"]
        
        found = []
        for pat, val in patterns.items():
            if pat in code or pat in beautified:
                score += val
                found.append(pat)
                
        if found:
            reasons.append(f"Patrones sospechosos detectados: {', '.join(found)}")
            
        # Hex/Unicode escapes
        if r'\x' in code or r'\x' in beautified:
            score += settings.SCORING["hex_escapes"]
            reasons.append("Uso de escapes hexadecimales (\\x).")
        if r'\u' in code or r'\u' in beautified:
            score += settings.SCORING["unicode_escapes"]
            reasons.append("Uso de escapes Unicode (\\u).")

        # AST Parsing (Esprima)
        try:
            import esprima
            ast = esprima.parseScript(beautified)
            # Find eval calls or huge arrays (obfuscation signature)
            def walk_ast(node, current_score):
                if getattr(node, "type", "") == "CallExpression" and getattr(node.callee, "name", "") == "eval":
                    current_score[0] += settings.SCORING.get("ast_eval_call", 30)
                    reasons.append("AST: Llamada directa a function `eval()` detectada estructuralmente.")
                if getattr(node, "type", "") == "ArrayExpression" and len(getattr(node, "elements", [])) > 50:
                    current_score[0] += settings.SCORING.get("ast_huge_array", 40)
                    reasons.append("AST: Array estático gigante detectado (posible tabla de ofuscación de strings).")
                for key, val in vars(node).items():
                    if isinstance(val, esprima.nodes.Node):
                        walk_ast(val, current_score)
                    elif isinstance(val, list):
                        for item in val:
                            if isinstance(item, esprima.nodes.Node):
                                walk_ast(item, current_score)
            
            score_wrapper = [score]
            walk_ast(ast, score_wrapper)
            score = score_wrapper[0]
        except Exception:
            pass # Si el AST falla por mala sintaxis
            
        # YARA Rules
        try:
            import yara
            if getattr(settings, "YARA_RULES_FILE", None):
                rules = yara.compile(filepath=settings.YARA_RULES_FILE)
                matches = rules.match(data=beautified)
                for m in matches:
                    score += settings.SCORING.get("yara_match", 50)
                    reasons.append(f"YARA Match: {m.rule} ({m.meta.get('description', '')})")
        except Exception as e:
            pass
            
        # Optional Semgrep (Runs via CLI if installed)
        try:
            import tempfile
            with tempfile.NamedTemporaryFile("w", delete=False, suffix=".js") as f:
                f.write(beautified)
                tmp_name = f.name
                
            # Run semgrep looking for javascript/generic patterns (just a basic safety check fallback)
            res = subprocess.run(["semgrep", "scan", "--config=auto", tmp_name], capture_output=True, text=True)
            if res.returncode == 0 and "findings" in res.stdout.lower():
                # We won't parse the whole JSON for this basic integration, just report it found something
                reasons.append("Semgrep encontró posibles incidencias de seguridad en el código.")
            os.remove(tmp_name)
        except Exception:
            pass
            
        score = min(score, 100)
        
        level = "Bajo"
        if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
        if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
        if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"
        
        return {
            "score": score,
            "level": level,
            "reasons": reasons
        }

    def analyze_html(self, html: str, source: str = "Unknown") -> dict:
        import bs4
        from bs4 import BeautifulSoup
        
        score = 0
        reasons = []
        
        try:
            soup = BeautifulSoup(html, "html.parser")
            
            # Check for hidden iframes
            iframes = soup.find_all('iframe')
            for iframe in iframes:
                style = iframe.get('style', '').lower()
                width = iframe.get('width', '')
                height = iframe.get('height', '')
                if 'display: none' in style or 'visibility: hidden' in style or width == '0' or height == '0':
                    score += settings.SCORING.get("html_hidden_iframe", 30)
                    reasons.append("Iframe oculto detectado (técnica común de drive-by download).")
                    break # Score once
            
            # Check for suspicious forms
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '').lower()
                if action and not action.startswith('http') and not action.startswith('/'):
                    # Relative or JS actions might be suspicious in certain contexts, but let's look for known bad practices
                    pass
                if action.startswith('http://') and 'password' in html.lower():
                    score += settings.SCORING.get("html_password_no_https", 40)
                    reasons.append("Formulario con campos de contraseña envía datos por HTTP no seguro.")
                    break
            
            # Check for excessive scripts
            scripts = soup.find_all('script')
            if len(scripts) > 15:
                score += settings.SCORING.get("html_excessive_scripts", 20)
                reasons.append(f"Número excesivo de scripts detectado ({len(scripts)} scripts).")
                
            # Check for meta refresh
            metas = soup.find_all('meta')
            for meta in metas:
                if meta.get('http-equiv', '').lower() == 'refresh':
                    score += settings.SCORING.get("html_meta_refresh", 30)
                    reasons.append("Redirección automática detectada (<meta http-equiv='refresh'>).")
                    break
            
        except Exception as e:
            reasons.append(f"Error al analizar HTML: {str(e)}")
            
        score = min(score, 100)
        
        level = "Bajo"
        if score > settings.RISK_LEVELS["Medio"]: level = "Medio"
        if score > settings.RISK_LEVELS["Alto"]: level = "Alto"
        if score > settings.RISK_LEVELS["Crítico"]: level = "Crítico"
        
        return {
            "score": score,
            "level": level,
            "reasons": reasons,
            "source": source
        }
