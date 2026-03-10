from core.engine import RiskEngine
from modules import (
    url_analyzer, b64_decoder, web_decoder, file_analyzer, 
    html_analyzer, ssl_analyzer, http_analyzer, ioc_extractor, 
    form_analyzer, brand_analyzer, forensic_reporter
)
from datetime import datetime
import settings

def build_narrative(components: dict, global_score: int, level: str) -> str:
    """
    Construye una narrativa en español detallando los hallazgos principales
    correlacionados.
    """
    narrative = f"Se determinó un nivel de riesgo {level} (Puntaje: {global_score}/100). "
    
    if global_score < 30:
        return narrative + "No se encontraron marcadores fuertes de actividad maliciosa, ofuscación o phishing en la estructura analizada. Se aconseja precaución habitual."
    
    narrative += "El veredicto se apoya en los siguientes ejes críticos:\n"
    
    # URL/Brand
    url_res = components.get('url', {})
    brand_res = components.get('brand', {})
    if url_res.get('reasons') or brand_res.get('impersonated_brand'):
        narrative += f"- Estructura de Dominio: "
        if brand_res.get('impersonated_brand'):
            narrative += f"Intento claro de suplantación de la marca '{brand_res['impersonated_brand']}'. "
        if url_res.get('reasons'):
            narrative += "La URL muestra anomalías (longitud, anidación o uso de acortadores). "
        narrative += "\n"
        
    # SSL
    ssl_res = components.get('ssl', {})
    if ssl_res.get('reasons'):
        narrative += "- Infraestructura Criptográfica: Múltiples problemas detectados en el certificado TLS. Posible infraestructura efímera o MITM.\n"
        
    # HTTP
    http_res = components.get('http', {})
    if http_res.get('reasons'):
        narrative += "- Tráfico Redireccionado: Comportamiento anómalo en cabeceras o cadena de saltos HTTP diseñada para evadir análisis.\n"
        
    # HTML/Forms
    html_res = components.get('html', {})
    form_res = components.get('form', {})
    if html_res.get('reasons') or form_res.get('forms'):
        narrative += "- Carga Phishing (HTML): "
        if form_res.get('forms'):
            sus_forms = sum(1 for f in form_res['forms'] if f.get('is_suspicious'))
            if sus_forms > 0:
                narrative += f"Presencia de {sus_forms} formulario(s) diseñado(s) para exfiltrar credenciales hacia servidores externos de forma engañosa o insegura. "
        if html_res.get('reasons'):
            narrative += "Estructura HTML manipulada (Iframes ocultos o Meta-refresh). "
        narrative += "\n"
        
    # JS/Web
    engine = RiskEngine() # Mock check
    return narrative

def run_soc_dfir_analysis(target_url: str):
    """
    Ejecuta el pipeline maestro correlacionando módulos pasivos sin ejecución dinámica.
    """
    from core.ui import console, print_info, print_warning, prompt, clear_screen
    
    if not target_url.startswith('http'):
        target_url = "http://" + target_url
        
    print_info(f"[*] Iniciando Análisis SOC/DFIR Master Suite en: {target_url}\n")
    components = {}
    timeline = []
    global_score = 0
    all_raw_text = target_url + " " # For IOC extraction
    engine = RiskEngine()
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    timeline.append(f"[{timestamp}] Inicio del Análisis de URL")
    
    # 1. Analizador de URL
    print_info("[+] Módulo: Sintaxis y Riesgo de URL estática")
    components['url'] = engine.analyze_url(target_url)
    all_raw_text += str(components['url']['parsed'])
    global_score += components['url']['score']
    
    # 2. Analizador de Marca (Brand)
    print_info("[+] Módulo: Verificación de Brand Impersonation")
    components['brand'] = brand_analyzer.analyze_brand_impersonation(target_url)
    global_score += components['brand']['score']
    if components['brand']['impersonated_brand']:
        timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Alerta de Protección de Marca: Detectado Typosquatting sobre {components['brand']['impersonated_brand']}")
        
    # 3. Analizador SSL/TLS
    print_info("[+] Módulo: Validación de Certificado TLS (Ping pasivo)")
    components['ssl'] = ssl_analyzer.analyze_ssl(target_url)
    if components['ssl']['score'] > 0:
         timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] SSL Anomalía: {components['ssl']['level']} Risk")
    global_score += components['ssl']['score']
    
    # 4. Analizador HTTP Pasivo
    print_info("[+] Módulo: Traza de Rutas HTTP y Cabeceras")
    http_res = http_analyzer.analyze_http(target_url)
    components['http'] = http_res
    global_score += components['http']['score']
    
    if http_res['details']['redirect_chain']:
        hops = len(http_res['details']['redirect_chain'])
        timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Redirecciones Múltiples Dectectadas: {hops} saltos HTTP.")
        for rh in http_res['details']['redirect_chain']:
            all_raw_text += " " + rh['to']
            
    final_url = http_res['details']['final_url']
    
    # 5. Fetch del HTML (Safe GET)
    print_info(f"[+] Módulo: Descarga Segura de Payload final ({final_url})")
    html_content = ""
    try:
        import requests
        import urllib3
        urllib3.disable_warnings() 
        headers = {'User-Agent': settings.USER_AGENT}
        r = requests.get(final_url, headers=headers, timeout=10, verify=False)
        html_content = r.text
        all_raw_text += " " + html_content
        timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Payload Descargado ({len(html_content)} bytes).")
        
        # 6. HTML & Form Analyzer
        print_info("[+] Módulo: DOM y Phishing Form Heuristics")
        components['html'] = engine.analyze_html(html_content, "SOC/DFIR Scraper")
        global_score += components['html']['score']
        
        components['form'] = form_analyzer.analyze_phishing_forms(html_content, final_url)
        global_score += components['form']['score']
        
        # 7. JS Heuristics inside HTML 
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content, "html.parser")
        scripts = soup.find_all('script')
        js_score = 0
        js_reasons = []
        for seq, sc in enumerate(scripts):
            if sc.string:
                js_res = engine.analyze_code(sc.string)
                if js_res['score'] > 0:
                    js_score += js_res['score']
                    js_reasons.extend([f"[Script {seq}] {r}" for r in js_res['reasons']])
        if js_score > 0:
            timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] JS Analizado y Ofuscación Detectada.")
        
        components['javascript'] = {"score": js_score, "reasons": js_reasons}
        global_score += js_score
        
    except Exception as e:
        timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Error descargando/analizando Payload: {str(e)}")
        
    # 8. Extraer Correos/IPs/Dominios/Hashes del Blob entero
    print_info("[+] Módulo: Extracción Global de Indicadores (IoCs)")
    iocs = ioc_extractor.extract_iocs(all_raw_text)
    
    # Normalizar Global Score a 100 max
    global_score = min(global_score, 100)
    
    global_level = "Bajo"
    if global_score > settings.RISK_LEVELS["Medio"]: global_level = "Medio"
    if global_score > settings.RISK_LEVELS["Alto"]: global_level = "Alto"
    if global_score > settings.RISK_LEVELS["Crítico"]: global_level = "Crítico"
    
    narrative = build_narrative(components, global_score, global_level)
    
    payload_hash = forensic_reporter.hash_content(html_content)
    timeline.append(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Correlación Master finalizada.")
    
    # Create Correlated Dict
    correlator_data = {
        "forensic_id": forensic_reporter.generate_forensic_id(),
        "timestamp": timestamp,
        "target": target_url,
        "payload_hash": payload_hash,
        "global_score": global_score,
        "global_level": global_level,
        "narrative": narrative,
        "timeline": timeline,
        "modules": components,
        "iocs": iocs
    }
    
    print_info("\n==============================================")
    console.print(f"[bold red]RESULTADO SOC/DFIR GLOBAL: {global_level} ({global_score}/100)[/bold red]")
    print_info("==============================================\n")
    
    # Auto-Export using dfir modules
    print_info("¿En qué formato exportar el reporte? [txt/json/csv/skip]:")
    ans = prompt().strip().lower()
    if ans in ['txt', 'json', 'csv']:
         forensic_reporter.export_forensic_report(correlator_data, output_format=ans)
    
    return correlator_data
