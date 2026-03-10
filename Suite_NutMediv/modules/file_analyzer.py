import os
from datetime import datetime
from core.ui import console, print_info, print_error, print_success, prompt
from modules import url_analyzer, web_decoder
import json

def generate_report(data: dict):
    if not os.path.exists("reports"):
        os.makedirs("reports")
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reports/reporte_{timestamp}.txt"
    json_filename = f"reports/reporte_{timestamp}.json"
    
    content = f"""==================================================
SUITE PROFESIONAL DE ANÁLISIS DE URLs SOSPECHOSAS
Creado por 2026 _Facebook_ NutMediv
==================================================
Fecha y Hora      : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
Tipo de Análisis  : {data.get('type', 'Múltiple')}
==================================================

[ HALLAZGOS ]
Nivel de Riesgo   : {data.get('level', 'N/A')}
Puntaje           : {data.get('score', 0)} / 100

Detalles:
"""
    for r in data.get('reasons', []):
        content += f"- {r}\n"
        
    content += f"\n[ RECOMENDACIÓN ]\n"
    score = data.get('score', 0)
    if score > 80:
        content += "CRÍTICO: Alto riesgo de phishing, malware o fraude. Bloquear inmediatamente.\n"
    elif score > 60:
        content += "ALTO: Actividad muy sospechosa. Se recomienda bloqueo o aislamiento extremo.\n"
    elif score > 30:
        content += "MEDIO: Precaución. Indicadores dudosos encontrados, revisar manualmente.\n"
    else:
        content += "BAJO: No se detectaron indicadores evidentes. (Mantener precauciones habituales).\n"
        
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(content)
        with open(json_filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        print_success(f"Reportes generados: {filename} y {json_filename}")
    except Exception as e:
        print_error(f"Error al guardar reporte: {e}")

def run():
    print_info("Ingrese la ruta del archivo a analizar (.txt con URLs o .js/.html):")
    path = prompt()
    
    if not os.path.exists(path):
        print_error("El archivo no existe.")
        return
        
    try:
        with open(path, 'r', encoding='utf-8') as f:
            content = f.read()
            
        ext = os.path.splitext(path)[1].lower()
        if ext in ['.js', '.html']:
            print_info("Analizando archivo como código web...")
            web_decoder.run(content)
        elif ext in ['.txt', '.log']:
            print_info("Buscando URLs en el archivo...")
            # Extraer posibles URLs
            import re
            urls = re.findall(r'(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', content)
            urls = [u for u in urls if 'http' in u or 'hxxp' in u]
            
            if not urls:
                print_error("No se encontraron URLs legibles en el archivo.")
            else:
                console.print(f"[bold green]Se encontraron {len(urls)} URLs. Analizando la primera...[/bold green]")
                res = url_analyzer.run(urls[0])
                if res:
                    print_info("\n¿Desea generar reporte de este análisis? (s/n)")
                    ans = prompt().lower()
                    if ans == 's':
                        generate_report(res)
    except Exception as e:
        print_error(f"Error leyendo archivo: {e}")
