import os
import json
import requests
from core.engine import RiskEngine
from core.ui import console, print_info, print_warning, print_error, print_success, prompt
from rich.panel import Panel
from rich.table import Table

def save_report(data: dict, default_name: str = "html_report"):
    print_info("¿Desea guardar el reporte? [txt / json / n]:")
    choice = prompt().strip().lower()
    
    if choice in ['txt', 'json']:
        filename = f"{default_name}.{choice}"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                if choice == 'json':
                    json.dump(data, f, indent=4)
                else:
                    f.write(f"--- REPORTE DE ANÁLISIS HTML ---\n")
                    f.write(f"Puntaje de Riesgo: {data['score']}/100\n")
                    f.write(f"Nivel de Riesgo: {data['level']}\n")
                    f.write(f"Fuente: {data['source']}\n\n")
                    if data['reasons']:
                        f.write("Hallazgos:\n")
                        for r in data['reasons']:
                            f.write(f"- {r}\n")
                    else:
                        f.write("Sin hallazgos sospechosos.\n")
            print_success(f"Reporte guardado en {filename}")
        except Exception as e:
            print_error(f"Error al guardar el reporte: {str(e)}")

def run():
    console.print("\n[bold cyan]--- Analizador Estático de HTML ---[/bold cyan]")
    console.print("[1] Modo Local (Archivo)")
    console.print("[2] Modo Local (Pegar HTML)")
    console.print("[3] Modo Remoto (Descargar URL segura estáticamente)")
    
    choice = prompt("Seleccione modo (1-3): ").strip()
    
    html_content = ""
    source_name = "Unknown"
    
    if choice == '1':
        print_info("Ingrese la ruta del archivo HTML:")
        filepath = prompt().strip().strip('"')
        if not os.path.exists(filepath):
            print_error("El archivo no existe.")
            return
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                html_content = f.read()
            source_name = f"File: {os.path.basename(filepath)}"
        except Exception as e:
            print_error(f"Error al leer archivo: {str(e)}")
            return
            
    elif choice == '2':
        print_info("Pegue el código HTML (presione Enter dos veces o escriba EOF en una línea nueva para finalizar):")
        lines = []
        while True:
            try:
                line = input()
                if line.strip().upper() == 'EOF' or (line == "" and len(lines) > 0 and lines[-1] == ""):
                    break
                lines.append(line)
            except EOFError:
                break
        html_content = "\n".join(lines)
        source_name = "Pasted Content"
        
    elif choice == '3':
        print_info("Ingrese la URL a analizar (Se descargará sin renderizar JS):")
        url = prompt().strip()
        if not url.startswith('http'):
            print_error("La URL debe comenzar con http:// o https://")
            return
        
        print_info(f"Descargando contenido de {url} ...")
        try:
            # We use a standard User-Agent and verify=False to grab malvertising sites with broken certs
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/100.0.4896.75'}
            import urllib3
            urllib3.disable_warnings() 
            response = requests.get(url, headers=headers, timeout=10, verify=False)
            html_content = response.text
            source_name = f"URL: {url}"
            print_success(f"Descargados {len(html_content)} caracteres.")
        except Exception as e:
            print_error(f"Error al descargar URL: {str(e)}")
            return
    else:
        print_warning("Opción inválida.")
        return
        
    if not html_content.strip():
        print_warning("No se proporcionó contenido HTML.")
        return
        
    print_info("Ejecutando motor de análisis heurístico sobre el HTML...")
    engine = RiskEngine()
    result = engine.analyze_html(html_content, source=source_name)
    
    score = result['score']
    level_color = "red" if score > 60 else ("yellow" if score > 30 else "green")
    
    res_panel = Panel(
        f"[bold white]Puntaje de Riesgo HTML:[/bold white] [{level_color}]{score}/100[/{level_color}]\n"
        f"[bold white]Nivel de Riesgo:[/bold white] [{level_color}]{result['level']}[/{level_color}]",
        title="Evaluación", border_style=level_color
    )
    console.print(res_panel)
    
    if result['reasons']:
        console.print("[bold yellow]Hallazgos Estructurales Detectados:[/bold yellow]")
        for r in result['reasons']:
            console.print(f" - {r}", style="bold red")
    else:
        console.print("[bold green]No se encontraron patrones HTML maliciosos evidentes.[/bold green]")
        
    save_report(result)
