import urllib.parse
import html
import re
from core.ui import console, print_info, print_success, print_error, prompt
from core.engine import RiskEngine
from rich.panel import Panel

def run(code: str = None):
    if not code:
        print_info("Ingrese el código web/JS ofuscado (presione ENTER vacío para terminar):")
        lines = []
        while True:
            line = prompt("> ")
            if not line:
                break
            lines.append(line)
        code = "\n".join(lines)
        
    if not code:
        return
        
    print_info("Iniciando decodificación estática...")
    
    # 1. HTML Entity Decode
    decoded = html.unescape(code)
    
    # 2. URL Decode
    decoded = urllib.parse.unquote(decoded)
    
    # 3. Unicode escape decode
    try:
        # A veces puede fallar si está mal formado
        decoded = bytes(decoded, "utf-8").decode("unicode_escape")
    except:
        pass
        
    # 4. Limpieza de concatenaciones (e.g. "a" + "b" -> "ab")
    decoded = re.sub(r'\'\s*\+\s*\'', '', decoded)
    decoded = re.sub(r'"\s*\+\s*"', '', decoded)
    
    console.print(Panel(decoded[:1000] + ("\n...[Truncado]" if len(decoded)>1000 else ""), title="Código Parcialmente Normalizado", border_style="green"))
    
    engine = RiskEngine()
    res = engine.analyze_code(decoded)
    
    score = res['score']
    level_color = "red" if score > 60 else ("yellow" if score > 30 else "green")
    
    console.print(f"\n[bold white]Puntaje de Riesgo JS:[/bold white] [{level_color}]{score}/100[/{level_color}]")
    
    if res['reasons']:
        console.print("[bold yellow]Hallazgos de código:[/bold yellow]")
        for r in res['reasons']:
            console.print(f" - {r}", style="bold red")
