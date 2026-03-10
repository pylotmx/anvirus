from core.engine import RiskEngine
from core.ui import console, print_info, print_warning, print_error
from utils.helpers import defang_url, refang_url
from rich.panel import Panel
from rich.table import Table

def run(url: str = None):
    if not url:
        print_info("Ingrese la URL a analizar (puede estar refangeada o defangeada):")
        from core.ui import prompt
        url = prompt()
        
    if not url:
        return
        
    # Normalizamos
    url = refang_url(url.strip())
    defanged = defang_url(url)
    
    console.print(f"\n[bold green]Analizando URL:[/bold green] {defanged}")
    engine = RiskEngine()
    result = engine.analyze_url(url)
    
    table = Table(title="Análisis Parseado", style="green")
    table.add_column("Propiedad", style="cyan")
    table.add_column("Valor", style="white")
    
    p = result['parsed']
    table.add_row("Esquema", p['schema'])
    table.add_row("Dominio Principal", p['domain'])
    table.add_row("Sufijo / TLD", p['suffix'])
    table.add_row("Netloc", p['netloc'])
    table.add_row("Path", p['path'])
    table.add_row("Query", p['query'])
    
    console.print(table)
    
    score = result['score']
    level_color = "red" if score > 60 else ("yellow" if score > 30 else "green")
    
    res_panel = Panel(
        f"[bold white]Puntaje de Riesgo:[/bold white] [{level_color}]{score}/100[/{level_color}]\n"
        f"[bold white]Nivel de Riesgo:[/bold white] [{level_color}]{result['level']}[/{level_color}]",
        title="Evaluación", border_style=level_color
    )
    console.print(res_panel)
    
    if result['reasons']:
        console.print("[bold yellow]Hallazgos Detectados:[/bold yellow]")
        for r in result['reasons']:
            console.print(f" - {r}", style="bold red")
    else:
        console.print("[bold green]No se encontraron características sospechosas evidentes.[/bold green]")
        
    return {
        "type": "URL Analysis",
        "url": defanged,
        "score": score,
        "level": result['level'],
        "reasons": result['reasons']
    }
