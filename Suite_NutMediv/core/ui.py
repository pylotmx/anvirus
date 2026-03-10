import os
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    import settings
    banner = settings.get_random_banner()
    text = Text(banner, style="bold green")
    text.append("\n  » Suite Profesional de Análisis de URLs Sospechosas «\n", style="bold green")
    text.append("           Creado por 2026 _Facebook_ NutMediv\n", style="bold white")
    text.append("          [ MODO DEFENSIVO - ANÁLISIS ESTÁTICO ]\n", style="bold red")
    
    panel = Panel(text, border_style="green", expand=False)
    console.print(panel, justify="center")

def prompt(text="analyst@nutmediv:~$ "):
    console.print(f"[bold green]{text}[/bold green]", end="")
    return input()
    
def print_warning(text: str):
    console.print(f"[bold yellow][!][/bold yellow] {text}")
    
def print_error(text: str):
    console.print(f"[bold red][X][/bold red] {text}")
    
def print_success(text: str):
    console.print(f"[bold green][+][/bold green] {text}")
    
def print_info(text: str):
    console.print(f"[bold cyan][i][/bold cyan] {text}")
