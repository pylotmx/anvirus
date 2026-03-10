import base64
import binascii
from core.ui import console, print_info, print_error, print_success, prompt
from rich.panel import Panel

def is_base64(s: str) -> bool:
    try:
        if isinstance(s, str):
            s = s.strip()
            # Must be multiple of 4 roughly or handled by b64decode if we add ==
            padding = len(s) % 4
            if padding:
                s += '=' * (4 - padding)
        return base64.b64encode(base64.b64decode(s)).decode() == s or base64.b64encode(base64.b64decode(s)).decode() == s.replace("=","")
    except Exception:
        return False

def run(text: str = None):
    if not text:
        print_info("Ingrese el texto Base64:")
        text = prompt()
        
    if not text:
        return
        
    try:
        padding = len(text) % 4
        padded_text = text
        if padding:
            padded_text += '=' * (4 - padding)
            
        decoded_bytes = base64.b64decode(padded_text)
        decoded_str = decoded_bytes.decode('utf-8', errors='replace')
        
        console.print("\n[bold green]Resultado Decodificado (Capa 1):[/bold green]")
        console.print(Panel(decoded_str, border_style="cyan"))
        
        # Intentar múltiples capas
        current = decoded_str
        capa = 1
        while True:
            try:
                if len(current.strip()) > 10 and is_base64(current):
                    pad2 = len(current) % 4
                    if pad2: current += '=' * (4 - pad2)
                    nxt_bytes = base64.b64decode(current)
                    nxt_str = nxt_bytes.decode('utf-8', errors='replace')
                    capa += 1
                    console.print(f"\n[bold yellow]¡Capa Base64 adicional detectada! Capa {capa}:[/bold yellow]")
                    console.print(Panel(nxt_str, border_style="yellow"))
                    current = nxt_str
                else:
                    break
            except Exception:
                break
                
    except binascii.Error:
        print_error("El texto ingresado no es un Base64 válido.")
    except Exception as e:
        print_error(f"Error inesperado al decodificar: {str(e)}")
