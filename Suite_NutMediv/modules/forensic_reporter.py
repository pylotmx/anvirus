import json
import csv
import os
import uuid
import hashlib
from datetime import datetime
from core.ui import print_success, print_error, print_info

def generate_forensic_id():
    return str(uuid.uuid4()).upper()

def hash_content(content: str) -> str:
    """Retorna SHA256 del contenido crudo."""
    if not content:
        return "EMPTY"
    m = hashlib.sha256()
    m.update(content.encode('utf-8', errors='ignore'))
    return m.hexdigest()

def export_forensic_report(correlator_data: dict, output_format: str = 'txt'):
    """
    Exporta un reporte estandarizado DFIR con timeline y correlación global.
    """
    fid = correlator_data.get('forensic_id', generate_forensic_id())
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    base_name = f"Reporte_DFIR_{fid}_{ts}"
    
    if output_format == 'json':
        filename = f"{base_name}.json"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(correlator_data, f, indent=4)
            print_success(f"Reporte Forense Ejecutivo exportado a {filename}")
        except Exception as e:
            print_error(f"Error escribiendo JSON: {e}")
            
    elif output_format == 'txt':
        filename = f"{base_name}.txt"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=================================================================\n")
                f.write("      SUITE PROFESIONAL DE ANÁLISIS DE URLs Y SOC/DFIR       \n")
                f.write("             Creado por 2026 _Facebook_ NutMediv             \n")
                f.write("=================================================================\n\n")
                
                f.write(f"ID del Análisis  : {fid}\n")
                f.write(f"Fecha de Creación: {correlator_data.get('timestamp')}\n")
                f.write(f"Target Analizado : {correlator_data.get('target', 'N/A')}\n")
                f.write(f"SHA256 Payload   : {correlator_data.get('payload_hash', 'N/A')}\n\n")
                
                f.write("--- VEREDICTO GENERAL ---\n")
                f.write(f"Score Global: {correlator_data.get('global_score')}/100\n")
                f.write(f"Severidad     : {correlator_data.get('global_level')}\n\n")
                
                f.write("--- EXPLICACIÓN NARRATIVA ---\n")
                f.write(f"{correlator_data.get('narrative', 'Sin narrativa.')}\n\n")
                
                f.write("--- TIMELINE DE EVENTOS ---\n")
                for evt in correlator_data.get('timeline', []):
                    f.write(f"[*] {evt}\n")
                f.write("\n")
                
                f.write("--- MÓDULOS DEL MOTOR ---\n")
                for mod_name, mod_res in correlator_data.get('modules', {}).items():
                    f.write(f"\n[{mod_name.upper()}] - Score: {mod_res.get('score', 0)}\n")
                    if mod_res.get('reasons'):
                        for r in mod_res.get('reasons', []):
                            f.write(f"  - {r}\n")
                    else:
                        f.write("  - Sin hallazgos de alto riesgo.\n")
                f.write("\n")
                
                f.write("--- INDICADORES DE COMPROMISO (IoCs) ---\n")
                iocs = correlator_data.get('iocs', {})
                for ctype, clist in iocs.items():
                    if clist:
                        f.write(f"[{ctype}]:\n")
                        for item in clist:
                            f.write(f"  > {item}\n")
                
                f.write("\n====================== FIN DEL REPORTE ==========================\n")
            print_success(f"Reporte Forense Ejecutivo exportado a {filename}")
        except Exception as e:
            print_error(f"Error escribiendo TXT: {e}")
            
    elif output_format == 'csv':
        # CSV normally extracts only IOCs for ingestions into SIEM
        filename = f"{base_name}_IOCs.csv"
        try:
            with open(filename, 'w', encoding='utf-8', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(["Type", "Value"])
                iocs = correlator_data.get('iocs', {})
                for ctype, clist in iocs.items():
                    for item in clist:
                        writer.writerow([ctype, item])
            print_success(f"IOCs CSV exportados a {filename}")
        except Exception as e:
            print_error(f"Error escribiendo CSV: {e}")
