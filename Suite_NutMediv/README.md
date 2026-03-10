# Suite Profesional de Análisis de URLs Sospechosas

Creado por 2026 _Facebook_ NutMediv

## Descripción
Esta es una suite TUI (Terminal User Interface) retro estilo bash diseñada para Windows, enfocada en la ciberseguridad defensiva. Su propósito es el análisis estático de URLs, decodificación de Base64 y limpieza/inspección de código web (HTML/JS) ofuscado para detectar señales de phishing y malware, sin ejecutar código peligroso ni abrir el navegador.

## Requisitos
- Windows 10/11
- Python 3.11+.

## Instalación en Windows
1. Extraiga la carpeta del proyecto o abra su ubicación en la consola.
2. Asegúrese de tener Python instalado y agregado al PATH de Windows.
3. Ejecute `launcher.bat` haciendo doble clic. Este archivo instalará automáticamente las dependencias usando `pip install -r requirements.txt` e iniciará la aplicación con la estética correcta.

## Uso
- Utilice el menú principal navegando por los números [1-7].
- Todas las consultas a URLs y procesos de decodificación son estáticos y 100% seguros (no se ejecuta el código).
- Si analiza archivos, revise la carpeta `reports/` para ver los resultados exportados.
- Las opciones incluyen módulos dedicados de Base64 anidado, normalización de JS, scoring de URL e informe de riesgos explicados.
