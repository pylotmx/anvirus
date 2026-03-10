@echo off
title Suite Profesional de Analisis - NutMediv
color 0A
echo Iniciando Suite Profesional...
echo Instalando dependencias si es necesario...
pip install -r requirements.txt -q
cls
python main.py
pause
