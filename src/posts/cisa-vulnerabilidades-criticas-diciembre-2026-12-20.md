---
title: "Alerta de ciberseguridad: CISA advierte sobre nuevas vulnerabilidades críticas explotadas activamente"
date: 2026-12-20
author: Zuk4r1
tags: [CISA, CVE, ThreatIntelligence, Pentesting, Vulnerabilidades, BlueTeam]
readTime: 5 min
description: "CISA alerta sobre nuevas vulnerabilidades explotadas activamente que afectan a tecnologías empresariales. Analizamos sus riesgos, consecuencias y recomendaciones de mitigación."
---

# CISA alerta sobre nuevas vulnerabilidades explotadas activamente

La Agencia de Ciberseguridad y Seguridad de Infraestructura de Estados Unidos, conocida como **CISA**, ha incorporado nuevas vulnerabilidades a su catálogo de vulnerabilidades explotadas activamente durante diciembre de 2026.

Entre las tecnologías afectadas se encuentran plataformas de gestión de identidades, servidores web, sistemas de seguridad perimetral y aplicaciones empresariales.

Estas alertas representan una advertencia importante para administradores de sistemas, equipos SOC, pentesters y profesionales de seguridad informática.

## ¿Qué es el catálogo KEV de CISA?

El **Known Exploited Vulnerabilities Catalog (KEV)** es un registro de vulnerabilidades para las cuales existe evidencia de explotación en escenarios reales.

A diferencia de una base de datos convencional de vulnerabilidades, el catálogo KEV permite identificar amenazas que ya están siendo utilizadas por actores maliciosos.

Su objetivo es ayudar a las organizaciones a priorizar sus procesos de mitigación y actualización.

## Vulnerabilidades destacadas

| CVE | Tecnología | Tipo de vulnerabilidad |
|---|---|---|
| CVE-2026-133146 | PingAM | Elevación de privilegios |
| CVE-2026-151754 | Barracuda ESG | Command Injection |
| CVE-2026-105519 | Microsoft IIS | Remote Code Execution |
| CVE-2026-0342 | Palo Alto PAN-OS | DoS / solicitudes internas no autorizadas |
| CVE-2026-147577 | Fortinet | Fallo de autenticación |

La inclusión de estas vulnerabilidades en el catálogo KEV indica que deben recibir especial atención dentro de los procesos de gestión de riesgos.

## PingAM: riesgos en la gestión de identidades

La vulnerabilidad CVE-2026-133146 cuenta con una puntuación CVSS de 9.5.

El problema afecta a determinadas implementaciones de PingAM y está relacionado con una validación insuficiente de identidades reservadas.

Bajo determinadas configuraciones, un atacante podría obtener privilegios elevados de manera temporal y no autorizada.

Este tipo de vulnerabilidad resulta especialmente preocupante debido al papel que desempeñan las plataformas de identidad dentro de las organizaciones.

Un compromiso de estos sistemas puede afectar a múltiples aplicaciones y servicios conectados.

## Barracuda ESG: inyección de comandos

La vulnerabilidad CVE-2026-151754 presenta una puntuación CVSS de 9.2.

Afecta a Barracuda Email Security Gateway y está relacionada con una vulnerabilidad de inyección de comandos del sistema operativo.

Una explotación exitosa podría permitir la ejecución de comandos no autorizados en dispositivos vulnerables.

Barracuda ha confirmado actividad de explotación contra un número limitado de dispositivos.

## ¿Por qué son peligrosas estas vulnerabilidades?

Las tecnologías afectadas suelen ocupar posiciones estratégicas dentro de las infraestructuras empresariales.

Un compromiso podría facilitar:

- Acceso no autorizado a sistemas.
- Elevación de privilegios.
- Exposición de información confidencial.
- Compromiso de infraestructura perimetral.
- Movimiento lateral dentro de una organización.
- Interrupción de servicios críticos.
- Robo de credenciales.
- Persistencia dentro de sistemas comprometidos.

La gravedad real depende de la exposición, configuración y arquitectura de cada entorno.

## CVSS, EPSS y KEV: ¿cuál es la diferencia?

Para gestionar correctamente las vulnerabilidades es importante comprender estos tres conceptos.

### CVSS

El Common Vulnerability Scoring System permite evaluar la severidad técnica de una vulnerabilidad mediante una puntuación estandarizada.

### EPSS

El Exploit Prediction Scoring System estima la probabilidad de que una vulnerabilidad sea explotada durante los próximos 30 días.

### KEV

El catálogo KEV identifica vulnerabilidades para las cuales existe evidencia de explotación real.

Combinar estas tres fuentes permite establecer prioridades de remediación más efectivas.

Una vulnerabilidad con una puntuación CVSS inferior puede representar un riesgo operativo mayor si está siendo explotada activamente y afecta a un activo crítico.

## Recomendaciones para equipos de seguridad

- Mantener un inventario actualizado de activos.
- Consultar periódicamente el catálogo KEV.
- Identificar tecnologías vulnerables.
- Priorizar activos expuestos a Internet.
- Aplicar actualizaciones de seguridad.
- Revisar indicadores de compromiso.
- Monitorizar eventos de autenticación.
- Implementar segmentación de redes.
- Reducir la exposición de interfaces administrativas.
- Realizar auditorías de seguridad periódicas.

## Herramientas útiles para la gestión de vulnerabilidades

Los profesionales de ciberseguridad pueden apoyarse en herramientas como:

| Herramienta | Utilidad |
|---|---|
| Nmap | Inventario de servicios y activos |
| Nuclei | Detección de vulnerabilidades conocidas |
| OpenVAS | Evaluación de vulnerabilidades |
| Nessus | Análisis de exposición y configuración |
| Wazuh | Monitorización y detección de amenazas |
| Suricata | Detección de actividad sospechosa en red |
| CISA KEV | Priorización de vulnerabilidades explotadas |

Las evaluaciones deben realizarse exclusivamente sobre infraestructura propia o debidamente autorizada.

## Conclusión

La gestión de vulnerabilidades no consiste únicamente en identificar problemas de seguridad, sino en determinar cuáles representan una amenaza real para la organización.

El catálogo KEV de CISA constituye una fuente fundamental de inteligencia para anticipar riesgos y establecer prioridades.

En ciberseguridad, cada hora que una vulnerabilidad crítica permanece sin corregir puede aumentar la exposición de una organización.

## Referencias

- [The Hacker News - CISA Flags Flaws Under Active Attack](https://thehackernews.com/2026/12/cisa-flags-21-flaws-under-active-attack.html)
- [SC Media - CISA adds four critical vulnerabilities](https://www.scworld.com/brief/cisa-adds-four-critical-vulnerabilities-to-known-exploited-catalog-7073)
- [CISA - Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST - EPSS](https://www.first.org/epss/)
- [National Vulnerability Database](https://nvd.nist.gov/)
