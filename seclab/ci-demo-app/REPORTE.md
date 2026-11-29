# Informe de seguridad — Lab Log4Shell

| | |
|---|---|
| **Equipo** | Giraldo-Jaramillo-Simbaqueba (Alexandra Giraldo, Sergio Jaramillo, Andrés Simbaqueba) |
| **Fecha** | 2026-11-29 18:10 |
| **Repositorio** | alexagr210/desarrollo-seguro-ucp |
| **Rama** | `lab/log4shell-gate` |
| **Herramientas** | gitleaks · semgrep · osv-scanner · trivy + IA (`openai/gpt-oss-120b`) |

## 1. Vulnerabilidad descubierta

El escaneo de dependencias (SCA) detectó **Log4Shell — CVE-2021-44228** en
`org.apache.logging.log4j:log4j-core@2.14.1`: ejecución remota de código (RCE)
crítica cuando la aplicación registra texto controlado por el atacante.

**Hallazgos del gate (antes del parche):** 18 — veredicto **🚫 BLOQUEADO** (exit 1)

| Herramienta | Severidad | Regla / CVE | Ubicacion |
|---|---|---|---|
| deps | HIGH | GHSA-qv9r-c865-cp47 | org.apache.logging.log4j:log4j-api@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-3pxv-7cmr-fjr4 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-6hg6-v5c8-fphq | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-7rjr-3q55-vv33 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-8489-44mv-ggj8 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-h383-gmxw-35v2 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-jfh8-c2jp-5v3q | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-p6xc-xr62-6r2g | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-vc5p-v9hr-52mj | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| trivy | MEDIUM | CVE-2026-49844 | org.apache.logging.log4j:log4j-api@2.14.1 |
| trivy | CRITICAL | CVE-2021-44228 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | CRITICAL | CVE-2021-45046 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | HIGH | CVE-2021-45105 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2021-44832 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2025-68161 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34477 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34479 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34480 | org.apache.logging.log4j:log4j-core@2.14.1 |

## 2. Análisis con IA

### 🤖 Explicacion y remediacion (IA)

**Riesgo principal:** El proyecto usa **log4j‑api 2.14.1** y **log4j‑core 2.14.1**, versiones vulnerables que permiten **ejecución remota de código (RCE)** a través de Log4Shell y otras fallas de deserialización.

- **GHSA‑qv9r‑c865‑cp47** – Vulnerabilidad en `log4j‑api` que expone la clase `JndiLookup`.  
  **Arreglo:** actualizar `log4j-api` a **2.26.1** (o la última 2.x) en `pom.xml`.

- **GHSA‑3pxv‑7cmr‑fjr4** – Fallo de deserialización en `log4j‑core` (CVE‑2021‑45046).  
  **Arreglo:** subir `log4j-core` a **2.26.1**.

- **GHSA‑6hg6‑v5c8‑fphq** – Permite inyección de datos a través de JNDI (parte de Log4Shell).  
  **Arreglo:** misma actualización a **2.26.1**.

- **GHSA‑7rjr‑3q55‑vv33** – Exposición de la configuración de “lookups” que facilita RCE.  
  **Arreglo:** actualizar a **2.26.1**.

- **GHSA‑8489‑44mv‑ggj8** – Vulnerabilidad de “message lookup” que puede ser explotada remotamente.  
  **Arreglo:** actualizar a **2.26.1**.

- **GHSA‑h383‑gmxw‑35v2** – Problema de “pattern layout” que permite ejecución arbitraria.  
  **Arreglo:** actualizar a **2.26.1**.

- **GHSA‑jfh8‑c2jp‑5v3q** – Falla de “socket server” que abre un puerto vulnerable.  
  **Arreglo:** actualizar a **2.26.1**.

- **GHSA‑p6xc‑xr62‑6r2g** – Vulnerabilidad de “log4j‑core” en la clase `ThreadContext`.  
  **Arreglo:** actualizar a **2.26.1**.

- **GHSA‑vc5p‑v9hr‑52mj** – Problema de “classloader” que permite carga de clases maliciosas.  
  **Arreglo:** actualizar a **2.26.1**.

- **CVE‑2026‑49844** – Vulnerabilidad reciente en `log4j-api` que permite denegación de servicio.  
  **Arreglo:** usar `log4j-api` ≥ 2.26.1.

- **CVE‑2021‑44228** – **Log4Shell**: RCE vía JNDI.  
  **Arreglo:** actualizar ambos artefactos a **2.26.1** (2.17.1 no basta).

- **CVE‑2021‑45046** – Amplía Log4Shell a contextos no JNDI.  
  **Arreglo:** misma actualización a **2.26.1**.

- **CVE‑2021‑45105** – Denegación de servicio por bucle de recursión en lookups.  
  **Arreglo:** actualizar a **2.26.1**.

- **CVE‑2021‑44832** – Fuga de información a través de `log4j‑core`.  
  **Arreglo:** actualizar a **2.26.1**.

- **CVE‑2025‑68161** – Vulnerabilidad de “log4j‑core” en la gestión de buffers.  
  **Arreglo:** actualizar a **2.26.1**.

- **CVE‑2026‑34477 / 34479 / 34480** – Fallos de deserialización y RCE en versiones < 2.26.1.  
  **Arreglo:** actualizar a **2.26.1**.

**Paso concreto:** editar `pom.xml` y cambiar:

```xml
<log4j.version>2.26.1</log4j.version>
```

o la versión más reciente disponible, y ejecutar `mvn clean install` para validar que ya no aparecen vulnerabilidades.

## 3. Remediación aplicada

Se actualizó `log4j-api` y `log4j-core` a **2.26.1** en `pom.xml`.

> **Lección:** 2.17.1 corrige los CVE de 2021, pero el escaneo aún marcaba CVEs
> de 2025/2026 en log4j; por eso no basta y se sube a la última 2.x estable (2.26.1).

**Hallazgos del gate (después del parche):** 0 — veredicto **✅ PASA** (exit 0)

_Sin hallazgos._

## 4. Evidencia

- Pull Request: https://github.com/alexagr210/desarrollo-seguro-ucp/pull/1
- Corrida del gate en rojo, con análisis de IA: https://github.com/alexagr210/desarrollo-seguro-ucp/actions/runs/46320992151
- Corrida del gate en verde tras el parche: https://github.com/alexagr210/desarrollo-seguro-ucp/actions/runs/46321727427

**Figura 1.** Primera corrida del Security Gate sobre el PR #1, con resultado fallido.

![Primera corrida del Security Gate en rojo](evidencia/Lab4-ev1.png)

**Figura 2.** Comentario del gate en el PR: bloqueo por 18 hallazgos en `log4j-api` y `log4j-core` 2.14.1.

![Comentario del gate con los hallazgos](evidencia/Lab4-ev2.png)

**Figura 3.** Hallazgos de Trivy (incluido CVE-2021-44228) y explicación de remediación generada por la IA.

![Hallazgos de Trivy y análisis de la IA](evidencia/Lab4-ev3.png)

**Figura 4.** Remediación propuesta por la IA y check `Security Gate (SCA + IA)` en estado fallido.

![Remediación propuesta y check fallido](evidencia/Lab4-ev4.png)

**Figura 5.** Historial de corridas del workflow en GitHub Actions para la rama `lab/log4shell-gate`.

![Historial de corridas del workflow](evidencia/Lab4-ev5.png)

**Figura 6.** Historial de corridas tras el parche: las dos corridas iniciales fallan y las dos posteriores pasan.

![Historial de corridas con el gate en verde](evidencia/Lab4-ev6.png)

**Figura 7.** Comentario del gate en el PR después del parche: sin hallazgos, el gate pasa.

![Comentario del gate sin hallazgos](evidencia/Lab4-ev7.png)

**Figura 8.** Commits del PR con el check `Security Gate (SCA + IA)` aprobado y el merge habilitado.

![Check aprobado y merge habilitado](evidencia/Lab4-ev8.png)

## Conclusión

El pipeline **bloqueó el merge** hasta corregir la dependencia; la **IA** explicó el
riesgo y la remediación. El gate se re-evalúa contra bases de vulnerabilidades
actualizadas, por eso un fix "histórico" (2.17.1) puede no bastar hoy.

---
_Generado con `seclab/bin/informe.sh` el 2026-11-29 18:10._
