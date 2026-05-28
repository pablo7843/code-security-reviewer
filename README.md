<div align="center">

# 🔐 Code Security Reviewer

### `> SECURITY_ANALYSIS_ENGINE_INITIALIZED`

[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge\&logo=typescript\&logoColor=white)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-339933?style=for-the-badge\&logo=nodedotjs\&logoColor=white)](https://nodejs.org/)
[![OpenAI](https://img.shields.io/badge/OpenAI-412991?style=for-the-badge\&logo=openai\&logoColor=white)](https://openai.com/)
[![Security](https://img.shields.io/badge/Security-Code%20Analysis-00FF41?style=for-the-badge)]()
[![Status](https://img.shields.io/badge/Status-Active-00FF41?style=for-the-badge)]()

**Herramienta de análisis de seguridad basada en IA para detectar vulnerabilidades, patrones inseguros y riesgos potenciales directamente desde el código fuente.**

[🐛 Reportar Bug](https://github.com/pablo7843/code-security-reviewer/issues) · [💡 Solicitar Feature](https://github.com/pablo7843/code-security-reviewer/issues)

</div>

---

## 📋 Tabla de Contenidos

* [Descripción](#-descripción)
* [Características](#-características)
* [Sistema de Análisis](#-sistema-de-análisis-de-seguridad)
* [Stack Tecnológico](#-stack-tecnológico)
* [Instalación](#-instalación)
* [Estructura del Proyecto](#-estructura-del-proyecto)
* [Roadmap](#-roadmap)
* [Autor](#-autor)

---

## 📖 Descripción

Code Security Reviewer es una herramienta diseñada para automatizar revisiones de seguridad sobre proyectos de software mediante inteligencia artificial y análisis estático de código.

El sistema analiza archivos fuente, identifica patrones inseguros y genera recomendaciones orientadas a detectar vulnerabilidades comunes como **SQL Injection**, **XSS**, **hardcoded secrets**, **inyecciones de comandos** o configuraciones inseguras.

El objetivo es proporcionar una primera capa de auditoría de seguridad rápida y automatizada para desarrolladores y equipos de desarrollo.

---

## ✨ Características

* **Análisis automático de código** — Escaneo de archivos fuente en busca de vulnerabilidades.
* **Motor impulsado por IA** — Generación contextual de recomendaciones de seguridad.
* **Detección de patrones inseguros** — Identificación de malas prácticas frecuentes.
* **Sistema de severidad** — Clasificación de riesgos: 🟢 Bajo / 🟡 Medio / 🔴 Alto.
* **Arquitectura modular** — Fácil expansión de reglas y analizadores.
* **Compatible con múltiples proyectos** — Diseñado para integrarse en distintos flujos de desarrollo.

---

## 🔍 Sistema de Análisis de Seguridad

El motor de revisión analiza diferentes indicadores y patrones de riesgo dentro del código fuente.

| Vulnerabilidad Detectada              | Nivel    |
| ------------------------------------- | -------- |
| SQL Injection                         | 🔴 Alto  |
| Command Injection                     | 🔴 Alto  |
| Hardcoded API Keys / Secrets          | 🔴 Alto  |
| XSS inseguro                          | 🟡 Medio |
| Uso inseguro de eval()                | 🔴 Alto  |
| Validaciones insuficientes            | 🟡 Medio |
| Path Traversal                        | 🔴 Alto  |
| Dependencias potencialmente inseguras | 🟡 Medio |

**Clasificación general del análisis:**

```txt
0  ─────── 30 ──────── 60 ──────── 100
│   BAJO   │   MEDIO   │    ALTO   │
│    🟢    │     🟡    │     🔴    │
```

---

## 🛠️ Stack Tecnológico

| Módulo                 | Tecnología            |
| ---------------------- | --------------------- |
| **Lenguaje principal** | TypeScript            |
| **Runtime**            | Node.js               |
| **Motor IA**           | OpenAI API            |
| **Análisis de código** | AST / Static Analysis |
| **CLI / Backend**      | Node.js               |
| **Arquitectura**       | Modular Services      |

---

## 🚀 Instalación

### Prerrequisitos

* Node.js 18+
* npm o pnpm
* API Key de OpenAI

### Pasos

```bash
# 1. Clonar el repositorio
git clone https://github.com/pablo7843/code-security-reviewer.git
cd code-security-reviewer

# 2. Instalar dependencias
npm install

# o usando pnpm
pnpm install

# 3. Configurar variables de entorno
# Crear archivo .env

OPENAI_API_KEY=your_api_key_here

# 4. Ejecutar el proyecto
npm run dev
```

---

## 📂 Estructura del Proyecto

```bash
code-security-reviewer/
├── src/
│   ├── analyzers/        # Reglas y motores de análisis
│   ├── services/         # Servicios principales
│   ├── prompts/          # Prompts utilizados por IA
│   ├── utils/            # Utilidades auxiliares
│   └── index.ts          # Punto de entrada
├── test/                 # Tests
├── .env.example
├── package.json
└── tsconfig.json
```

---

## 📡 Roadmap

* [x] Detección básica de vulnerabilidades
* [x] Integración con OpenAI
* [x] Sistema de severidad 🟢🟡🔴
* [ ] Integración CI/CD
* [ ] GitHub Action
* [ ] Exportación SARIF
* [ ] Dashboard web
* [ ] Soporte multi-lenguaje
* [ ] Extensión para VSCode

---

## 👤 Autor

**Pablo Climent**

[![Portfolio](https://img.shields.io/badge/Portfolio-0d1117?style=flat-square\&logo=vercel\&logoColor=00ff41)](https://portfolio-pablo-five.vercel.app/es/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square\&logo=linkedin\&logoColor=white)](https://www.linkedin.com/in/pabloclimentsanfelix)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square\&logo=github\&logoColor=white)](https://github.com/pablo7843)

---

<div align="center">

`SECURITY_REVIEW_ENGINE: ACTIVE` · `VULNERABILITY_ANALYSIS: ENABLED` · `AI_SECURITY_ASSISTANT: ONLINE`

</div>
