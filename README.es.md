<div align="center">
<a href="https://pcliment.is-a.dev/es/"><img src=".github/banner.svg" alt="Code Security Reviewer: un editor de codigo escaneado por una lupa, con una linea marcada en rojo" width="100%"></a>
</div>

<div align="center">

[English](README.md) · **Español**

# 🔐 Code Security Reviewer

### `> SECURITY_ANALYSIS_ENGINE_INITIALIZED`

[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://reactjs.org/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![Ollama](https://img.shields.io/badge/Ollama-000000?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/)

**Busca vulnerabilidades en Python, JavaScript/TypeScript, Java y PHP siguiendo cada dato desde que entra hasta donde hace daño. Funciona en el navegador, con una segunda opinión opcional de una IA local (Ollama).**

[▶ **Probar la demo**](https://pablo7843.github.io/code-security-reviewer/)

[🐛 Reportar Bug](https://github.com/pablo7843/code-security-reviewer/issues) · [💡 Solicitar Feature](https://github.com/pablo7843/code-security-reviewer/issues)

</div>

---

## 📋 Tabla de Contenidos

- [Descripción](#-descripción)
- [Sistema de Análisis](#-sistema-de-análisis-de-seguridad)
- [Stack Tecnológico](#-stack-tecnológico)
- [Arquitectura](#-arquitectura)
- [Instalación](#-instalación)
- [Estructura del Proyecto](#-estructura-del-proyecto)
- [Autor](#-autor)

---

## 📖 Descripción

Pegas código y el resultado aparece mientras escribes. Cada aviso dice la línea, el **camino del dato** (por dónde entra, por dónde pasa y dónde hace daño), cómo se aprovecha y cómo se arregla. Se puede descargar como informe en Markdown.

- **Motor propio en el navegador.** Lee el árbol de sintaxis del código, no el texto: no confunde un comentario con un fallo ni una consulta parametrizada con una inyección.
- **Dice lo que no sabe.** Si no ve de dónde viene un dato, baja la gravedad y lo marca «por confirmar». Si no entiende una línea, avisa.
- **IA local opcional.** Un modelo de Ollama en tu equipo busca lo que el motor no ve. Si falla o responde algo raro, lo dice; nunca lo da por «todo bien».
- **Privado.** El código no sale de tu equipo. Sin API keys. En español e inglés.

---

## 🔍 Sistema de Análisis de Seguridad

| Fallo | Severidad |
|-------|-----------|
| Inyección SQL, de comandos, de código y de plantillas; deserialización insegura | 🔴 CRÍTICO |
| XSS, acceso a ficheros fuera de su carpeta, SSRF, credenciales en el código, TLS sin comprobar | 🟠 ALTO |
| Redirección abierta, modo debug, hash débil, aleatorio predecible | 🟡 MEDIO |

Sigue variables, concatenaciones, plantillas, `format`, bucles y desestructuración, y conoce las funciones que limpian un dato (`int()`, `escape()`, `shlex.quote()`, `htmlspecialchars()`…). Un dato limpio para HTML sigue siendo peligroso en SQL, y lo sabe.

**Cuánto acierta.** Con 42 fragmentos vulnerables escritos después del motor vio 35 a la primera; los otros 7 ya están corregidos y todos son pruebas fijas. Con más de 100 000 líneas de código real (Starlette, FastAPI, httpx, Requests, React DOM, Express, Axios…) dio 14 avisos; tras corregir las falsas alarmas que salieron ahí, da 4.

**Lo que no hace:** seguir datos entre funciones o ficheros, entender listas de permitidos ni revisar permisos. Para un proyecto entero, usa Semgrep o CodeQL.

---

## 🛠️ Stack Tecnológico

| Capa | Tecnología |
|------|-----------|
| **Motor** | JavaScript + analizadores Lezer |
| **Interfaz** | React 18 + Vite 8 + CodeMirror 6 |
| **Servidor de IA** | Python 3.13 + FastAPI + httpx |
| **IA (local)** | Ollama · `codellama:7b` por defecto |
| **Despliegue** | Docker Compose · GitHub Pages (demo) |

---

## 🏗️ Arquitectura

```
Navegador ── motor estático (árbol de sintaxis + seguimiento de datos) → al instante
    │
    └─ /api ─ nginx ─ FastAPI ─ Ollama   → opcional, respuesta en streaming
```

`POST /analyze` responde en NDJSON: `token` (texto según llega), `ai` (hallazgos ya validados) o `error` con un código (`offline`, `no_model`, `timeout`, `ai_failed`, `bad_answer`). `GET /health` dice si la IA está lista.

---

## 🚀 Instalación

### Con Docker (recomendado)

```bash
git clone https://github.com/pablo7843/code-security-reviewer.git
cd code-security-reviewer
docker compose up --build
```

Abre `http://localhost:3000`. El modelo se descarga solo la primera vez (varios GB); mientras tanto, el motor ya funciona. Para usar otro: `OLLAMA_MODEL=qwen2.5-coder:7b docker compose up`.

### Sin Docker (desarrollo)

```bash
cd frontend && npm install && npm run dev     # http://localhost:3000

# Solo para la IA, en otra terminal
cd backend && pip install -r requirements.txt && uvicorn main:app --port 8000
```

Variables del servidor: `OLLAMA_URL` (`http://localhost:11434`) y `OLLAMA_MODEL` (`codellama:7b`).

### Pruebas

```bash
cd frontend && npm test            # motor e informe
cd backend && python -m unittest   # servidor, sin necesitar Ollama
```

---

## 📂 Estructura del Proyecto

```
code-security-reviewer/
├── frontend/
│   ├── src/engine/        # analyze.js (motor) y rules.js (textos y arreglos)
│   ├── src/App.jsx        # interfaz
│   ├── src/report.js      # informe en Markdown
│   ├── test/              # código vulnerable y código correcto
│   └── nginx.conf
├── backend/               # FastAPI ↔ Ollama
└── docker-compose.yml
```

---

## 👤 Autor

**Pablo Climent**

[![Portfolio](https://img.shields.io/badge/Portfolio-0d1117?style=flat-square&logo=vercel&logoColor=00ff41)](https://pcliment.is-a.dev/es/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/pabloclimentsanfelix)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/pablo7843)

---

<div align="center">

`CODE_REVIEW: ACTIVE` · `AI: OLLAMA + CODELLAMA` · `MODE: 100% LOCAL`

</div>
