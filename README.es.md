<div align="center">
<a href="https://pcliment.is-a.dev/"><img src=".github/banner.svg" alt="Code Security Reviewer: un editor de codigo escaneado por una lupa, con una linea marcada en rojo" width="100%"></a>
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

**Herramienta de análisis de seguridad de código: combina reglas estáticas con un modelo de IA ejecutado en local (Ollama · CodeLlama) para detectar vulnerabilidades y patrones inseguros, con resultados en streaming.**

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

Code Security Reviewer analiza fragmentos de código en busca de vulnerabilidades. Pegas el código en el editor, eliges el lenguaje y recibes dos oleadas de resultados:

1. **Reglas estáticas** (regex) que se devuelven al instante.
2. **Análisis con IA local** — un modelo **CodeLlama** servido por **Ollama**, que busca vulnerabilidades adicionales y va emitiendo su respuesta **token a token** mediante streaming NDJSON.

Todo corre en local: no se envía el código a ningún servicio externo ni hace falta API key.

La interfaz, los hallazgos y la respuesta de la IA están en **español e inglés**. Empieza en el idioma del navegador y tiene un botón para cambiar.

---

## 🔍 Sistema de Análisis de Seguridad

El backend aplica seis reglas estáticas antes de llamar a la IA:

| Regla | Tipo | Severidad |
|-------|------|-----------|
| Concatenación en queries SQL | SQLi | 🔴 CRÍTICO |
| Credenciales / tokens hardcodeados | Secrets | 🟠 ALTO |
| `debug=True` en producción | Config | 🟡 MEDIO |
| Input de usuario en rutas de fichero | Path Traversal | 🟠 ALTO |
| Input concatenado en salida HTML | XSS | 🟠 ALTO |
| Input de usuario en comandos del sistema | Command Injection | 🔴 CRÍTICO |

Cada hallazgo incluye descripción, ejemplo de explotación y fix sugerido. Después, el modelo de IA recibe el código (y qué se detectó ya en estático) y propone vulnerabilidades adicionales en formato JSON.

**Respuesta en streaming** (`/analyze`, `application/x-ndjson`), una línea por evento:
- `static` — hallazgos de las reglas estáticas
- `token` — tokens de la IA según se generan
- `ai` — JSON final del análisis de IA
- `error` — si algo falla

La petición admite `"lang": "es"` (por defecto) o `"en"` para los textos. Los códigos de severidad son siempre los mismos, sea cual sea el idioma: `CRÍTICO`, `ALTO`, `MEDIO`, `BAJO` y `SEGURO`.

---

## 🛠️ Stack Tecnológico

| Capa | Tecnología |
|------|-----------|
| **Backend** | Python 3.12 + FastAPI + httpx |
| **IA (local)** | Ollama · modelo `codellama:7b` |
| **Frontend** | React 18 + Vite 5 |
| **Editor** | CodeMirror (`@uiw/react-codemirror`) — JS, Python, Java, PHP |
| **Transporte** | Streaming NDJSON (`StreamingResponse`) |
| **Deploy** | Docker Compose (ollama + backend + frontend) |

---

## 🏗️ Arquitectura

```
Navegador  →  Frontend (React + Vite, puerto 3000)
                 │  proxy /api  →  backend:8000
                 ▼
          FastAPI (puerto 8000)
                 │  1) reglas estáticas (regex)  → respuesta inmediata
                 │  2) POST /analyze (stream)    → tokens de IA
                 ▼
          Ollama (puerto 11434) · codellama:7b
```

---

## 🚀 Instalación

### Con Docker (recomendado)

```bash
# 1. Clonar
git clone https://github.com/pablo7843/code-security-reviewer.git
cd code-security-reviewer

# 2. Levantar los tres servicios (ollama + backend + frontend)
docker compose up --build

# 3. Descargar el modelo dentro del contenedor de Ollama (una sola vez)
docker exec -it csr-ollama ollama pull codellama:7b
```

Abre `http://localhost:3000`. El backend hace un *warmup* del modelo al arrancar; la primera respuesta de IA puede tardar mientras el modelo se carga.

> Las reglas estáticas funcionan aunque el modelo aún no esté descargado; solo el bloque de IA necesita `codellama:7b`.

### Sin Docker (desarrollo)

```bash
# Backend
cd backend
pip install -r requirements.txt
# Ajusta OLLAMA_URL en main.py si tu Ollama no está en el host por defecto
uvicorn main:app --reload --port 8000

# Frontend (otra terminal)
cd frontend
npm install
npm run dev
```

Las pruebas del backend no necesitan Ollama ni el modelo: `cd backend && python -m unittest`.

---

## 📂 Estructura del Proyecto

```
code-security-reviewer/
├── backend/
│   ├── main.py            # FastAPI: reglas estáticas + stream a Ollama
│   ├── test_main.py       # pruebas: idiomas y códigos de severidad
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.jsx        # editor CodeMirror, textos y render del stream
│   │   ├── main.jsx
│   │   └── index.css
│   ├── index.html
│   ├── vite.config.js     # proxy /api → backend:8000
│   └── Dockerfile
├── docker-compose.yml     # ollama + backend + frontend
├── README.md
└── README.es.md
```

---

## 👤 Autor

**Pablo Climent**

[![Portfolio](https://img.shields.io/badge/Portfolio-0d1117?style=flat-square&logo=vercel&logoColor=00ff41)](https://pcliment.is-a.dev/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/pabloclimentsanfelix)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/pablo7843)

---

<div align="center">

`CODE_REVIEW: ACTIVE` · `AI: OLLAMA + CODELLAMA` · `MODE: 100% LOCAL`

</div>
