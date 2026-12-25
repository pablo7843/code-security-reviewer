<div align="center">
<a href="https://pcliment.is-a.dev/"><img src=".github/banner.svg" alt="Code Security Reviewer: a code editor scanned by a magnifying glass, with one line marked in red" width="100%"></a>
</div>

<div align="center">

**English** · [Español](README.es.md)

# 🔐 Code Security Reviewer

### `> SECURITY_ANALYSIS_ENGINE_INITIALIZED`

[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://reactjs.org/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![Ollama](https://img.shields.io/badge/Ollama-000000?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/)

**A code security analysis tool: it combines static rules with an AI model running locally (Ollama · CodeLlama) to detect vulnerabilities and insecure patterns, with streaming results.**

[🐛 Report a bug](https://github.com/pablo7843/code-security-reviewer/issues) · [💡 Request a feature](https://github.com/pablo7843/code-security-reviewer/issues)

</div>

---

## 📋 Table of contents

- [Description](#-description)
- [Security analysis](#-security-analysis)
- [Tech stack](#-tech-stack)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Project structure](#-project-structure)
- [Author](#-author)

---

## 📖 Description

Code Security Reviewer checks code snippets for vulnerabilities. You paste the code into the editor, choose the language and get two waves of results:

1. **Static rules** (regex), returned instantly.
2. **Local AI analysis**: a **CodeLlama** model served by **Ollama**, which looks for additional vulnerabilities and sends its answer **token by token** through NDJSON streaming.

Everything runs locally: the code is not sent to any external service and no API key is needed.

The interface, the findings and the AI's answer are available in **English and Spanish**. It starts in the browser's language and has a button to switch.

---

## 🔍 Security analysis

The backend applies six static rules before calling the AI:

| Rule | Type | Severity |
|------|------|----------|
| Concatenation in SQL queries | SQLi | 🔴 CRITICAL |
| Hardcoded credentials / tokens | Secrets | 🟠 HIGH |
| `debug=True` in production | Config | 🟡 MEDIUM |
| User input in file paths | Path Traversal | 🟠 HIGH |
| Input concatenated into HTML output | XSS | 🟠 HIGH |
| User input in system commands | Command Injection | 🔴 CRITICAL |

Each finding includes a description, an example of how to exploit it and a suggested fix. Then the AI model receives the code (and what the static rules already found) and proposes additional vulnerabilities as JSON.

**Streaming response** (`/analyze`, `application/x-ndjson`), one line per event:
- `static`: findings from the static rules
- `token`: AI tokens as they are generated
- `ai`: final JSON of the AI analysis
- `error`: if something fails

The request accepts `"lang": "en"` or `"es"` (the default) for the texts. The severity codes are always the same, whatever the language: `CRÍTICO`, `ALTO`, `MEDIO`, `BAJO` and `SEGURO`.

---

## 🛠️ Tech stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python 3.12 + FastAPI + httpx |
| **AI (local)** | Ollama · `codellama:7b` model |
| **Frontend** | React 18 + Vite 5 |
| **Editor** | CodeMirror (`@uiw/react-codemirror`): JS, Python, Java, PHP |
| **Transport** | NDJSON streaming (`StreamingResponse`) |
| **Deployment** | Docker Compose (ollama + backend + frontend) |

---

## 🏗️ Architecture

```
Browser  →  Frontend (React + Vite, port 3000)
                 │  proxy /api  →  backend:8000
                 ▼
          FastAPI (port 8000)
                 │  1) static rules (regex)    → immediate response
                 │  2) POST /analyze (stream)  → AI tokens
                 ▼
          Ollama (port 11434) · codellama:7b
```

---

## 🚀 Installation

### With Docker (recommended)

```bash
# 1. Clone
git clone https://github.com/pablo7843/code-security-reviewer.git
cd code-security-reviewer

# 2. Start the three services (ollama + backend + frontend)
docker compose up --build

# 3. Download the model inside the Ollama container (only once)
docker exec -it csr-ollama ollama pull codellama:7b
```

Open `http://localhost:3000`. The backend warms up the model on start-up; the first AI answer may take a while as the model loads.

> The static rules work even if the model has not been downloaded yet; only the AI part needs `codellama:7b`.

### Without Docker (development)

```bash
# Backend
cd backend
pip install -r requirements.txt
# Change OLLAMA_URL in main.py if your Ollama is not on the default host
uvicorn main:app --reload --port 8000

# Frontend (another terminal)
cd frontend
npm install
npm run dev
```

The backend tests need neither Ollama nor the model: `cd backend && python -m unittest`.

---

## 📂 Project structure

```
code-security-reviewer/
├── backend/
│   ├── main.py            # FastAPI: static rules + stream to Ollama
│   ├── test_main.py       # tests: languages and severity codes
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.jsx        # CodeMirror editor, texts and stream rendering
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

## 👤 Author

**Pablo Climent**

[![Portfolio](https://img.shields.io/badge/Portfolio-0d1117?style=flat-square&logo=vercel&logoColor=00ff41)](https://pcliment.is-a.dev/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/pabloclimentsanfelix)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/pablo7843)

---

<div align="center">

`CODE_REVIEW: ACTIVE` · `AI: OLLAMA + CODELLAMA` · `MODE: 100% LOCAL`

</div>
