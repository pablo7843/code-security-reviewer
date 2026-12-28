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

**Finds vulnerabilities in Python, JavaScript/TypeScript, Java and PHP by following each piece of data from where it enters to where it does harm. Runs in the browser, with an optional second opinion from a local AI (Ollama).**

[▶ **Try the demo**](https://pablo7843.github.io/code-security-reviewer/)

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

Paste code and the result appears as you type. Each finding gives the line, the **data path** (where it enters, where it passes and where it does harm), how it is exploited and how to fix it. You can download it as a Markdown report.

- **Its own engine, in the browser.** It reads the syntax tree, not the text: it does not mistake a comment for a flaw or a parameterized query for an injection.
- **It says what it does not know.** If it cannot see where data comes from, it lowers the severity and marks it "to confirm". If it does not understand a line, it says so.
- **Optional local AI.** An Ollama model on your computer looks for what the engine misses. If it fails or answers something odd, you are told; it is never taken as "all good".
- **Private.** Your code never leaves your computer. No API keys. In Spanish and English.

---

## 🔍 Security analysis

| Flaw | Severity |
|------|----------|
| SQL, command, code and template injection; insecure deserialization | 🔴 CRITICAL |
| XSS, path traversal, SSRF, hardcoded credentials, unverified TLS | 🟠 HIGH |
| Open redirect, debug mode, weak hash, predictable randomness | 🟡 MEDIUM |

It follows variables, concatenation, templates, `format`, loops and destructuring, and knows the functions that clean data (`int()`, `escape()`, `shlex.quote()`, `htmlspecialchars()`…). Data that is clean for HTML is still dangerous in SQL, and it knows that.

**How accurate it is.** Of 42 vulnerable snippets written after the engine, it caught 35 first time; the other 7 are now fixed and all of them are permanent tests. On more than 100,000 lines of real code (Starlette, FastAPI, httpx, Requests, React DOM, Express, Axios…) it gave 14 findings; after fixing the false alarms that turned up there, it gives 4.

**What it does not do:** follow data across functions or files, understand allowlists, or review permissions. For a whole project, use Semgrep or CodeQL.

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| **Engine** | JavaScript + Lezer parsers |
| **Interface** | React 18 + Vite 8 + CodeMirror 6 |
| **AI server** | Python 3.13 + FastAPI + httpx |
| **AI (local)** | Ollama · `codellama:7b` by default |
| **Deployment** | Docker Compose · GitHub Pages (demo) |

---

## 🏗️ Architecture

```
Browser ── static engine (syntax tree + data tracking) → instant
    │
    └─ /api ─ nginx ─ FastAPI ─ Ollama   → optional, streamed answer
```

`POST /analyze` answers in NDJSON: `token` (text as it arrives), `ai` (validated findings) or `error` with a code (`offline`, `no_model`, `timeout`, `ai_failed`, `bad_answer`). `GET /health` says whether the AI is ready.

---

## 🚀 Installation

### With Docker (recommended)

```bash
git clone https://github.com/pablo7843/code-security-reviewer.git
cd code-security-reviewer
docker compose up --build
```

Open `http://localhost:3000`. The model downloads by itself the first time (several GB); the engine already works meanwhile. To use another one: `OLLAMA_MODEL=qwen2.5-coder:7b docker compose up`.

### Without Docker (development)

```bash
cd frontend && npm install && npm run dev     # http://localhost:3000

# Only for the AI, in another terminal
cd backend && pip install -r requirements.txt && uvicorn main:app --port 8000
```

Server variables: `OLLAMA_URL` (`http://localhost:11434`) and `OLLAMA_MODEL` (`codellama:7b`).

### Tests

```bash
cd frontend && npm test            # engine and report
cd backend && python -m unittest   # server, no Ollama needed
```

---

## 📂 Project Structure

```
code-security-reviewer/
├── frontend/
│   ├── src/engine/        # analyze.js (engine) and rules.js (texts and fixes)
│   ├── src/App.jsx        # interface
│   ├── src/report.js      # Markdown report
│   ├── test/              # vulnerable code and correct code
│   └── nginx.conf
├── backend/               # FastAPI ↔ Ollama
└── docker-compose.yml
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
