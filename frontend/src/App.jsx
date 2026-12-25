import { useState, useRef, useEffect } from 'react'
import CodeMirror from '@uiw/react-codemirror'
import { javascript } from '@codemirror/lang-javascript'
import { python } from '@codemirror/lang-python'
import { java } from '@codemirror/lang-java'
import { php } from '@codemirror/lang-php'

const LANGUAGES = {
  javascript: { label: 'JavaScript', ext: javascript() },
  python:     { label: 'Python',     ext: python() },
  java:       { label: 'Java',       ext: java() },
  php:        { label: 'PHP',        ext: php() },
}

const TEXT = {
  es: {
    subtitle: 'Análisis estático + IA local · Ollama + CodeLlama',
    code: 'Código a analizar', analyze: '🔍 Analizar código', analyzing: 'Analizando...',
    reasoning: '🧠 Razonamiento de la IA', thinking: 'pensando...', completed: '✅ completado',
    results: 'Resultados', staticReady: '⚡ estático listo · IA analizando...', aiThinking: '🧠 IA razonando...', done: '✅ análisis completo',
    empty: 'Pega tu código y pulsa analizar', detecting: 'Detectando patrones...',
    found: n => `⚡ ${n} hallazgo${n > 1 ? 's' : ''} · IA analizando...`,
    static: 'estático', ai: 'IA', line: 'línea', wrong: '¿Qué está mal?', exploit: '¿Cómo se explotaría?', fix: 'Fix sugerido',
    names: {},
  },
  en: {
    subtitle: 'Static analysis + local AI · Ollama + CodeLlama',
    code: 'Code to analyze', analyze: '🔍 Analyze code', analyzing: 'Analyzing...',
    reasoning: '🧠 AI reasoning', thinking: 'thinking...', completed: '✅ completed',
    results: 'Results', staticReady: '⚡ static ready · AI analyzing...', aiThinking: '🧠 AI thinking...', done: '✅ analysis complete',
    empty: 'Paste your code and press analyze', detecting: 'Detecting patterns...',
    found: n => `⚡ ${n} finding${n > 1 ? 's' : ''} · AI analyzing...`,
    static: 'static', ai: 'AI', line: 'line', wrong: 'What is wrong?', exploit: 'How would it be exploited?', fix: 'Suggested fix',
    // La API manda siempre los mismos códigos
    names: { 'CRÍTICO': 'CRITICAL', ALTO: 'HIGH', MEDIO: 'MEDIUM', BAJO: 'LOW', SEGURO: 'SAFE', Otro: 'Other' },
  },
}

const EXAMPLE = `from flask import Flask, request
import sqlite3, os

app = Flask(__name__)
SECRET_TOKEN = "gh_pat_11ABCDEF1234567890"

@app.route('/search')
def search():
    username = request.args.get('user')
    conn = sqlite3.connect('users.db')
    result = conn.execute("SELECT * FROM users WHERE name = '" + username + "'").fetchall()
    return "<h1>Resultados para " + username + "</h1>"

@app.route('/files')
def files():
    filename = request.args.get('name')
    return open(os.path.join('/var/app/', filename)).read()

app.run(debug=True)`

function FindingCard({ finding, t }) {
  const [open, setOpen] = useState(false)
  const isStatic = finding.source === 'static'
  return (
    <div className="finding-card">
      <div className="finding-header" onClick={() => setOpen(!open)}>
        <span className={`sev-dot sev-${finding.severity}`} role="img" aria-label={t.names[finding.severity] ?? finding.severity} title={t.names[finding.severity] ?? finding.severity} />
        <span className="finding-title">{finding.title}</span>
        <span className="finding-type">{t.names[finding.type] ?? finding.type}</span>
        {isStatic
          ? <span style={{ fontSize: '0.7rem', background: '#1e3a5f', color: '#60a5fa', padding: '2px 6px', borderRadius: '4px' }}>{t.static}</span>
          : <span style={{ fontSize: '0.7rem', background: '#1a2e1a', color: '#4ade80', padding: '2px 6px', borderRadius: '4px' }}>{t.ai}</span>
        }
        {finding.line && <span className="finding-line">{t.line} {finding.line}</span>}
        <span style={{ color: '#475569', fontSize: '0.8rem' }}>{open ? '▲' : '▼'}</span>
      </div>
      {open && (
        <div className="finding-body">
          <div className="finding-section"><h4>{t.wrong}</h4><p>{finding.description}</p></div>
          <div className="finding-section"><h4>{t.exploit}</h4><p>{finding.exploit}</p></div>
          <div className="finding-section"><h4>{t.fix}</h4><pre>{finding.fix}</pre></div>
        </div>
      )}
    </div>
  )
}

export default function App() {
  const [ui, setUi]             = useState(() => localStorage.getItem('lang') || (navigator.language.startsWith('es') ? 'es' : 'en'))
  const t = TEXT[ui] ?? TEXT.en
  const [code, setCode]         = useState(EXAMPLE)
  const [lang, setLang]         = useState('python')
  const [findings, setFindings] = useState([])
  const [summary, setSummary]   = useState('')
  const [riskLevel, setRiskLevel] = useState('')
  const [phase, setPhase]       = useState('idle')
  const [aiTokens, setAiTokens] = useState('')
  const [error, setError]       = useState(null)
  const tokensRef = useRef(null)

  useEffect(() => {
    if (tokensRef.current) {
      tokensRef.current.scrollTop = tokensRef.current.scrollHeight
    }
  }, [aiTokens])

  useEffect(() => { document.documentElement.lang = ui }, [ui])

  function changeUi() {
    const next = ui === 'es' ? 'en' : 'es'
    localStorage.setItem('lang', next)
    setUi(next)
  }

  async function analyze() {
    setPhase('loading')
    setError(null)
    setFindings([])
    setSummary('')
    setRiskLevel('')
    setAiTokens('')

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, language: lang, lang: ui })
      })

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break

        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop()

        for (const line of lines) {
          if (!line.trim()) continue
          try {
            const msg = JSON.parse(line)

            if (msg.type === 'static') {
              setFindings(msg.findings)
              setPhase('static')
            }

            if (msg.type === 'token') {
              setAiTokens(prev => prev + msg.token)
              if (phase !== 'thinking') setPhase('thinking')
            }

            if (msg.type === 'ai') {
              setSummary(msg.data.summary || '')
              setRiskLevel(msg.data.risk_level || '')
              setFindings(prev => {
                const ai = (msg.data.findings || []).map((f, i) => ({
                  ...f, id: prev.length + i + 1, source: 'ai'
                }))
                return [...prev, ...ai]
              })
              setPhase('done')
            }

            if (msg.type === 'error') {
              setError(msg.message)
              setPhase('idle')
            }
          } catch {}
        }
      }
    } catch (e) {
      setError(e.message)
      setPhase('idle')
    }
  }

  const isLoading = phase === 'loading' || phase === 'static' || phase === 'thinking'

  return (
    <div className="app">
      <header>
        <div>
          <h1>🔐 Code Security Reviewer</h1>
          <span>{t.subtitle}</span>
        </div>
        <button className="lang-btn" onClick={changeUi} lang={ui === 'es' ? 'en' : 'es'}>{ui === 'es' ? 'English' : 'Español'}</button>
      </header>

      <div className="main-grid">
        <div>
          <div className="panel">
            <div className="panel-header">
              <span>{t.code}</span>
              <select value={lang} onChange={e => setLang(e.target.value)}>
                {Object.entries(LANGUAGES).map(([k, v]) =>
                  <option key={k} value={k}>{v.label}</option>
                )}
              </select>
            </div>
            <CodeMirror
              value={code}
              height="400px"
              theme="dark"
              extensions={[LANGUAGES[lang].ext]}
              onChange={setCode}
            />
          </div>
          <button className="analyze-btn" onClick={analyze} disabled={isLoading || !code.trim()}>
            {isLoading ? t.analyzing : t.analyze}
          </button>

          {/* Panel razonamiento IA */}
          {(phase === 'thinking' || phase === 'done' || aiTokens) && (
            <div className="panel" style={{ marginTop: '1rem' }}>
              <div className="panel-header">
                <span>{t.reasoning}</span>
                {phase === 'thinking' && (
                  <span style={{ display: 'flex', alignItems: 'center', gap: 6, color: '#a78bfa', fontSize: '0.8rem' }}>
                    <div className="spinner" style={{ width: 12, height: 12, borderWidth: 2, borderTopColor: '#a78bfa' }} />
                    {t.thinking}
                  </span>
                )}
                {phase === 'done' && <span style={{ color: '#4ade80', fontSize: '0.8rem' }}>{t.completed}</span>}
              </div>
              <div
                ref={tokensRef}
                style={{
                  padding: '1rem',
                  fontFamily: 'monospace',
                  fontSize: '0.78rem',
                  color: '#a78bfa',
                  background: '#0a0d14',
                  maxHeight: '200px',
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                  lineHeight: 1.6,
                  borderTop: '1px solid #1e2535'
                }}
              >
                {aiTokens}
                {phase === 'thinking' && (
                  <span style={{ display: 'inline-block', width: 8, height: 14, background: '#a78bfa', marginLeft: 2, animation: 'blink 1s step-end infinite', verticalAlign: 'text-bottom' }} />
                )}
              </div>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <span>{t.results}</span>
            {phase === 'static' && <span style={{ color: '#60a5fa', fontSize: '0.8rem' }}>{t.staticReady}</span>}
            {phase === 'thinking' && <span style={{ color: '#a78bfa', fontSize: '0.8rem' }}>{t.aiThinking}</span>}
            {phase === 'done' && <span style={{ color: '#4ade80', fontSize: '0.8rem' }}>{t.done}</span>}
          </div>

          {phase === 'idle' && findings.length === 0 && (
            <div className="empty">
              <span style={{ fontSize: '2rem' }}>🛡️</span>
              <span>{t.empty}</span>
            </div>
          )}

          {phase === 'loading' && (
            <div className="loading">
              <div className="spinner" />
              <span>{t.detecting}</span>
            </div>
          )}

          {findings.length > 0 && (
            <>
              {riskLevel && (
                <div className="summary-bar">
                  <span style={{ color: '#94a3b8', fontSize: '0.82rem' }}>{summary}</span>
                  <span className={`risk-badge risk-${riskLevel}`}>{t.names[riskLevel] ?? riskLevel}</span>
                </div>
              )}
              {!riskLevel && (
                <div className="summary-bar">
                  <span style={{ color: '#60a5fa', fontSize: '0.82rem' }}>
                    {t.found(findings.length)}
                  </span>
                  <div className="spinner" style={{ width: 14, height: 14, borderWidth: 2 }} />
                </div>
              )}
              <div className="findings-list">
                {findings.map(f => <FindingCard key={f.id} finding={f} t={t} />)}
              </div>
            </>
          )}

          {error && (
            <div className="empty" style={{ color: '#ef4444' }}>
              <span>⚠️ {error}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
