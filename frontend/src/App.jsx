import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import CodeMirror, { Decoration, EditorView } from '@uiw/react-codemirror'
import { javascript } from '@codemirror/lang-javascript'
import { python } from '@codemirror/lang-python'
import { java } from '@codemirror/lang-java'
import { php } from '@codemirror/lang-php'
import { analyze, firstSyntaxError } from './engine/analyze.js'
import { EXAMPLES } from './examples.js'
import { toMarkdown } from './report.js'
import { TEXT } from './texts.js'

const LANGUAGES = {
  python: ['Python', python()],
  javascript: ['JavaScript / TypeScript', javascript({ jsx: true, typescript: true })],
  java: ['Java', java()],
  php: ['PHP', php()],
}
const DEMO = location.hostname.endsWith('.github.io')
const MAX_AI = 20_000
const SEV = { CRÍTICO: 'crit', ALTO: 'high', MEDIO: 'med', BAJO: 'low' }

function Finding({ f, t, goTo }) {
  return (
    <details className={`finding ${SEV[f.severity]}`}>
      <summary>
        <span className="sev">{t.sev[f.severity]}</span>
        <span className="title">{f.title}</span>
        {f.source === 'ai' && <span className="tag ai">{t.ai}</span>}
        {f.source === 'static' && !f.certain && <span className="tag">{t.maybe}</span>}
        {f.line && <button className="line" aria-label={`${t.goTo} ${f.line}`} onClick={e => { e.preventDefault(); goTo(f.line) }}>{t.line} {f.line}</button>}
      </summary>
      <div className="body">
        {f.source === 'ai' && <p className="note">{t.aiNote}</p>}
        {f.source === 'static' && !f.certain && f.rule !== 'hash' && <p className="note">{t.maybeNote}</p>}
        {f.trace?.length > 1 && (
          <>
            <h3>{t.path}</h3>
            <ol className="trace">
              {f.trace.map((s, i) => (
                <li key={s.line}>
                  <button onClick={() => goTo(s.line)} aria-label={`${t.goTo} ${s.line}`}>{s.line}</button>
                  <code>{s.code}</code>
                  <span>{i === 0 ? t.enters : i === f.trace.length - 1 ? t.harm : t.passes}</span>
                </li>
              ))}
            </ol>
          </>
        )}
        <h3>{t.wrong}</h3><p>{f.description}</p>
        {f.exploit && <><h3>{t.exploit}</h3><p>{f.exploit}</p></>}
        {f.fix && <><h3>{t.fix}</h3><p>{f.fix}</p></>}
        {f.code && <pre>{f.code}</pre>}
      </div>
    </details>
  )
}

export default function App() {
  const [ui, setUi] = useState(() => localStorage.getItem('lang') || (navigator.language.startsWith('es') ? 'es' : 'en'))
  const t = TEXT[ui] ?? TEXT.en
  const [language, setLanguage] = useState('python')
  const [code, setCode] = useState(EXAMPLES.python)
  const [server, setServer] = useState({ ai: DEMO ? 'demo' : 'checking' })
  const [ai, setAi] = useState({ phase: 'idle', tokens: '', findings: [], summary: '' })
  const view = useRef(null), abort = useRef(null), tokens = useRef(null)

  // El motor tarda milisegundos: se analiza mientras se escribe
  const input = useDeferredValue(code)
  const { found, badLine, crash } = useMemo(() => {
    try { return { found: analyze(input, language, ui), badLine: firstSyntaxError(input, language) } } catch (e) { console.error(e); return { found: [], crash: true } }
  }, [input, language, ui])
  const findings = [...found, ...ai.findings]
  const counts = Object.keys(SEV).map(s => [s, findings.filter(f => f.severity === s).length])

  const marks = useMemo(() => EditorView.decorations.of(v => {
    const worst = new Map()
    for (const f of [...found].reverse()) if (f.line <= v.state.doc.lines) worst.set(f.line, SEV[f.severity])
    return Decoration.set([...worst].map(([n, c]) => Decoration.line({ class: `hit ${c}` }).range(v.state.doc.line(n).from)), true)
  }), [found])
  const extensions = useMemo(() => [LANGUAGES[language][1], marks, EditorView.contentAttributes.of({ 'aria-label': t.editor })], [language, marks, t])

  useEffect(() => { document.documentElement.lang = ui }, [ui])
  useEffect(() => { if (tokens.current) tokens.current.scrollTop = tokens.current.scrollHeight }, [ai.tokens])

  async function check() {
    setServer({ ai: 'checking' })
    try {
      const res = await fetch('api/health')
      setServer(res.ok ? await res.json() : { ai: 'no_server' })
    } catch { setServer({ ai: 'no_server' }) }
  }
  useEffect(() => { if (!DEMO) check() }, [])

  /** Lo que dijo la IA vale solo para el código que leyó. */
  function change(next) {
    abort.current?.abort()
    setAi({ phase: 'idle', tokens: '', findings: [], summary: '' })
    setCode(next)
  }
  function pick(next) {
    const untouched = !code.trim() || code === EXAMPLES[language]
    change(untouched ? EXAMPLES[next] : code)
    setLanguage(next)
  }
  function goTo(n) {
    const v = view.current
    if (!v || n > v.state.doc.lines) return
    const at = v.state.doc.line(n).from
    v.dispatch({ selection: { anchor: at }, effects: EditorView.scrollIntoView(at, { y: 'center' }) })
    v.focus()
  }
  function download() {
    const url = URL.createObjectURL(new Blob([toMarkdown(findings, language, t, { incomplete: !!badLine })], { type: 'text/markdown' }))
    Object.assign(document.createElement('a'), { href: url, download: t.md.file }).click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  async function ask() {
    const control = abort.current = new AbortController()
    const mine = fn => { if (abort.current === control && !control.signal.aborted) setAi(fn) }
    const fail = (error, model) => mine(a => ({ ...a, phase: 'error', error, model }))
    setAi({ phase: 'thinking', tokens: '', findings: [], summary: '' })
    if (code.length > MAX_AI) return fail('too_long')
    let ended = false
    try {
      const res = await fetch('api/analyze', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: control.signal,
        body: JSON.stringify({ code, language, lang: ui, found: found.map(f => `${f.title} (${f.line})`).slice(0, 200) }),
      })
      if (!res.ok) return fail('no_server')
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
      let rest = ''
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        const lines = (rest + value).split('\n')
        rest = lines.pop()
        for (const m of lines.filter(Boolean).map(l => JSON.parse(l))) {
          if (m.type === 'token') mine(a => ({ ...a, tokens: a.tokens + m.token }))
          if (m.type === 'error') { ended = true; fail(m.code, m.model) }
          if (m.type === 'ai') { ended = true; mine(a => ({ ...a, phase: 'done', summary: m.data.summary, findings: m.data.findings.map(f => ({ ...f, source: 'ai' })) })) }
        }
      }
      if (!ended) fail('bad_answer')
    } catch (e) { if (e.name !== 'AbortError') fail('no_server') }
  }
  function stop() { abort.current?.abort(); setAi(a => ({ ...a, phase: 'idle', tokens: '' })) }
  const say = (key, model) => { const s = t.aiState[key] ?? t.aiState.ai_failed; return typeof s === 'function' ? s(model) : s }

  return (
    <>
      <header>
        <h1>CODE<b>SECURITY</b><span>REVIEWER</span></h1>
        <a href="https://github.com/pablo7843/code-security-reviewer" target="_blank" rel="noopener">{t.source}</a>
        <button lang={ui === 'es' ? 'en' : 'es'} onClick={() => { const next = ui === 'es' ? 'en' : 'es'; localStorage.setItem('lang', next); stop(); setAi(a => ({ ...a, findings: [], summary: '' })); setUi(next) }}>{ui === 'es' ? 'EN' : 'ES'}</button>
      </header>
      <main>
        <div className="hero"><img src="scene.svg" alt="" width="256" height="104" /><p>{t.intro}</p></div>

        <section className="panel" aria-labelledby="h-code">
          <div className="bar">
            <h2 id="h-code">{t.code}</h2>
            <select aria-label={t.language} value={language} onChange={e => pick(e.target.value)}>
              {Object.entries(LANGUAGES).map(([k, [name]]) => <option key={k} value={k}>{name}</option>)}
            </select>
            <button onClick={() => change(EXAMPLES[language])}>{t.example}</button>
            <button onClick={() => change('')}>{t.clear}</button>
          </div>
          <CodeMirror value={code} height="560px" theme="dark" extensions={extensions} onChange={change} onCreateEditor={v => { view.current = v }} />
        </section>

        <div className="right">
          <section className="panel" aria-labelledby="h-res">
            <div className="bar">
              <h2 id="h-res">{t.results}</h2>
              <button onClick={download} disabled={!input.trim() || crash}>{t.report}</button>
            </div>
            <div className="counts" aria-live="polite">
              {counts.map(([s, n]) => <div key={s} className={`count ${SEV[s]} ${n ? '' : 'zero'}`}><b>{crash ? '?' : n}</b>{t.sev[s]}</div>)}
            </div>
            {crash && <p className="warn" role="alert">{t.crash}</p>}
            {badLine && input.trim() && <p className="warn">{t.syntax(badLine)} <button onClick={() => goTo(badLine)}>{t.line} {badLine}</button></p>}
            {!input.trim() ? <p className="empty">{t.empty}</p>
              : !findings.length && !crash && <div className="empty"><p>{t.clean}</p><p className="dim">{t.cleanNote}</p></div>}
            {findings.map((f, i) => <Finding key={`${f.source}${f.rule ?? i}${f.line}`} f={f} t={t} goTo={goTo} />)}
          </section>

          <section className="panel" aria-labelledby="h-ai">
            <div className="bar">
              <h2 id="h-ai">{t.aiTitle}</h2>
              {ai.phase === 'thinking' ? <button onClick={stop}>{t.stop}</button>
                : server.ai === 'ready' ? <button className="go" onClick={ask} disabled={!code.trim()}>{t.ask}</button>
                : !['demo', 'checking'].includes(server.ai) && <button onClick={check}>{t.retry}</button>}
            </div>
            <p className={`ai-state ${ai.phase === 'error' ? 'warn' : ''}`} aria-live="polite">
              {ai.phase === 'thinking' ? t.thinking
                : ai.phase === 'error' ? say(ai.error, ai.model)
                : ai.phase === 'done' ? `${ai.findings.length ? t.aiMore(ai.findings.length) : t.aiNone} ${ai.summary}`
                : say(server.ai, server.model)}
            </p>
            {ai.phase === 'thinking' && ai.tokens && <pre className="tokens" ref={tokens}>{ai.tokens}</pre>}
          </section>
        </div>
      </main>
    </>
  )
}
