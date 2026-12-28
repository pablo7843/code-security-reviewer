// El texto viene de código ajeno o de la IA: nada de lo que traiga debe poder romper el informe
const inline = s => String(s).replace(/\s+/g, ' ').replace(/[\\`*_[\]<>|#!]/g, '\\$&')
const fence = (s, language = '') => { const f = '`'.repeat(Math.max(3, ...[...String(s).matchAll(/`+/g)].map(m => m[0].length + 1))); return `${f}${language}\n${s}\n${f}` }

export function toMarkdown(findings, language, t, { incomplete = false } = {}) {
  const count = Object.keys(t.sev).map(k => [k, findings.filter(f => f.severity === k).length]).filter(([, n]) => n)
  const out = [`# ${t.md.title}`, `**${t.language}:** ${language} · **${t.md.summary}:** ${count.map(([k, n]) => `${n} ${t.sev[k]}`).join(' · ') || t.md.none}`]
  if (incomplete) out.push(`> ${t.md.incomplete}`)
  for (const f of findings) {
    out.push(`## ${t.sev[f.severity]} · ${inline(f.title)}${f.line ? ` · ${t.line.toLowerCase()} ${f.line}` : ''}`)
    if (f.source === 'ai') out.push(`> ${t.aiNote}`)
    else if (!f.certain) out.push(`> ${t.maybe}: ${t.maybeNote}`)
    if (f.trace?.length > 1) out.push(fence(f.trace.map(s => `${String(s.line).padStart(4)}  ${s.code}`).join('\n'), language))
    else if (f.evidence) out.push(fence(f.evidence, language))
    if (f.description) out.push(inline(f.description))
    if (f.exploit) out.push(`**${t.exploit}:** ${inline(f.exploit)}`)
    if (f.fix) out.push(`**${t.fix}:** ${inline(f.fix)}`)
    if (f.code) out.push(fence(f.code, language))
  }
  return out.join('\n\n') + '\n'
}
