import { test } from 'node:test'
import assert from 'node:assert'
import { analyze, firstSyntaxError } from '../src/engine/analyze.js'
import { EXAMPLES } from '../src/examples.js'
import { toMarkdown } from '../src/report.js'
import { TEXT } from '../src/texts.js'

const EXPECTED = {
  python: ['secret', 'sql', 'xss', 'path', 'cmd', 'debug'], javascript: ['secret', 'sql', 'xss', 'cmd', 'redirect'],
  java: ['secret', 'sql', 'path'], php: ['secret', 'sql', 'xss', 'path', 'cmd'],
}
for (const [language, rules] of Object.entries(EXPECTED)) test(`ejemplo de ${language}: ve todo lo malo y nada más`, () => {
  assert.deepEqual(analyze(EXAMPLES[language], language).map(f => f.rule).sort(), [...rules].sort())
  assert.equal(firstSyntaxError(EXAMPLES[language], language), null)
})
test('avisa si el código no es del lenguaje elegido', () => assert.ok(firstSyntaxError(EXAMPLES.java, 'python')))
test('el informe no se rompe con texto hostil ni enseña credenciales', () => {
  const evil = { title: 'x](http://mal.example) <img src=x>\n# otro', severity: 'ALTO', source: 'ai', line: 1, description: '![a](http://mal.example)', code: '```\n# fuera\n```' }
  const md = toMarkdown([...analyze(EXAMPLES.php, 'php'), evil], 'php', TEXT.es)
  assert.ok(!md.includes('Tr0ub4dor'))
  assert.ok(!/(^|[^\\])\]\(http|(^|[^\\])<img|^# otro/m.test(md))
  assert.ok(md.includes('````'))
})
test('los dos idiomas tienen los mismos textos', () => {
  const keys = o => Object.entries(o).flatMap(([k, v]) => (v && typeof v === 'object' ? keys(v).map(x => `${k}.${x}`) : [k])).sort()
  assert.deepEqual(keys(TEXT.es), keys(TEXT.en))
})
