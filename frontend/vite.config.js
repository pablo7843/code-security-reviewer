import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// En desarrollo no se pone: el recargado en caliente usa scripts dentro de la página
const csp = {
  name: 'csp', apply: 'build',
  transformIndexHtml: () => [{ tag: 'meta', injectTo: 'head-prepend', attrs: { 'http-equiv': 'Content-Security-Policy', content: "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'" } }],
}

export default defineConfig({
  base: './',
  plugins: [react(), csp],
  build: { chunkSizeWarningLimit: 1000 }, // el editor y los cuatro analizadores
  server: { port: 3000, proxy: { '/api': { target: 'http://localhost:8000', rewrite: path => path.replace(/^\/api/, '') } } },
})
