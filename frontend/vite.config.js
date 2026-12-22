import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { viteStaticCopy } from 'vite-plugin-static-copy'

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    viteStaticCopy({ targets: [{ src: [
      'node_modules/tesseract.js/dist/worker.min.js',
      'node_modules/tesseract.js-core/tesseract-core-lstm.wasm.js',
      'node_modules/@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz',
    ], dest: 'ocr', rename: { stripBase: true } }] }),
  ],
  server: {
    port: 3000,
    host: '127.0.0.1'
  }
})
