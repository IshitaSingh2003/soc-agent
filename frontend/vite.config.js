import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
// `npm run build` writes the site to ../web, which the Python app serves. Commit web/ after every front-end change.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  build: { outDir: '../web', emptyOutDir: true, chunkSizeWarningLimit: 1500 },
})
