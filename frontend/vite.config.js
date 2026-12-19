import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In dev, the API runs on :8000 (uvicorn warden.api:app) and Vite proxies /api to it.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://localhost:8000', '/healthz': 'http://localhost:8000' } },
  build: { outDir: 'dist', assetsDir: 'assets' },
})
