import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The account pages talk to VaultSpec Cloud on the same origin in production; in development Vite forwards /v1 and /v2.
const cloud = process.env.CLOUD_API_TARGET ?? 'http://127.0.0.1:8095'

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@vaultspec/account-client': fileURLToPath(new URL('../client/src/index.ts', import.meta.url)) } },
  server: { proxy: { '/v1': cloud, '/v2': cloud } },
  worker: { format: 'es' },
})
