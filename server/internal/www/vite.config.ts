import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // Proxy API calls to the Go server so the dev UI is same-origin with it:
    // no CORS preflight, and the session cookie from real login is sent.
    proxy: {
      '/graphql': 'http://localhost:8080',
    },
  },
})
