import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(() => {
  const backendPort = process.env.VITE_BACKEND_PORT || '8000';
  const frontendPort = Number(process.env.PORT || process.env.VITE_PORT) || 5173;

  return {
    plugins: [react()],
    build: {
      sourcemap: false,
    },
    server: {
      port: frontendPort,
      proxy: {
        '/api': {
          target: `http://127.0.0.1:${backendPort}`,
          changeOrigin: true,
        },
      },
    },
  };
});
