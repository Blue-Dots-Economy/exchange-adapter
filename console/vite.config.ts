import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// Built into the Adapter: the Go package embeds ../pkg/exchange/console/dist.
// In dev, the Operator APIs and config.json come from a local Adapter (8092).
export default defineConfig({
  base: '/exchange/console/',
  plugins: [react()],
  build: { outDir: '../pkg/exchange/console/dist', emptyOutDir: false },
  server: {
    port: 5180,
    proxy: {
      '/exchange/v1/operator': 'http://localhost:8092',
      '/exchange/console/config.json': 'http://localhost:8092',
    },
  },
  test: { environment: 'happy-dom', setupFiles: ['./src/test/setup.ts'] },
});
