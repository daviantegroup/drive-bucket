import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

// Long-lived vendor chunks: application code changes don't bust cached vendor files,
// and charts/tables only download when the views that need them are opened.
function vendorChunk(id: string): string | undefined {
  if (!id.includes('node_modules')) return undefined;
  if (/node_modules[\\/](victory[^\\/]*|d3-[^\\/]+|@patternfly[\\/]react-charts)[\\/]/.test(id)) return 'vendor-charts';
  if (/node_modules[\\/]@patternfly[\\/]react-table[\\/]/.test(id)) return 'vendor-table';
  if (/node_modules[\\/]@patternfly[\\/]react-icons[\\/]/.test(id)) return 'vendor-icons';
  if (/node_modules[\\/]@patternfly[\\/]/.test(id)) return 'vendor-patternfly';
  if (/node_modules[\\/](react|react-dom|scheduler)[\\/]/.test(id)) return 'vendor-react';
  return 'vendor';
}

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: path.resolve(__dirname, '../internal/webui/dist'),
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    cssCodeSplit: true,
    reportCompressedSize: true,
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        manualChunks: vendorChunk,
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
});
