import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import apiRouter from './server/routes/api.ts';
import { closeAllMcpSessions, createMcpHttpRouter } from './server/mcp/httpRouter.ts';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);

  // Baseline security headers (avoid X-Frame-Options so AI Studio preview iframe works).
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Mount Streamable HTTP MCP server before the 10 MB API body parser so /mcp enforces its own 1 MB limit.
  app.use('/mcp', createMcpHttpRouter());

  app.use(express.json({ limit: '10mb' }));
  app.use('/api', apiRouter);

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const srcAssets = path.resolve(distDir, 'src/assets');
    if (fs.existsSync(srcAssets)) {
      app.use('/src/assets', express.static(srcAssets));
    }
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      if (req.path === '/mcp' || req.path.startsWith('/mcp/')) {
        res.status(404).json({ error: 'MCP endpoint not found.' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Centralized error handler
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Server error:', err.message);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error.' });
    }
  });

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`SurakshaNetra AI server running on 0.0.0.0:${PORT} (MCP: /mcp, health: /mcp/health)`);
  });

  const shutdown = async () => {
    await closeAllMcpSessions();
    httpServer.close(() => {
      process.exit(0);
    });
  };

  process.on('SIGINT', () => {
    void shutdown();
  });
  process.on('SIGTERM', () => {
    void shutdown();
  });
}

startServer().catch((err) => {
  console.error('Failed to start SurakshaNetra AI server:', err);
  process.exit(1);
});
