import { Hono } from 'hono';
import { serveStatic } from '@hono/node-server/serve-static';
import type { Context } from 'hono';
import * as fs from 'fs';
import * as path from 'path';

const staticRoutes = new Hono();

/**
 * Serve static files from public directory
 */
staticRoutes.use('/static/*', serveStatic({ root: './public' }));

/**
 * GET /
 * Serve the main demo page
 */
staticRoutes.get('/', async (c: Context) => {
  const htmlPath = path.resolve(process.cwd(), 'public', 'index.html');

  try {
    const html = fs.readFileSync(htmlPath, 'utf-8');
    return c.html(html);
  } catch (error) {
    console.error('Failed to read index.html:', error);
    return c.json(
      {
        error: 'not_found',
        error_description: 'Demo page not found',
      },
      404
    );
  }
});

/**
 * GET /api
 * API information endpoint
 */
staticRoutes.get('/api', (c: Context) => {
  return c.json({
    name: 'OAuth Client Server',
    version: '1.0.0',
    description: 'OAuth 2.0 Authorization Code + PKCE flow implementation',
    endpoints: {
      demo: 'GET /',
      health: 'GET /health',
      api_info: 'GET /api',
      auth: {
        login: 'GET /auth/login',
        callback: 'GET /auth/callback',
        refresh: 'POST /auth/refresh',
        logout: 'POST /auth/logout',
        userinfo: 'GET /auth/userinfo',
        status: 'GET /auth/status',
      },
    },
  });
});

export default staticRoutes;
