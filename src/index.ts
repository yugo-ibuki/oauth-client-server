import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { logger } from 'hono/logger';

import config from './config/index.js';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';
import authRoutes from './routes/auth.js';
import staticRoutes from './routes/static.js';

const app = new Hono();

// Global middleware
app.use('*', logger());
app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization'],
  exposeHeaders: ['Content-Length'],
  maxAge: 86400,
  credentials: true,
}));
app.use('*', errorHandler);

// Health check
app.get('/health', (c) => {
  return c.json({ status: 'ok' });
});

// Auth routes
app.route('/auth', authRoutes);

// Static routes (must be after auth routes to avoid conflicts)
app.route('', staticRoutes);

// 404 handler
app.notFound(notFoundHandler);

// Start server
const port = config.server.port;

console.log(`Environment: ${config.server.nodeEnv}`);
console.log(`Server is running on http://localhost:${port}`);
console.log(`Demo page: http://localhost:${port}/`);

serve({
  fetch: app.fetch,
  port,
});
