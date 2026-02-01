import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import type { Context, MiddlewareHandler } from 'hono';
import type { UserInfo } from '../types/index.js';

/**
 * Cookie configuration for secure token storage
 */
export interface CookieConfig {
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'Strict' | 'Lax' | 'None';
  path: string;
  maxAge: number;
}

/**
 * Session data stored in memory
 */
export interface SessionData {
  /** Session ID */
  id: string;
  /** Access token */
  accessToken: string;
  /** Refresh token */
  refreshToken?: string;
  /** Token expiration timestamp (ms) */
  expiresAt: number;
  /** Cached user info */
  userInfo?: UserInfo;
  /** Session creation timestamp */
  createdAt: number;
}

/**
 * OAuth state session (temporary, for authorization flow)
 */
export interface OAuthStateSession {
  /** State parameter */
  state: string;
  /** PKCE code verifier */
  codeVerifier: string;
  /** Creation timestamp */
  createdAt: number;
}

/**
 * Cookie names with security prefixes
 * __Secure- prefix requires: Secure attribute
 * In development (HTTP), use unprefixed names
 */
const isProduction = process.env.NODE_ENV === 'production';
export const COOKIE_NAMES = {
  SESSION_ID: isProduction ? '__Secure-session_id' : 'session_id',
  ACCESS_TOKEN: isProduction ? '__Secure-access_token' : 'access_token',
  REFRESH_TOKEN: isProduction ? '__Secure-refresh_token' : 'refresh_token',
} as const;

/**
 * Session expiry times
 */
export const SESSION_CONFIG = {
  /** OAuth state session expiry (10 minutes) */
  STATE_EXPIRY_MS: 10 * 60 * 1000,
  /** Access token cookie max age (1 hour) */
  ACCESS_TOKEN_MAX_AGE: 60 * 60,
  /** Refresh token cookie max age (30 days) */
  REFRESH_TOKEN_MAX_AGE: 30 * 24 * 60 * 60,
  /** Session cleanup interval (5 minutes) */
  CLEANUP_INTERVAL_MS: 5 * 60 * 1000,
} as const;

/**
 * In-memory session stores
 * NOTE: In production, use Redis or database
 */
const sessionStore = new Map<string, SessionData>();
const stateStore = new Map<string, OAuthStateSession>();

/**
 * Generate secure session ID
 */
export function generateSessionId(): string {
  return crypto.randomUUID();
}

/**
 * Get default cookie options
 */
export function getCookieOptions(maxAge: number = SESSION_CONFIG.ACCESS_TOKEN_MAX_AGE): CookieConfig {
  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'Lax',
    path: '/',
    maxAge,
  };
}

/**
 * Set secure cookie with proper options
 */
export function setSecureCookie(
  c: Context,
  name: string,
  value: string,
  maxAge?: number
): void {
  const options = getCookieOptions(maxAge);
  setCookie(c, name, value, options);
}

/**
 * Delete cookie with proper options
 */
export function deleteSecureCookie(c: Context, name: string): void {
  deleteCookie(c, name, { path: '/' });
}

/**
 * Store OAuth state session
 */
export function storeStateSession(state: string, codeVerifier: string): void {
  stateStore.set(state, {
    state,
    codeVerifier,
    createdAt: Date.now(),
  });
}

/**
 * Get and delete OAuth state session (one-time use)
 */
export function consumeStateSession(state: string): OAuthStateSession | undefined {
  const session = stateStore.get(state);
  if (session) {
    stateStore.delete(state);
  }
  return session;
}

/**
 * Store session data
 */
export function storeSession(session: SessionData): void {
  sessionStore.set(session.id, session);
}

/**
 * Get session data
 */
export function getSession(sessionId: string): SessionData | undefined {
  return sessionStore.get(sessionId);
}

/**
 * Update session data
 */
export function updateSession(sessionId: string, updates: Partial<SessionData>): boolean {
  const session = sessionStore.get(sessionId);
  if (!session) {
    return false;
  }
  sessionStore.set(sessionId, { ...session, ...updates });
  return true;
}

/**
 * Delete session
 */
export function deleteSession(sessionId: string): boolean {
  return sessionStore.delete(sessionId);
}

/**
 * Clean up expired sessions
 */
function cleanupExpiredSessions(): void {
  const now = Date.now();

  // Clean up state sessions
  for (const [key, session] of stateStore.entries()) {
    if (now - session.createdAt > SESSION_CONFIG.STATE_EXPIRY_MS) {
      stateStore.delete(key);
    }
  }

  // Clean up token sessions (based on expiration)
  for (const [key, session] of sessionStore.entries()) {
    if (now > session.expiresAt) {
      sessionStore.delete(key);
    }
  }
}

// Start cleanup interval
setInterval(cleanupExpiredSessions, SESSION_CONFIG.CLEANUP_INTERVAL_MS);

/**
 * Session middleware
 * Attaches session data to context if valid session exists
 */
export const sessionMiddleware: MiddlewareHandler = async (c, next) => {
  const sessionId = getCookie(c, COOKIE_NAMES.SESSION_ID);

  if (sessionId) {
    const session = getSession(sessionId);
    if (session) {
      // Attach session to context for use in handlers
      c.set('session', session);
      c.set('sessionId', sessionId);
    }
  }

  await next();
};

/**
 * Get session from context (set by middleware)
 */
export function getSessionFromContext(c: Context): SessionData | undefined {
  return c.get('session') as SessionData | undefined;
}

/**
 * Get session ID from context
 */
export function getSessionIdFromContext(c: Context): string | undefined {
  return c.get('sessionId') as string | undefined;
}

/**
 * Create session and set cookies
 */
export function createSession(
  c: Context,
  accessToken: string,
  expiresIn: number,
  refreshToken?: string
): string {
  const sessionId = generateSessionId();
  const expiresAt = Date.now() + expiresIn * 1000;

  // Store session data
  storeSession({
    id: sessionId,
    accessToken,
    refreshToken,
    expiresAt,
    createdAt: Date.now(),
  });

  // Set session cookie
  setSecureCookie(c, COOKIE_NAMES.SESSION_ID, sessionId, expiresIn);

  return sessionId;
}

/**
 * Clear session and cookies
 */
export function clearSession(c: Context): void {
  const sessionId = getCookie(c, COOKIE_NAMES.SESSION_ID);

  if (sessionId) {
    deleteSession(sessionId);
  }

  deleteSecureCookie(c, COOKIE_NAMES.SESSION_ID);
}
