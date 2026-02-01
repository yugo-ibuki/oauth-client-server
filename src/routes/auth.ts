import { Hono } from 'hono';
import type { Context } from 'hono';
import { generatePKCEPair, generateState, PKCEPair } from '../utils/pkce.js';
import {
  validateToken,
  shouldRefreshToken,
  createOAuthError,
  logError,
  OAuthErrorResponse,
} from '../utils/token.js';
import {
  buildAuthorizationUrl,
  exchangeCodeForTokens,
  refreshAccessToken,
  getUserInfo,
  TokenResponse,
  UserInfo,
} from '../services/oauth.js';
import {
  sessionMiddleware,
  storeStateSession,
  consumeStateSession,
  createSession,
  clearSession,
  getSessionFromContext,
  updateSession,
} from '../middleware/session.js';

const auth = new Hono();

// Apply session middleware to all routes
auth.use('*', sessionMiddleware);

/**
 * Helper: Send standardized OAuth error response
 */
function sendError(c: Context, error: OAuthErrorResponse) {
  return c.json(
    {
      error: error.error,
      error_description: error.error_description,
      ...(error.error_uri && { error_uri: error.error_uri }),
    },
    error.statusCode as 400 | 401 | 403 | 500 | 503
  );
}

/**
 * GET /auth/login
 * Initiates the OAuth authorization flow
 * - Generates PKCE code_verifier and code_challenge
 * - Generates state parameter for CSRF protection
 * - Stores session data
 * - Redirects to authorization server
 */
auth.get('/login', async (c: Context) => {
  try {
    // Generate PKCE pair and state
    const pkce: PKCEPair = generatePKCEPair();
    const state = generateState();

    // Store state session (temporary, for callback validation)
    storeStateSession(state, pkce.codeVerifier);

    // Build authorization URL and redirect
    const authUrl = buildAuthorizationUrl(state, pkce);
    return c.redirect(authUrl);
  } catch (err) {
    logError('Login initialization failed', err);
    return sendError(
      c,
      createOAuthError('server_error', 'Failed to initialize login flow')
    );
  }
});

/**
 * GET /auth/callback
 * Handles the OAuth callback from authorization server
 * - Validates state parameter
 * - Exchanges authorization code for tokens
 * - Stores tokens in secure session
 * - Redirects to original URL or home
 */
auth.get('/callback', async (c: Context) => {
  const code = c.req.query('code');
  const state = c.req.query('state');
  const error = c.req.query('error');
  const errorDescription = c.req.query('error_description');

  // Handle authorization errors from auth server
  if (error) {
    logError('Authorization server returned error', { error, errorDescription });
    return sendError(
      c,
      createOAuthError(error, errorDescription || 'Authorization failed', 400)
    );
  }

  // Validate required parameters
  if (!code || !state) {
    return sendError(
      c,
      createOAuthError('invalid_request', 'Missing code or state parameter')
    );
  }

  // Validate state and retrieve session (one-time use)
  const stateSession = consumeStateSession(state);
  if (!stateSession) {
    return sendError(
      c,
      createOAuthError(
        'invalid_request',
        'Invalid or expired state parameter. Please try logging in again.'
      )
    );
  }

  try {
    // Exchange code for tokens
    const tokens: TokenResponse = await exchangeCodeForTokens(code, stateSession.codeVerifier);

    // Create secure session with tokens
    createSession(c, tokens.access_token, tokens.expires_in, tokens.refresh_token);

    // Redirect to home or dashboard
    return c.redirect('/');
  } catch (err) {
    logError('Token exchange failed', err);
    const message = err instanceof Error ? err.message : 'Unknown error during token exchange';

    // Determine appropriate error code based on error message
    if (message.includes('invalid_grant')) {
      return sendError(
        c,
        createOAuthError('invalid_grant', 'Authorization code is invalid or expired')
      );
    }
    if (message.includes('invalid_client')) {
      return sendError(
        c,
        createOAuthError('invalid_client', 'Client authentication failed')
      );
    }

    return sendError(
      c,
      createOAuthError('server_error', message)
    );
  }
});

/**
 * POST /auth/refresh
 * Refreshes the access token using refresh token
 * - Validates existing refresh token
 * - Requests new tokens from authorization server
 * - Updates session with new tokens
 */
auth.post('/refresh', async (c: Context) => {
  const session = getSessionFromContext(c);

  if (!session) {
    return sendError(
      c,
      createOAuthError('unauthorized_client', 'No session found', 401)
    );
  }

  if (!session.refreshToken) {
    return sendError(
      c,
      createOAuthError('invalid_grant', 'No refresh token available', 400)
    );
  }

  try {
    const tokens: TokenResponse = await refreshAccessToken(session.refreshToken);

    // Update session with new tokens
    const expiresAt = Date.now() + tokens.expires_in * 1000;
    updateSession(session.id, {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token || session.refreshToken,
      expiresAt,
    });

    return c.json({
      message: 'Token refreshed successfully',
      expires_in: tokens.expires_in,
    });
  } catch (err) {
    logError('Token refresh failed', err);
    const message = err instanceof Error ? err.message : 'Unknown error';

    // Check for specific refresh token errors
    if (message.includes('invalid_grant')) {
      // Clear invalid session
      clearSession(c);
      return sendError(
        c,
        createOAuthError(
          'invalid_grant',
          'Refresh token is invalid or expired. Please log in again.'
        )
      );
    }

    return sendError(
      c,
      createOAuthError('server_error', 'Failed to refresh token')
    );
  }
});

/**
 * POST /auth/logout
 * Logs out the user
 * - Clears session data
 * - Removes secure cookies
 */
auth.post('/logout', async (c: Context) => {
  try {
    clearSession(c);
    return c.json({ message: 'Logged out successfully' });
  } catch (err) {
    logError('Logout failed', err);
    // Still clear session even on error
    clearSession(c);
    return c.json({ message: 'Logged out' });
  }
});

/**
 * GET /auth/userinfo
 * Gets the current user's information
 * - Validates access token
 * - Returns cached user info or fetches from authorization server
 */
auth.get('/userinfo', async (c: Context) => {
  const session = getSessionFromContext(c);

  if (!session) {
    return sendError(
      c,
      createOAuthError('unauthorized_client', 'No session found', 401)
    );
  }

  // Validate token using our utility
  const tokenValidation = validateToken(session.accessToken);

  if (!tokenValidation.valid) {
    if (tokenValidation.expired) {
      // Guide user to refresh if possible
      if (session.refreshToken) {
        return sendError(
          c,
          createOAuthError(
            'invalid_grant',
            'Access token has expired. Use POST /auth/refresh to get a new token.',
            401
          )
        );
      }
      return sendError(
        c,
        createOAuthError('access_denied', 'Access token has expired. Please log in again.', 401)
      );
    }
    return sendError(
      c,
      createOAuthError('invalid_request', tokenValidation.error || 'Invalid token')
    );
  }

  // Return cached userinfo if available
  if (session.userInfo) {
    return c.json({
      ...session.userInfo,
      _token_expires_in: tokenValidation.expiresIn,
      _should_refresh: shouldRefreshToken(session.accessToken),
    });
  }

  try {
    const userInfo: UserInfo = await getUserInfo(session.accessToken);

    // Cache userinfo in session
    updateSession(session.id, { userInfo });

    return c.json({
      ...userInfo,
      _token_expires_in: tokenValidation.expiresIn,
      _should_refresh: shouldRefreshToken(session.accessToken),
    });
  } catch (err) {
    logError('Failed to fetch userinfo', err);
    const message = err instanceof Error ? err.message : 'Unknown error';

    // Check for token-related errors
    if (message.includes('401') || message.includes('unauthorized')) {
      return sendError(
        c,
        createOAuthError('access_denied', 'Access token is invalid or revoked', 401)
      );
    }

    return sendError(
      c,
      createOAuthError('server_error', 'Failed to fetch user information')
    );
  }
});

/**
 * GET /auth/status
 * Check authentication status with detailed token info
 */
auth.get('/status', async (c: Context) => {
  const session = getSessionFromContext(c);

  if (!session) {
    return c.json({
      authenticated: false,
      reason: 'no_session',
    });
  }

  // Validate token using our utility
  const tokenValidation = validateToken(session.accessToken);

  if (!tokenValidation.valid) {
    return c.json({
      authenticated: false,
      reason: tokenValidation.expired ? 'token_expired' : 'token_invalid',
      hasRefreshToken: !!session.refreshToken,
      canRefresh: !!session.refreshToken,
    });
  }

  return c.json({
    authenticated: true,
    expiresAt: tokenValidation.expiresAt?.toISOString(),
    expiresIn: tokenValidation.expiresIn,
    hasRefreshToken: !!session.refreshToken,
    shouldRefresh: shouldRefreshToken(session.accessToken),
  });
});

export default auth;
