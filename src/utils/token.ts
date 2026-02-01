/**
 * Token Utilities
 * JWT parsing and validation helpers (without cryptographic verification)
 */

/**
 * Standard JWT Claims
 */
export interface JWTClaims {
  iss?: string; // Issuer
  sub?: string; // Subject (user ID)
  aud?: string | string[]; // Audience
  exp?: number; // Expiration time (Unix timestamp)
  nbf?: number; // Not before (Unix timestamp)
  iat?: number; // Issued at (Unix timestamp)
  jti?: string; // JWT ID
  [key: string]: unknown; // Additional claims
}

/**
 * Parsed JWT structure
 */
export interface ParsedJWT {
  header: {
    alg: string;
    typ?: string;
    kid?: string;
    [key: string]: unknown;
  };
  payload: JWTClaims;
  signature: string;
}

/**
 * Token validation result
 */
export interface TokenValidationResult {
  valid: boolean;
  expired: boolean;
  expiresAt?: Date;
  expiresIn?: number; // seconds until expiration
  claims?: JWTClaims;
  error?: string;
}

/**
 * OAuth Error codes as per RFC 6749
 */
export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'invalid_scope'
  | 'access_denied'
  | 'server_error'
  | 'temporarily_unavailable';

/**
 * Standardized OAuth Error
 */
export interface OAuthError {
  error: OAuthErrorCode | string;
  error_description?: string;
  error_uri?: string;
}

/**
 * OAuth Error with HTTP status
 */
export interface OAuthErrorResponse extends OAuthError {
  statusCode: number;
}

/**
 * Base64URL decode
 * Handles URL-safe Base64 encoding used in JWTs
 */
function base64UrlDecode(str: string): string {
  // Replace URL-safe characters
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');

  // Add padding if necessary
  const padding = base64.length % 4;
  if (padding) {
    base64 += '='.repeat(4 - padding);
  }

  // Decode
  return Buffer.from(base64, 'base64').toString('utf-8');
}

/**
 * Parse JWT without verification
 * NOTE: This only decodes the JWT, it does NOT verify the signature.
 * Signature verification should be done by the authorization server.
 *
 * @param token - JWT token string
 * @returns Parsed JWT or null if invalid format
 */
export function parseJWT(token: string): ParsedJWT | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return null;
    }

    const [headerB64, payloadB64, signature] = parts;

    const header = JSON.parse(base64UrlDecode(headerB64));
    const payload = JSON.parse(base64UrlDecode(payloadB64));

    return {
      header,
      payload,
      signature,
    };
  } catch {
    return null;
  }
}

/**
 * Extract claims from a JWT token
 *
 * @param token - JWT token string
 * @returns JWT claims or null if invalid
 */
export function extractClaims(token: string): JWTClaims | null {
  const parsed = parseJWT(token);
  return parsed?.payload ?? null;
}

/**
 * Check if a token is expired
 *
 * @param token - JWT token string
 * @param clockSkewSeconds - Allowed clock skew in seconds (default: 60)
 * @returns true if expired, false if valid, null if no exp claim
 */
export function isTokenExpired(token: string, clockSkewSeconds: number = 60): boolean | null {
  const claims = extractClaims(token);
  if (!claims?.exp) {
    return null; // No expiration claim
  }

  const now = Math.floor(Date.now() / 1000);
  return now > claims.exp + clockSkewSeconds;
}

/**
 * Get token expiration time
 *
 * @param token - JWT token string
 * @returns Expiration Date or null if no exp claim
 */
export function getTokenExpiration(token: string): Date | null {
  const claims = extractClaims(token);
  if (!claims?.exp) {
    return null;
  }

  return new Date(claims.exp * 1000);
}

/**
 * Get seconds until token expiration
 *
 * @param token - JWT token string
 * @returns Seconds until expiration (negative if expired), or null if no exp claim
 */
export function getSecondsUntilExpiration(token: string): number | null {
  const claims = extractClaims(token);
  if (!claims?.exp) {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  return claims.exp - now;
}

/**
 * Validate token and return detailed result
 *
 * @param token - JWT token string
 * @param clockSkewSeconds - Allowed clock skew in seconds (default: 60)
 * @returns Validation result with details
 */
export function validateToken(token: string, clockSkewSeconds: number = 60): TokenValidationResult {
  if (!token) {
    return {
      valid: false,
      expired: false,
      error: 'Token is empty or undefined',
    };
  }

  const claims = extractClaims(token);
  if (!claims) {
    return {
      valid: false,
      expired: false,
      error: 'Invalid token format',
    };
  }

  const now = Math.floor(Date.now() / 1000);

  // Check expiration
  if (claims.exp) {
    const isExpired = now > claims.exp + clockSkewSeconds;
    if (isExpired) {
      return {
        valid: false,
        expired: true,
        expiresAt: new Date(claims.exp * 1000),
        expiresIn: claims.exp - now,
        claims,
        error: 'Token has expired',
      };
    }
  }

  // Check not-before
  if (claims.nbf && now < claims.nbf - clockSkewSeconds) {
    return {
      valid: false,
      expired: false,
      claims,
      error: 'Token is not yet valid',
    };
  }

  return {
    valid: true,
    expired: false,
    expiresAt: claims.exp ? new Date(claims.exp * 1000) : undefined,
    expiresIn: claims.exp ? claims.exp - now : undefined,
    claims,
  };
}

/**
 * Check if token should be refreshed
 * Returns true if token will expire within the threshold
 *
 * @param token - JWT token string
 * @param thresholdSeconds - Refresh threshold in seconds (default: 300 = 5 minutes)
 * @returns true if should refresh, false otherwise
 */
export function shouldRefreshToken(token: string, thresholdSeconds: number = 300): boolean {
  const secondsUntilExpiration = getSecondsUntilExpiration(token);

  if (secondsUntilExpiration === null) {
    return false; // No expiration, don't refresh
  }

  return secondsUntilExpiration <= thresholdSeconds;
}

/**
 * Check if user is authenticated based on token state
 *
 * @param token - JWT token string or undefined
 * @param clockSkewSeconds - Allowed clock skew in seconds (default: 60)
 * @returns true if authenticated with valid token
 */
export function isAuthenticated(token: string | undefined, clockSkewSeconds: number = 60): boolean {
  if (!token) {
    return false;
  }

  const result = validateToken(token, clockSkewSeconds);
  return result.valid && !result.expired;
}

/**
 * Create standardized OAuth error response
 *
 * @param code - OAuth error code
 * @param description - Human-readable error description
 * @param statusCode - HTTP status code (default based on error type)
 * @param errorUri - Optional URI for more information
 * @returns Standardized error response
 */
export function createOAuthError(
  code: OAuthErrorCode | string,
  description?: string,
  statusCode?: number,
  errorUri?: string
): OAuthErrorResponse {
  // Default status codes based on error type
  const defaultStatusCodes: Record<string, number> = {
    invalid_request: 400,
    invalid_client: 401,
    invalid_grant: 400,
    unauthorized_client: 401,
    unsupported_grant_type: 400,
    invalid_scope: 400,
    access_denied: 403,
    server_error: 500,
    temporarily_unavailable: 503,
  };

  return {
    error: code,
    error_description: description,
    error_uri: errorUri,
    statusCode: statusCode ?? defaultStatusCodes[code] ?? 400,
  };
}

/**
 * Log error in development mode only
 *
 * @param context - Error context description
 * @param error - Error object or message
 */
export function logError(context: string, error: unknown): void {
  if (process.env.NODE_ENV !== 'production') {
    console.error(`[OAuth Error] ${context}:`, error);
  }
}
