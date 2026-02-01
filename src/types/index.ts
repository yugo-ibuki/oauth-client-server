/**
 * OAuth 2.0 Token Response
 * RFC 6749 Section 5.1
 */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  scope?: string;
  id_token?: string;
}

/**
 * OpenID Connect UserInfo Response
 * OpenID Connect Core 1.0 Section 5.1
 */
export interface UserInfo {
  sub: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  email?: string;
  email_verified?: boolean;
  picture?: string;
  locale?: string;
  updated_at?: number;
}

/**
 * OAuth 2.0 Error Response
 * RFC 6749 Section 5.2
 */
export interface OAuthError {
  error: OAuthErrorCode;
  error_description?: string;
  error_uri?: string;
}

/**
 * OAuth 2.0 Error Codes
 * RFC 6749 Section 5.2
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
 * Session data stored for OAuth flow
 */
export interface SessionData {
  /** PKCE code_verifier */
  codeVerifier: string;
  /** State parameter for CSRF protection */
  state: string;
  /** Original URL to redirect after login */
  returnTo?: string;
  /** Access token after successful auth */
  accessToken?: string;
  /** Refresh token for token renewal */
  refreshToken?: string;
  /** Token expiration timestamp */
  expiresAt?: number;
  /** ID token (if OpenID Connect) */
  idToken?: string;
  /** User information */
  userInfo?: UserInfo;
}

/**
 * Authorization request parameters
 */
export interface AuthorizationRequest {
  response_type: 'code';
  client_id: string;
  redirect_uri: string;
  scope: string;
  state: string;
  code_challenge: string;
  code_challenge_method: 'S256';
}

/**
 * Token request parameters
 */
export interface TokenRequest {
  grant_type: 'authorization_code' | 'refresh_token';
  client_id: string;
  client_secret: string;
  code?: string;
  redirect_uri?: string;
  code_verifier?: string;
  refresh_token?: string;
}
