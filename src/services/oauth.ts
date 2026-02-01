import config from '../config';
import { PKCEPair } from '../utils/pkce';

/**
 * OAuth 2.0 Authorization Code + PKCE Flow Service
 */

/**
 * Token Response from authorization server
 */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  scope?: string;
  id_token?: string;
}

/**
 * User Info from userinfo endpoint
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
 * OAuth Error Response
 */
export interface OAuthError {
  error: string;
  error_description?: string;
  error_uri?: string;
}

/**
 * Build authorization URL with PKCE parameters
 *
 * @param state - CSRF protection state parameter
 * @param pkce - PKCE pair containing code_challenge
 * @returns Full authorization URL
 */
export function buildAuthorizationUrl(state: string, pkce: PKCEPair): string {
  const baseUrl = config.authServer.baseUrl + config.authServer.authorizeEndpoint;
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: config.oauth.clientId,
    redirect_uri: config.oauth.redirectUri,
    scope: config.oauth.scopes.join(' '),
    state: state,
    code_challenge: pkce.codeChallenge,
    code_challenge_method: pkce.codeChallengeMethod,
  });

  return `${baseUrl}?${params.toString()}`;
}

/**
 * Exchange authorization code for tokens
 *
 * @param code - Authorization code from callback
 * @param codeVerifier - PKCE code verifier
 * @returns Token response
 * @throws Error if token exchange fails
 */
export async function exchangeCodeForTokens(
  code: string,
  codeVerifier: string
): Promise<TokenResponse> {
  const tokenUrl = config.authServer.baseUrl + config.authServer.tokenEndpoint;

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: code,
    redirect_uri: config.oauth.redirectUri,
    client_id: config.oauth.clientId,
    client_secret: config.oauth.clientSecret,
    code_verifier: codeVerifier,
  });

  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: body.toString(),
  });

  const data = await response.json();

  if (!response.ok) {
    const error = data as OAuthError;
    throw new Error(
      `Token exchange failed: ${error.error} - ${error.error_description || 'No description'}`
    );
  }

  return data as TokenResponse;
}

/**
 * Refresh access token using refresh token
 *
 * @param refreshToken - Refresh token from previous token response
 * @returns New token response
 * @throws Error if refresh fails
 */
export async function refreshAccessToken(refreshToken: string): Promise<TokenResponse> {
  const tokenUrl = config.authServer.baseUrl + config.authServer.tokenEndpoint;

  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: config.oauth.clientId,
    client_secret: config.oauth.clientSecret,
  });

  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: body.toString(),
  });

  const data = await response.json();

  if (!response.ok) {
    const error = data as OAuthError;
    throw new Error(
      `Token refresh failed: ${error.error} - ${error.error_description || 'No description'}`
    );
  }

  return data as TokenResponse;
}

/**
 * Get user info from userinfo endpoint
 *
 * @param accessToken - Valid access token
 * @returns User info response
 * @throws Error if request fails
 */
export async function getUserInfo(accessToken: string): Promise<UserInfo> {
  const userinfoUrl = config.authServer.baseUrl + config.authServer.userinfoEndpoint;

  const response = await fetch(userinfoUrl, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  const data = await response.json();

  if (!response.ok) {
    const error = data as OAuthError;
    throw new Error(
      `UserInfo request failed: ${error.error} - ${error.error_description || 'No description'}`
    );
  }

  return data as UserInfo;
}
