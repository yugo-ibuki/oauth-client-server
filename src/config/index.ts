import dotenv from 'dotenv';
import path from 'path';

// Load .env file from project root
dotenv.config({ path: path.resolve(__dirname, '../../.env') });

/**
 * Application configuration interface
 */
export interface Config {
  server: {
    port: number;
    nodeEnv: string;
  };
  oauth: {
    clientId: string;
    clientSecret: string;
    redirectUri: string;
    scopes: string[];
  };
  authServer: {
    baseUrl: string;
    authorizeEndpoint: string;
    tokenEndpoint: string;
    userinfoEndpoint: string;
  };
  session: {
    secret: string;
  };
}

/**
 * Get environment variable with optional default value
 */
function getEnv(key: string, defaultValue?: string): string {
  const value = process.env[key];
  if (value !== undefined) {
    return value;
  }
  if (defaultValue !== undefined) {
    return defaultValue;
  }
  throw new Error(`Missing required environment variable: ${key}`);
}

/**
 * Get environment variable as number
 */
function getEnvNumber(key: string, defaultValue?: number): number {
  const value = process.env[key];
  if (value !== undefined) {
    const parsed = parseInt(value, 10);
    if (isNaN(parsed)) {
      throw new Error(`Environment variable ${key} must be a number, got: ${value}`);
    }
    return parsed;
  }
  if (defaultValue !== undefined) {
    return defaultValue;
  }
  throw new Error(`Missing required environment variable: ${key}`);
}

/**
 * Build configuration object from environment variables
 */
function buildConfig(): Config {
  return {
    server: {
      port: getEnvNumber('PORT', 3000),
      nodeEnv: getEnv('NODE_ENV', 'development'),
    },
    oauth: {
      clientId: getEnv('OAUTH_CLIENT_ID'),
      clientSecret: getEnv('OAUTH_CLIENT_SECRET'),
      redirectUri: getEnv('OAUTH_REDIRECT_URI'),
      scopes: getEnv('OAUTH_SCOPES', 'openid profile email').split(' '),
    },
    authServer: {
      baseUrl: getEnv('AUTH_SERVER_URL'),
      authorizeEndpoint: getEnv('AUTH_AUTHORIZE_ENDPOINT', '/authorize'),
      tokenEndpoint: getEnv('AUTH_TOKEN_ENDPOINT', '/token'),
      userinfoEndpoint: getEnv('AUTH_USERINFO_ENDPOINT', '/userinfo'),
    },
    session: {
      secret: getEnv('SESSION_SECRET'),
    },
  };
}

/**
 * Validate configuration and throw if invalid
 */
export function validateConfig(config: Config): void {
  const errors: string[] = [];

  // Validate OAuth settings
  if (!config.oauth.clientId) {
    errors.push('OAUTH_CLIENT_ID is required');
  }
  if (!config.oauth.clientSecret) {
    errors.push('OAUTH_CLIENT_SECRET is required');
  }
  if (!config.oauth.redirectUri) {
    errors.push('OAUTH_REDIRECT_URI is required');
  }
  if (!config.oauth.scopes || config.oauth.scopes.length === 0) {
    errors.push('OAUTH_SCOPES is required');
  }

  // Validate auth server settings
  if (!config.authServer.baseUrl) {
    errors.push('AUTH_SERVER_URL is required');
  }

  // Validate session settings
  if (!config.session.secret) {
    errors.push('SESSION_SECRET is required');
  }
  if (config.session.secret && config.session.secret.length < 32) {
    errors.push('SESSION_SECRET must be at least 32 characters');
  }

  // Throw if any errors
  if (errors.length > 0) {
    throw new Error(`Configuration validation failed:\n${errors.map(e => `  - ${e}`).join('\n')}`);
  }
}

// Build and validate configuration on module load
const config = buildConfig();
validateConfig(config);

export default config;
