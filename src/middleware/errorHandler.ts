import type { Context, MiddlewareHandler } from 'hono';
import type { OAuthError, OAuthErrorCode } from '../types/index.js';

/**
 * Custom error class for OAuth-related errors
 */
export class OAuthException extends Error {
  public readonly code: OAuthErrorCode;
  public readonly statusCode: number;
  public readonly errorUri?: string;

  constructor(
    code: OAuthErrorCode,
    message: string,
    statusCode: number = 400,
    errorUri?: string
  ) {
    super(message);
    this.name = 'OAuthException';
    this.code = code;
    this.statusCode = statusCode;
    this.errorUri = errorUri;
  }

  toJSON(): OAuthError {
    return {
      error: this.code,
      error_description: this.message,
      error_uri: this.errorUri,
    };
  }
}

/**
 * Application error class for non-OAuth errors
 */
export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode: number = 500, code: string = 'internal_error') {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

/**
 * Global error handler middleware
 */
export const errorHandler: MiddlewareHandler = async (c, next) => {
  try {
    await next();
  } catch (error) {
    return handleError(c, error);
  }
};

/**
 * Handle error and return appropriate response
 */
function handleError(c: Context, error: unknown) {
  // OAuth errors
  if (error instanceof OAuthException) {
    return c.json(error.toJSON(), error.statusCode as 400 | 401 | 403 | 500);
  }

  // Application errors
  if (error instanceof AppError) {
    return c.json(
      {
        error: error.code,
        error_description: error.message,
      },
      error.statusCode as 400 | 401 | 403 | 404 | 500
    );
  }

  // Standard errors
  if (error instanceof Error) {
    console.error('Unhandled error:', error);

    // Don't expose internal errors in production
    const isProduction = process.env.NODE_ENV === 'production';
    return c.json(
      {
        error: 'server_error',
        error_description: isProduction
          ? 'An unexpected error occurred'
          : error.message,
      },
      500
    );
  }

  // Unknown errors
  console.error('Unknown error:', error);
  return c.json(
    {
      error: 'server_error',
      error_description: 'An unexpected error occurred',
    },
    500
  );
}

/**
 * Not found handler
 */
export const notFoundHandler = (c: Context) => {
  return c.json(
    {
      error: 'not_found',
      error_description: `Route ${c.req.method} ${c.req.path} not found`,
    },
    404
  );
};
