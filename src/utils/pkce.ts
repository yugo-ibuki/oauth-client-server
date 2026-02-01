import { randomBytes, createHash } from 'crypto';

/**
 * PKCE (Proof Key for Code Exchange) ユーティリティ
 * RFC 7636 に準拠した実装
 */

/**
 * PKCE ペアの型定義
 */
export interface PKCEPair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

/**
 * PKCE で許可される文字セット
 * RFC 7636 Section 4.1: unreserved characters
 * [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
 */
const PKCE_CHARSET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

/**
 * Code Verifier を生成する
 * RFC 7636 Section 4.1: 43〜128文字のランダム文字列
 *
 * @param length - 生成する文字列の長さ（デフォルト: 64）
 * @returns Code Verifier 文字列
 */
export function generateCodeVerifier(length: number = 64): string {
  if (length < 43 || length > 128) {
    throw new Error('Code verifier length must be between 43 and 128 characters');
  }

  const buffer = randomBytes(length);
  let verifier = '';

  for (let i = 0; i < length; i++) {
    verifier += PKCE_CHARSET[buffer[i] % PKCE_CHARSET.length];
  }

  return verifier;
}

/**
 * Base64URL エンコードを行う
 * Base64 から URL セーフな形式に変換
 * + → -, / → _, = を削除
 *
 * @param buffer - エンコードする Buffer
 * @returns Base64URL エンコードされた文字列
 */
function base64UrlEncode(buffer: Buffer): string {
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * Code Challenge を生成する
 * RFC 7636 Section 4.2: SHA256 ハッシュ → Base64URL エンコード
 *
 * @param verifier - Code Verifier 文字列
 * @returns Code Challenge 文字列
 */
export function generateCodeChallenge(verifier: string): string {
  const hash = createHash('sha256').update(verifier, 'ascii').digest();
  return base64UrlEncode(hash);
}

/**
 * State パラメータを生成する
 * CSRF 対策用のランダム文字列
 *
 * @param length - 生成する文字列の長さ（デフォルト: 32）
 * @returns State 文字列
 */
export function generateState(length: number = 32): string {
  const buffer = randomBytes(length);
  return base64UrlEncode(buffer).slice(0, length);
}

/**
 * PKCE ペアを生成する
 * Code Verifier と Code Challenge のペアを一度に生成
 *
 * @param verifierLength - Code Verifier の長さ（デフォルト: 64）
 * @returns PKCEPair オブジェクト
 */
export function generatePKCEPair(verifierLength: number = 64): PKCEPair {
  const codeVerifier = generateCodeVerifier(verifierLength);
  const codeChallenge = generateCodeChallenge(codeVerifier);

  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}
