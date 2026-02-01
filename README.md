# OAuth Client Server

OAuth 2.0 Authorization Code + PKCE フローに対応したクライアントサーバ実装。

## 概要

このプロジェクトは、OAuth 2.0 の Authorization Code フローを PKCE（Proof Key for Code Exchange）拡張と共に実装したクライアントサーバです。セキュアな認証フローを提供し、外部の認可サーバと連携してユーザー認証を行います。

### 主な特徴

- **PKCE 対応**: 認可コード横取り攻撃を防止
- **State パラメータ**: CSRF 攻撃を防止
- **HttpOnly Cookie**: トークンを安全に保護
- **自動トークン更新**: リフレッシュトークンによる透過的な更新

## 機能

| 機能 | 説明 |
|------|------|
| ログイン | OAuth 認可フローを開始し、認可サーバへリダイレクト |
| コールバック処理 | 認可コードを受け取り、アクセストークンに交換 |
| トークン更新 | リフレッシュトークンで新しいアクセストークンを取得 |
| ユーザー情報取得 | 認可サーバの userinfo エンドポイントからユーザー情報を取得 |
| 認証状態確認 | 現在のセッション状態とトークン有効期限を確認 |
| ログアウト | セッションを破棄し、Cookie を削除 |

## 技術スタック

- **Runtime**: Node.js 18+
- **Framework**: [Hono](https://hono.dev/) - 軽量・高速な Web フレームワーク
- **Language**: TypeScript
- **Session**: HttpOnly Cookie + インメモリストア

## プロジェクト構造

```
src/
├── index.ts              # アプリケーションエントリポイント
├── config/
│   └── index.ts          # 環境変数と設定管理
├── middleware/
│   ├── session.ts        # セッション管理ミドルウェア
│   └── errorHandler.ts   # グローバルエラーハンドラ
├── routes/
│   ├── auth.ts           # OAuth 認証エンドポイント
│   └── static.ts         # 静的ファイル配信
├── services/
│   └── oauth.ts          # OAuth サービス層
├── utils/
│   ├── pkce.ts           # PKCE ユーティリティ
│   └── token.ts          # トークン検証ユーティリティ
└── types/
    └── index.ts          # 型定義
```

## セットアップ

### 1. 依存関係のインストール

```bash
npm install
```

### 2. 環境変数の設定

```bash
cp .env.example .env
```

`.env` ファイルを編集し、認可サーバの情報を設定してください。

### 3. 開発サーバの起動

```bash
npm run dev
```

サーバが `http://localhost:3000` で起動します。

### 4. 本番ビルド

```bash
npm run build
npm start
```

## 環境変数

| 変数名 | 説明 | デフォルト | 必須 |
|--------|------|------------|------|
| `PORT` | サーバポート | `3000` | - |
| `NODE_ENV` | 環境（development/production） | `development` | - |
| `OAUTH_CLIENT_ID` | OAuth クライアント ID | - | ✅ |
| `OAUTH_CLIENT_SECRET` | OAuth クライアントシークレット | - | ✅ |
| `OAUTH_REDIRECT_URI` | コールバック URL | - | ✅ |
| `OAUTH_SCOPES` | 要求するスコープ（スペース区切り） | `openid profile email` | - |
| `AUTH_SERVER_URL` | 認可サーバのベース URL | - | ✅ |
| `AUTH_AUTHORIZE_ENDPOINT` | 認可エンドポイント | `/authorize` | - |
| `AUTH_TOKEN_ENDPOINT` | トークンエンドポイント | `/token` | - |
| `AUTH_USERINFO_ENDPOINT` | ユーザー情報エンドポイント | `/userinfo` | - |
| `SESSION_SECRET` | セッション署名用シークレット（32文字以上） | - | ✅ |

## 認可サーバとの連携

### クライアント登録

認可サーバにクライアントを登録する際、以下の情報を設定してください：

1. **Client ID / Client Secret**: 認可サーバから発行された認証情報
2. **Redirect URI**: `http://localhost:3000/callback`（本番環境では HTTPS を使用）
3. **Grant Type**: `authorization_code`
4. **PKCE**: 有効化推奨（code_challenge_method: S256）

### スコープの設定

標準的な OpenID Connect スコープ：

| スコープ | 説明 |
|----------|------|
| `openid` | OpenID Connect 必須スコープ |
| `profile` | ユーザープロフィール情報（名前など） |
| `email` | メールアドレス |

### 認可サーバの例

- [Keycloak](https://www.keycloak.org/)
- [Auth0](https://auth0.com/)
- [Okta](https://www.okta.com/)
- [AWS Cognito](https://aws.amazon.com/cognito/)

## エンドポイント

### 認証エンドポイント

| メソッド | パス | 説明 |
|----------|------|------|
| `GET` | `/auth/login` | OAuth フロー開始（認可サーバへリダイレクト） |
| `GET` | `/auth/callback` | 認可コード受信・トークン交換 |
| `POST` | `/auth/refresh` | アクセストークン更新 |
| `POST` | `/auth/logout` | ログアウト |
| `GET` | `/auth/userinfo` | ユーザー情報取得 |
| `GET` | `/auth/status` | 認証状態確認 |

### レスポンス例

#### GET /auth/status（認証済み）

```json
{
  "authenticated": true,
  "expiresAt": "2026-02-01T02:30:00.000Z",
  "expiresIn": 3600,
  "hasRefreshToken": true,
  "shouldRefresh": false
}
```

#### GET /auth/userinfo

```json
{
  "sub": "user123",
  "name": "John Doe",
  "email": "john@example.com",
  "email_verified": true,
  "_token_expires_in": 3500,
  "_should_refresh": false
}
```

#### エラーレスポンス

```json
{
  "error": "invalid_grant",
  "error_description": "Access token has expired. Use POST /auth/refresh to get a new token."
}
```

## セキュリティ

### 実装されているセキュリティ対策

| 対策 | 説明 |
|------|------|
| **PKCE** | 認可コード横取り攻撃（Authorization Code Interception Attack）を防止 |
| **State パラメータ** | CSRF（Cross-Site Request Forgery）攻撃を防止 |
| **HttpOnly Cookie** | JavaScript からのトークンアクセスを防止（XSS 対策） |
| **Secure Cookie** | 本番環境では HTTPS のみで Cookie を送信 |
| **SameSite Cookie** | CSRF 攻撃の追加防御層 |

### 本番環境での推奨事項

1. **HTTPS を使用**: すべての通信を暗号化
2. **SESSION_SECRET を強固に**: 32文字以上のランダムな文字列
3. **環境変数の保護**: シークレットをコードにハードコードしない
4. **セッションストア**: Redis など永続化ストレージを使用

## 開発

### 利用可能なスクリプト

```bash
npm run dev      # 開発サーバ起動（ホットリロード）
npm run build    # TypeScript コンパイル
npm start        # 本番サーバ起動
```

### 依存関係

- `hono` - Web フレームワーク
- `@hono/node-server` - Node.js 用 Hono アダプタ
- `dotenv` - 環境変数読み込み

## ライセンス

MIT
