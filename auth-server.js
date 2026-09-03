// =========================================
//  auth-server.js
//  GameSync — Discord OAuth2 인증 서버
//
//  역할:
//   1. GET /auth/discord         → Discord OAuth2 인증 페이지로 리다이렉트
//   2. GET /auth/discord/callback → code 수신 → Discord access_token 교환
//                                   → Discord 유저 정보 조회
//                                   → Firebase Custom Token 발급
//                                   → 클라이언트(index.html)로 토큰 전달
//
//  실행: node auth-server.js
//  사전 조건:
//   - .env 파일에 DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, REDIRECT_URI,
//     FIREBASE_SERVICE_ACCOUNT_PATH, FIREBASE_DATABASE_ID 설정
//   - serviceAccountKey.json 이 discord-bot/ 또는 루트에 존재
// =========================================

import 'dotenv/config';
import express from 'express';
import { createServer } from 'http';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import admin from 'firebase-admin';

const __filename = fileURLToPath(import.meta.url);
const __dirname  = dirname(__filename);

// ── Firebase Admin 초기화 ────────────────
// 방법 1: FIREBASE_SERVICE_ACCOUNT_BASE64 환경변수 (Render.com 배포용)
// 방법 2: 로컬 파일 경로 (로컬 개발용)
let serviceAccount;

if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
  // Render.com 등 외부 서버: 환경변수에 Base64 인코딩된 JSON
  try {
    const decoded = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, 'base64').toString('utf8');
    serviceAccount = JSON.parse(decoded);
    console.log('[Auth Server] ✅ Firebase 서비스 계정: 환경변수(Base64)에서 로드');
  } catch (e) {
    console.error('[Auth Server] ❌ FIREBASE_SERVICE_ACCOUNT_BASE64 파싱 실패:', e.message);
    process.exit(1);
  }
} else {
  // 로컬 개발 및 파일 기반 로드: 우선순위별 경로 탐색
  const candidatePaths = [
    process.env.FIREBASE_SERVICE_ACCOUNT_PATH,
    '/etc/secrets/serviceAccountKey.json',
    './serviceAccountKey.json',
    './discord-bot/serviceAccountKey.json'
  ].filter(Boolean);

  let loaded = false;
  for (const p of candidatePaths) {
    try {
      const resolvedPath = p.startsWith('.') ? join(process.cwd(), p) : p;
      serviceAccount = JSON.parse(readFileSync(resolvedPath, 'utf8'));
      console.log(`[Auth Server] ✅ Firebase 서비스 계정: 파일에서 로드 (${p})`);
      loaded = true;
      break;
    } catch {
      // 다음 후보 경로 시도
    }
  }

  if (!loaded) {
    console.error('[Auth Server] ❌ serviceAccountKey.json 을 찾을 수 없습니다.');
    console.error('  → FIREBASE_SERVICE_ACCOUNT_BASE64 환경변수를 설정하거나 파일 위치를 확인하세요.');
    process.exit(1);
  }
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    databaseURL: `https://${serviceAccount.project_id}.firebaseio.com`,
  });
}

// ── 환경 변수 ─────────────────────────────
const {
  DISCORD_CLIENT_ID,
  DISCORD_CLIENT_SECRET,
  REDIRECT_URI,
  WEB_APP_URL = 'http://localhost:8000',
} = process.env;

// Render.com은 PORT 환경변수를 자동 주입함 (3001은 로컈 기본값)
const AUTH_SERVER_PORT = process.env.PORT || process.env.AUTH_SERVER_PORT || '3001';


const MISSING = ['DISCORD_CLIENT_ID', 'DISCORD_CLIENT_SECRET', 'REDIRECT_URI']
  .filter(k => !process.env[k]);

if (MISSING.length > 0) {
  console.error('[Auth Server] ❌ 다음 환경 변수가 .env 에 없습니다:', MISSING.join(', '));
  process.exit(1);
}

const DISCORD_API = 'https://discord.com/api/v10';
const SCOPES      = 'identify email';

// ── Express 앱 ───────────────────────────
const app = express();
app.use(express.json());

// CORS — 로컬 개발 전용 (python http.server 와 포트가 다름)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  next();
});

// ──────────────────────────────────────────
//  GET /auth/discord
//  → Discord OAuth2 인증 페이지로 리다이렉트
// ──────────────────────────────────────────
app.get('/auth/discord', (req, res) => {
  const params = new URLSearchParams({
    client_id:     DISCORD_CLIENT_ID,
    redirect_uri:  REDIRECT_URI,
    response_type: 'code',
    scope:         SCOPES,
    prompt:        'none', // 이미 인증된 경우 바로 통과
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

// ──────────────────────────────────────────
//  GET /auth/discord/callback
//  → Discord가 code 를 이 URL로 보냄
// ──────────────────────────────────────────
app.get('/auth/discord/callback', async (req, res) => {
  const { code, error } = req.query;

  if (error) {
    console.error('[Auth Server] Discord OAuth error:', error);
    return res.redirect(`${WEB_APP_URL}/index.html?error=${encodeURIComponent(error)}`);
  }

  if (!code) {
    return res.redirect(`${WEB_APP_URL}/index.html?error=no_code`);
  }

  try {
    // 1. code → access_token 교환
    const tokenRes = await fetch(`${DISCORD_API}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id:     DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type:    'authorization_code',
        code,
        redirect_uri:  REDIRECT_URI,
      }),
    });

    if (!tokenRes.ok) {
      const errText = await tokenRes.text();
      throw new Error(`Token exchange failed: ${tokenRes.status} ${errText}`);
    }

    const tokenData = await tokenRes.json();
    const { access_token } = tokenData;

    // 2. Discord 유저 정보 조회
    const userRes = await fetch(`${DISCORD_API}/users/@me`, {
      headers: { Authorization: `Bearer ${access_token}` },
    });

    if (!userRes.ok) throw new Error(`Discord user fetch failed: ${userRes.status}`);
    const discordUser = await userRes.json();

    // 3. Discord 아바타 URL 구성
    const avatarUrl = discordUser.avatar
      ? `https://cdn.discordapp.com/avatars/${discordUser.id}/${discordUser.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/${(parseInt(discordUser.discriminator || '0') % 5)}.png`;

    // 4. Firebase Custom Token 발급
    //    uid = discord_{discordUser.id} 형식으로 고유성 보장
    const firebaseUid = `discord_${discordUser.id}`;

    const customToken = await admin.auth().createCustomToken(firebaseUid, {
      discordId:       discordUser.id,
      discordUsername: discordUser.username,
      discordAvatar:   avatarUrl,
      email:           discordUser.email || null,
    });

    console.log(`[Auth Server] ✅ Discord 로그인 성공: ${discordUser.username} (uid: ${firebaseUid})`);

    // 5. 클라이언트로 토큰 전달 (auth-callback.html 경유)
    const redirectUrl = new URL(`${WEB_APP_URL}/auth-callback.html`);
    redirectUrl.searchParams.set('token',    customToken);
    redirectUrl.searchParams.set('uid',      firebaseUid);
    redirectUrl.searchParams.set('username', discordUser.username);
    redirectUrl.searchParams.set('avatar',   avatarUrl);
    redirectUrl.searchParams.set('email',    discordUser.email || '');

    res.redirect(redirectUrl.toString());

  } catch (err) {
    console.error('[Auth Server] ❌ OAuth 처리 오류:', err.message);
    res.redirect(`${WEB_APP_URL}/index.html?error=${encodeURIComponent(err.message)}`);
  }
});

// ── 서버 시작 ────────────────────────────
const PORT = parseInt(AUTH_SERVER_PORT, 10);
createServer(app).listen(PORT, () => {
  console.log('==================================================');
  console.log(' 🔐 GameSync Discord OAuth 인증 서버 시작');
  console.log('==================================================');
  console.log(` ✅ 포트: ${PORT}`);
  console.log(` ✅ Discord Client ID: ${DISCORD_CLIENT_ID}`);
  console.log(` ✅ Redirect URI: ${REDIRECT_URI}`);
  console.log(` ✅ Web App URL: ${WEB_APP_URL}`);
  console.log(` → Discord 로그인: ${WEB_APP_URL === 'http://localhost:8000' ? `http://localhost:${PORT}` : REDIRECT_URI.replace('/auth/discord/callback', '')}/auth/discord`);
  console.log('==================================================');
});

