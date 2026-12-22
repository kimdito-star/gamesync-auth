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
import { randomUUID } from 'crypto';
import express from 'express';
import { createServer } from 'http';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import admin from 'firebase-admin';
import { getFirestore, FieldValue } from 'firebase-admin/firestore';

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

const firestoreDbId = process.env.FIREBASE_DATABASE_ID || 'gamecal';
const db = getFirestore(admin.app(), firestoreDbId);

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

// ── 임시 토큰 저장소 (URI Too Long 방지) ──────
// Firebase Custom Token은 ~1000자 JWT라 URL 파라미터로 전달 불가
// key(UUID) → { token, meta, expireAt } 형식으로 메모리에 임시 보관 (1회용, 60초 TTL)
const pendingTokens = new Map();

// 만료된 토큰 자동 정리 (5분 간격)
setInterval(() => {
  const now = Date.now();
  for (const [key, val] of pendingTokens) {
    if (val.expireAt < now) pendingTokens.delete(key);
  }
}, 5 * 60 * 1000);

// ── Express 앱 ───────────────────────────
const app = express();
app.use(express.json());

// CORS — Firebase Hosting(gamecal-98c10.web.app) → Render(gamesync-auth.onrender.com) 크로스 오리진 처리
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  // Preflight(OPTIONS) 요청에 즉시 응답
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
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
    // ⚠️ URI Too Long 방지: Firebase Custom Token(~1000자 JWT)을 URL 파라미터로 직접 전달하면
    //    414 에러 발생. 대신 서버 메모리에 임시 저장하고 짧은 key만 URL로 전달.
    const sessionKey = randomUUID(); // 36자 UUID
    pendingTokens.set(sessionKey, {
      token:     customToken,
      uid:       firebaseUid,
      username:  discordUser.username,
      avatar:    avatarUrl,
      email:     discordUser.email || '',
      expireAt:  Date.now() + 60_000, // 60초 TTL (1회 사용 후 삭제됨)
    });

    const redirectUrl = new URL(`${WEB_APP_URL}/auth-callback.html`);
    redirectUrl.searchParams.set('session_key', sessionKey);

    res.redirect(redirectUrl.toString());

  } catch (err) {
    console.error('[Auth Server] ❌ OAuth 처리 오류:', err.message);
    res.redirect(`${WEB_APP_URL}/index.html?error=${encodeURIComponent(err.message)}`);
  }
});

// ──────────────────────────────────────────
//  GET /auth/token/:key
//  클라이언트가 session_key로 토큰 데이터를 한 번만 조회
// ──────────────────────────────────────────
app.get('/auth/token/:key', (req, res) => {
  const entry = pendingTokens.get(req.params.key);
  if (!entry) {
    return res.status(404).json({ error: 'session_not_found' });
  }
  if (entry.expireAt < Date.now()) {
    pendingTokens.delete(req.params.key);
    return res.status(410).json({ error: 'session_expired' });
  }
  // 1회용: 조회 즉시 삭제
  pendingTokens.delete(req.params.key);
  res.json({
    token:    entry.token,
    uid:      entry.uid,
    username: entry.username,
    avatar:   entry.avatar,
    email:    entry.email,
  });
});

// ──────────────────────────────────────────
//  GET /api/steam/search?q={query}
//  → Steam Store 검색 API 프록시 (CORS 우회)
// ──────────────────────────────────────────
app.get('/api/steam/search', async (req, res) => {
  const query = (req.query.q || '').trim();
  if (!query) return res.json({ items: [] });

  // 브라우저처럼 보이는 헤더 (Steam IP 차단 우회)
  const BROWSER_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Accept': 'application/json, text/javascript, */*; q=0.01',
    'Accept-Language': 'ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7',
    'Accept-Encoding': 'gzip, deflate, br',
    'Referer': 'https://store.steampowered.com/',
    'Origin': 'https://store.steampowered.com',
    'X-Requested-With': 'XMLHttpRequest',
    'Connection': 'keep-alive',
  };

  function parseSteamItems(data) {
    return (data.items || [])
      .filter(item => item.type === 'game' || item.type === 'app' || !item.type)
      .slice(0, 10)
      .map(item => ({
        appid:       item.id,
        name:        item.name,
        headerImage: `https://cdn.akamai.steamstatic.com/steam/apps/${item.id}/header.jpg`,
        storeUrl:    `https://store.steampowered.com/app/${item.id}/`,
        tiny_image:  item.tiny_image || null,
      }));
  }

  // 1순위: storesearch API (기본)
  try {
    const url = `https://store.steampowered.com/api/storesearch/?term=${encodeURIComponent(query)}&l=english&cc=KR`;
    const response = await fetch(url, { headers: BROWSER_HEADERS });
    if (!response.ok) throw new Error(`${response.status}`);
    const data = await response.json();
    const items = parseSteamItems(data);
    if (items.length > 0) {
      console.log(`[Steam①] "${query}" → ${items.length}개`);
      return res.json({ items });
    }
    throw new Error('빈 결과');
  } catch (e1) {
    console.warn('[Steam①] 실패:', e1.message);
  }

  // 2순위: storesearch API (파라미터 변경 — cc 제거)
  try {
    const url = `https://store.steampowered.com/api/storesearch/?term=${encodeURIComponent(query)}&l=english`;
    const response = await fetch(url, { headers: BROWSER_HEADERS });
    if (!response.ok) throw new Error(`${response.status}`);
    const data = await response.json();
    const items = parseSteamItems(data);
    if (items.length > 0) {
      console.log(`[Steam②] "${query}" → ${items.length}개`);
      return res.json({ items });
    }
    throw new Error('빈 결과');
  } catch (e2) {
    console.warn('[Steam②] 실패:', e2.message);
  }

  // 3순위: search/suggest API
  try {
    const url = `https://store.steampowered.com/search/suggest?term=${encodeURIComponent(query)}&f=games&cc=KR&l=english&v=26`;
    const response = await fetch(url, { headers: BROWSER_HEADERS });
    if (!response.ok) throw new Error(`${response.status}`);
    const html = await response.text();

    // HTML 파싱: <a data-ds-appid="..."><div class="match_name">...</div>
    const items = [];
    const rows = html.match(/<a[^>]+data-ds-appid="(\d+)"[^>]*>[\s\S]*?<\/a>/g) || [];
    for (const row of rows.slice(0, 10)) {
      const appid = (row.match(/data-ds-appid="(\d+)"/) || [])[1];
      const name  = (row.match(/<div class="match_name">([^<]+)<\/div>/) || [])[1];
      if (appid && name) {
        items.push({
          appid,
          name: name.trim(),
          headerImage: `https://cdn.akamai.steamstatic.com/steam/apps/${appid}/header.jpg`,
          storeUrl: `https://store.steampowered.com/app/${appid}/`,
          tiny_image: null,
        });
      }
    }
    if (items.length > 0) {
      console.log(`[Steam③suggest] "${query}" → ${items.length}개`);
      return res.json({ items });
    }
    throw new Error('빈 결과');
  } catch (e3) {
    console.warn('[Steam③suggest] 실패:', e3.message);
  }

  console.warn(`[Steam] "${query}" 모든 방법 실패`);
  res.json({ items: [] });
});

// ──────────────────────────────────────────
//  GET /api/discord/members
//  → 관리자 인증 후 Discord 서버 전체 멤버 조회 및 Firestore 동기화
// ──────────────────────────────────────────
async function verifyAdminRequest(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    const err = new Error('인증 토큰이 필요합니다.');
    err.status = 401;
    throw err;
  }
  const idToken = authHeader.slice(7).trim();
  const decoded = await admin.auth().verifyIdToken(idToken);
  const userDoc = await db.collection('users').doc(decoded.uid).get();
  if (!userDoc.exists || userDoc.data()?.isAdmin !== true) {
    const err = new Error('관리자 권한이 필요합니다.');
    err.status = 403;
    throw err;
  }
  return decoded;
}

async function fetchGuildMembersViaRest(botToken, guildId) {
  const headers = { Authorization: `Bot ${botToken}` };
  let guildName = 'Discord 서버';
  try {
    const gRes = await fetch(`${DISCORD_API}/guilds/${guildId}`, { headers });
    if (gRes.ok) {
      const gData = await gRes.json();
      guildName = gData.name || guildName;
    }
  } catch (_) {}

  const allRaw = [];
  let after = '0';
  while (true) {
    const url = `${DISCORD_API}/guilds/${guildId}/members?limit=1000&after=${after}`;
    const res = await fetch(url, { headers });
    if (!res.ok) {
      const txt = await res.text();
      const err = new Error(`Discord API ${res.status}: ${txt}`);
      err.status = res.status;
      err.rawBody = txt;
      throw err;
    }
    const page = await res.json();
    if (!Array.isArray(page) || page.length === 0) break;
    allRaw.push(...page);
    if (page.length < 1000) break;
    after = page[page.length - 1]?.user?.id || '0';
    if (after === '0') break;
  }

  const members = allRaw
    .filter(m => m.user && !m.user.bot)
    .map(m => {
      const u = m.user;
      const avatarUrl = m.avatar
        ? `https://cdn.discordapp.com/guilds/${guildId}/users/${u.id}/avatars/${m.avatar}.png?size=128`
        : (u.avatar
          ? `https://cdn.discordapp.com/avatars/${u.id}/${u.avatar}.png?size=128`
          : `https://cdn.discordapp.com/embed/avatars/${(parseInt(u.discriminator || '0', 10) || 0) % 5}.png`);
      return {
        discordId:   u.id,
        username:    u.username || '',
        displayName: m.nick || u.global_name || u.username || '유저',
        globalName:  u.global_name || '',
        avatarUrl,
        isBooster:   Boolean(m.premium_since),
        joinedAt:    m.joined_at || null,
      };
    });

  return { guildId, guildName, members };
}

app.get('/api/discord/members', async (req, res) => {
  try {
    await verifyAdminRequest(req);
  } catch (authErr) {
    return res.status(authErr.status || 401).json({ error: authErr.message });
  }

  const botToken = (process.env.DISCORD_BOT_TOKEN || '').trim();
  const guildId  = (process.env.DISCORD_GUILD_ID || '').trim();

  if (botToken && guildId && !botToken.includes('YOUR_') && !guildId.includes('YOUR_')) {
    try {
      const result = await fetchGuildMembersViaRest(botToken, guildId);
      await db.collection('settings').doc('discord_members').set({
        guildId:     result.guildId,
        guildName:   result.guildName,
        members:     result.members,
        memberCount: result.members.length,
        syncedAt:    FieldValue.serverTimestamp(),
        syncSource:  'auth_server_rest',
      }, { merge: true });

      return res.json({
        guildId:     result.guildId,
        guildName:   result.guildName,
        members:     result.members,
        memberCount: result.members.length,
        fromCache:   false,
      });
    } catch (apiErr) {
      console.warn('[Discord Members REST Error]', apiErr.message);

      // 404 Unknown Guild 인 경우: 봇이 실제 참여 중인 서버 목록 자동 확인 및 1개 서버면 자동 폴백
      if (apiErr.status === 404) {
        try {
          const botHeaders = { Authorization: `Bot ${botToken}` };
          const [meRes, guildsRes] = await Promise.all([
            fetch(`${DISCORD_API}/users/@me`, { headers: botHeaders }),
            fetch(`${DISCORD_API}/users/@me/guilds`, { headers: botHeaders }),
          ]);
          const botMe = meRes.ok ? await meRes.json() : null;
          const botGuilds = guildsRes.ok ? await guildsRes.json() : [];

          if (Array.isArray(botGuilds) && botGuilds.length === 1) {
            const fallbackGuild = botGuilds[0];
            console.log(`[Discord Members] Guild ID(${guildId}) 미발견 → 봇이 참여 중인 유일한 서버(${fallbackGuild.name} / ${fallbackGuild.id})로 자동 폴백`);
            const fallbackResult = await fetchGuildMembersViaRest(botToken, fallbackGuild.id);
            await db.collection('settings').doc('discord_members').set({
              guildId:     fallbackResult.guildId,
              guildName:   fallbackResult.guildName,
              members:     fallbackResult.members,
              memberCount: fallbackResult.members.length,
              syncedAt:    FieldValue.serverTimestamp(),
              syncSource:  'auth_server_rest_auto_guild',
            }, { merge: true });

            return res.json({
              guildId:     fallbackResult.guildId,
              guildName:   fallbackResult.guildName,
              members:     fallbackResult.members,
              memberCount: fallbackResult.members.length,
              fromCache:   false,
              autoDetectedGuild: true,
            });
          }

          const botId = botMe?.id || DISCORD_CLIENT_ID;
          const inviteUrl = `https://discord.com/oauth2/authorize?client_id=${botId}&scope=bot&permissions=1024`;
          if (Array.isArray(botGuilds) && botGuilds.length === 0) {
            return res.status(404).json({
              error: `봇(${botMe?.username || 'Discord Bot'})이 아직 어떤 디스코드 서버에도 초대되어 있지 않습니다.`,
              code: 'BOT_NOT_IN_GUILD',
              botUsername: botMe?.username || '',
              inviteUrl,
            });
          }

          return res.status(404).json({
            error: `설정된 DISCORD_GUILD_ID(${guildId}) 서버를 찾을 수 없습니다. 서버 ID를 다시 확인해주세요.`,
            code: 'UNKNOWN_GUILD',
            configuredGuildId: guildId,
            availableGuilds: botGuilds.map(g => ({ id: g.id, name: g.name })),
            inviteUrl,
          });
        } catch (diagErr) {
          console.warn('[Discord Guild Diagnostic Error]', diagErr.message);
        }
      }

      const snap = await db.collection('settings').doc('discord_members').get().catch(() => null);
      const cached = snap && snap.exists ? snap.data() : null;
      return res.status(apiErr.status === 403 ? 403 : 502).json({
        error: apiErr.message,
        code: apiErr.status === 403 ? 'INTENT_OR_PERMISSION_REQUIRED' : 'DISCORD_API_ERROR',
        cached: cached ? {
          guildName: cached.guildName || 'Discord 서버',
          members: cached.members || [],
          memberCount: (cached.members || []).length,
        } : null,
      });
    }
  }

  try {
    const snap = await db.collection('settings').doc('discord_members').get();
    if (snap.exists && Array.isArray(snap.data().members)) {
      const d = snap.data();
      return res.json({
        guildId:     d.guildId || '',
        guildName:   d.guildName || 'Discord 서버',
        members:     d.members,
        memberCount: d.members.length,
        fromCache:   true,
      });
    }
  } catch (_) {}

  return res.status(503).json({
    error: '서버에 DISCORD_BOT_TOKEN 또는 DISCORD_GUILD_ID가 설정되지 않았습니다.',
    code: 'BOT_ENV_MISSING',
  });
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
