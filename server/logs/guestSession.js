import crypto from 'node:crypto';

export const GUEST_COOKIE_NAME = 'cs554_guest_session';
const GUEST_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;
const GUEST_ID_REGEX = /^guest:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function getGuestSessionSecret() {
  const configured = process.env.GUEST_SESSION_SECRET?.trim();
  if (configured) {
    if (process.env.NODE_ENV === 'production' && configured.length < 16) {
      throw new Error('GUEST_SESSION_SECRET must be at least 16 characters in production');
    }
    return configured;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error('GUEST_SESSION_SECRET must be set in production');
  }

  //fall back to a random per-process secret in dev/test when GUEST_SESSION_SECRET isn't set
  if (!globalThis.__cs554GuestSessionSecret) {
    globalThis.__cs554GuestSessionSecret = crypto.randomBytes(32).toString('hex');
  }
  return globalThis.__cs554GuestSessionSecret;
}

function signGuestId(guestId) {
  return crypto
    .createHmac('sha256', getGuestSessionSecret())
    .update(guestId)
    .digest('base64url');
}

export function createGuestSession() {
  const guestId = `guest:${crypto.randomUUID()}`;
  const signature = signGuestId(guestId);
  return {
    guestId,
    token: `${guestId}.${signature}`
  };
}

export function verifyGuestSessionToken(token) {
  if (typeof token !== 'string') return null;
  const dotIndex = token.indexOf('.');
  if (dotIndex <= 0) return null;

  const guestId = token.slice(0, dotIndex);
  const providedSig = token.slice(dotIndex + 1);
  if (!GUEST_ID_REGEX.test(guestId) || !providedSig) return null;

  const expectedSig = signGuestId(guestId);
  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length) return null;

  if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return null;
  }

  return guestId;
}

export function parseCookieHeader(cookieHeader, name = GUEST_COOKIE_NAME) {
  if (typeof cookieHeader !== 'string' || !cookieHeader.trim()) return null;
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = pair.slice(0, eqIndex).trim();
    if (key !== name) continue;
    const rawValue = pair.slice(eqIndex + 1).trim();
    try {
      return decodeURIComponent(rawValue);
    } catch {
      return rawValue;
    }
  }
  return null;
}

export function formatGuestSetCookie(token, {secure = false} = {}) {
  const parts = [
    `${GUEST_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${GUEST_COOKIE_MAX_AGE_SECONDS}`
  ];
  if (secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}
