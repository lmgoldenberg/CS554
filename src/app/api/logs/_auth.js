import {
  GUEST_COOKIE_NAME,
  createGuestSession,
  formatGuestSetCookie,
  parseCookieHeader,
  verifyGuestSessionToken
} from '@server/logs/guestSession.js';

function isHttpsRequest(request) {
  const forwardedProto = request.headers.get('x-forwarded-proto');
  if (forwardedProto) {
    return forwardedProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return process.env.NODE_ENV === 'production';
  }
}

/**
 * Blocks cross-site state-changing requests (POST/DELETE) that rely on cookies rather than Bearer auth.
 */
export function assertSameOriginRequest(request) {
  const method = String(request.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return;
  if (request.headers.get('authorization')) return;

  const origin = request.headers.get('origin');
  if (!origin) return;

  const expectedHost =
    request.headers.get('x-forwarded-host')?.split(',')[0]?.trim() ||
    request.headers.get('host')?.trim() ||
    (() => {
      try {
        return new URL(request.url).host;
      } catch {
        return '';
      }
    })();

  if (!expectedHost) return;

  try {
    const originHost = new URL(origin).host;
    if (originHost.toLowerCase() !== expectedHost.toLowerCase()) {
      throw {status: 403, error: 'Cross-origin log modification is not allowed'};
    }
  } catch (err) {
    if (err?.status === 403) throw err;
    throw {status: 403, error: 'Invalid request origin'};
  }
}

//resolves either an authenticated Firebase user or a signed HttpOnly guest session cookie
export async function resolveLogActor(request, {createGuestIfMissing = false} = {}) {
  const authHeader = request.headers.get('authorization');
  if (authHeader) {
    //lazy importing authHelpers here so next dev/build doesnt crash when FIREBASE_PROJECT_ID isnt set yet
    const {requireUser} = await import('@server/firebase/authHelpers.js');
    const user = await requireUser(authHeader);
    return {
      ownerId: user._id,
      isGuest: false,
      setCookieHeader: null
    };
  }

  const cookieHeader = request.headers.get('cookie');
  const rawToken = parseCookieHeader(cookieHeader, GUEST_COOKIE_NAME);
  const existingGuestId = verifyGuestSessionToken(rawToken);
  if (existingGuestId) {
    return {
      ownerId: existingGuestId,
      isGuest: true,
      setCookieHeader: null
    };
  }

  if (!createGuestIfMissing) {
    return {
      ownerId: null,
      isGuest: true,
      setCookieHeader: null
    };
  }

  const {guestId, token} = createGuestSession();
  return {
    ownerId: guestId,
    isGuest: true,
    setCookieHeader: formatGuestSetCookie(token, {secure: isHttpsRequest(request)})
  };
}

export function applyActorCookie(response, actor) {
  response.headers.set('Cache-Control', 'private, no-store, max-age=0');
  response.headers.set('Pragma', 'no-cache');
  response.headers.set('Vary', 'Cookie, Authorization');
  if (actor?.setCookieHeader) {
    response.headers.append('Set-Cookie', actor.setCookieHeader);
  }
  return response;
}
