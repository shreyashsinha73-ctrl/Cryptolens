// Attaches the operator's API token to same-origin /api requests.
//
// The token is never baked into the JS bundle. The operator enters it once per
// browser session when the backend answers 401, and it lives in sessionStorage
// so it is gone when the tab closes.

const STORAGE_KEY = 'cryptolens_api_token';
export const WS_SUBPROTOCOL = 'cryptolens.v1';

export function getApiToken() {
  try {
    return sessionStorage.getItem(STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

function setApiToken(token) {
  try {
    if (token) sessionStorage.setItem(STORAGE_KEY, token);
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage unavailable: token lasts only for this request */
  }
}

function isApiRequest(input) {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url;
  if (!raw) return false;
  try {
    const url = new URL(raw, window.location.origin);
    return url.origin === window.location.origin && url.pathname.startsWith('/api/');
  } catch {
    return false;
  }
}

function withToken(init, token) {
  const headers = new Headers(init?.headers || {});
  if (token && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`);
  return { ...init, headers };
}

let promptInFlight = null;

function askForToken() {
  if (!promptInFlight) {
    promptInFlight = Promise.resolve().then(() => {
      const entered = window.prompt('This CryptoLens backend requires an API token. Enter it to continue:');
      promptInFlight = null;
      return entered ? entered.trim() : '';
    });
  }
  return promptInFlight;
}

export function installApiAuth() {
  if (typeof window === 'undefined' || window.__cryptolensAuthInstalled) return;
  window.__cryptolensAuthInstalled = true;
  const nativeFetch = window.fetch.bind(window);

  window.fetch = async (input, init) => {
    if (!isApiRequest(input)) return nativeFetch(input, init);

    const res = await nativeFetch(input, withToken(init, getApiToken()));
    if (res.status !== 401) return res;

    // Request bodies that are streams cannot be replayed; FormData/strings can.
    const token = await askForToken();
    if (!token) return res;
    setApiToken(token);
    const retry = await nativeFetch(input, withToken(init, token));
    if (retry.status === 401) setApiToken('');
    return retry;
  };
}

// Browsers cannot set headers on WebSockets, so the token rides in the
// Sec-WebSocket-Protocol list. The server echoes back only WS_SUBPROTOCOL.
export function wsProtocols() {
  const token = getApiToken();
  return token ? [WS_SUBPROTOCOL, token] : [WS_SUBPROTOCOL];
}
