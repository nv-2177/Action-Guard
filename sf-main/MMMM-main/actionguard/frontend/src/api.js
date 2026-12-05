/** The API client: bearer-token sign-in and JSON requests (relative paths: same origin as /ui). */
import { $, parseJSON, text } from './dom.js';
import { S } from './state.js';

// Sign-in: every API call carries a short-lived bearer token from POST /auth/token. In demo mode the server
// issues one for the role picked in the role switcher; the token is kept in memory only (never in storage or a
// cookie). A demo passcode, if the server requires one, is kept for this browser tab (sessionStorage).
export const PASSCODE_STORE = 'actionguard-passcode';
export const TOKEN_REFRESH_S = 30;                 // renew this long before the token expires

/**
 * The demo passcode saved for this tab.
 * @returns {string} The passcode, or '' when none is saved or storage is unavailable.
 */
export const storedPasscode = () => { try { return sessionStorage.getItem(PASSCODE_STORE) || ''; } catch { return ''; } };

/** The in-memory token cache: value, expiry, the role|user it was issued for and the pending request. */
export const auth = { token: '', exp: 0, for: '', pending: null };

/** Drop the cached token, so the next request signs in again (after a role or user change). */
export function forgetToken() {
    auth.token = ''; auth.exp = 0; auth.for = ''; auth.pending = null;
}

async function requestToken() {
    const body = { grant: 'demo', user_id: S.user, role: S.role };
    const passcode = storedPasscode();
    if (passcode) body.password = passcode;
    const data = await send('POST', '/auth/token', body, {});
    auth.token = data.access_token;
    auth.exp = data.expires_at;
    auth.for = `${S.role}|${S.user}`;
    return auth.token;
}

/**
 * A valid token for the current role and user (requested once, shared by concurrent calls).
 * @param {boolean} [force] Request a new token even if the cached one looks valid.
 * @returns {Promise<string>} The bearer token.
 */
export async function ensureToken(force = false) {
    const fresh = auth.token && auth.for === `${S.role}|${S.user}` && auth.exp - Date.now() / 1000 > TOKEN_REFRESH_S;
    if (fresh && !force) return auth.token;
    if (!auth.pending) auth.pending = requestToken().finally(() => { auth.pending = null; });
    return auth.pending;
}

function httpError(message, status) {
    const err = new Error(message);
    err.status = status;
    return err;
}

/**
 * The client-facing message of an error response: `reason`, else `detail` (validation lists joined).
 * @param {*} data The parsed body.
 * @param {Response} res The response.
 * @returns {string} The message.
 */
export function errorMessage(data, res) {
    const detail = data && typeof data === 'object' ? (data.reason || data.detail) : data;
    if (Array.isArray(detail)) return detail.map((d) => `${(d.loc || []).slice(-1)[0] || 'field'}: ${d.msg}`).join('; ');
    return text(detail || `${res.status} ${res.statusText}`);
}

async function fetchOrFail(path, init) {
    try {
        return await fetch(path, init);
    } catch {
        throw httpError('Cannot reach the ActionGuard server.', 0);
    }
}

async function send(method, path, body, headers) {
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetchOrFail(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const raw = await res.text();
    const data = parseJSON(raw, raw);
    if (res.ok) return data;
    if (path === '/auth/token' && res.status === 401 && $('passcode-form')) $('passcode-form').hidden = false;
    throw httpError(errorMessage(data, res), res.status);
}

/**
 * Call the API with the current token, signing in again once on a 401.
 * @param {string} method The HTTP method.
 * @param {string} path The relative path.
 * @param {object} [body] The JSON body.
 * @returns {Promise<*>} The parsed response; rejects with an Error carrying `status`.
 */
export async function api(method, path, body) {
    const call = async (force) => send(method, path, body, { Authorization: `Bearer ${await ensureToken(force)}` });
    try {
        return await call(false);
    } catch (err) {
        if (err.status !== 401) throw err;
        return call(true);                         // expired or the server restarted with a new key: once more
    }
}
