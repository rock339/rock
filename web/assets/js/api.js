// Thin JSON client for the rock API. CSRF tokens are sent as a header for
// cookie-authenticated writes; bearer tokens are not used by the console.

let csrfToken = '';
let unauthorizedHandler = null;

export function setCSRF(token) {
  csrfToken = token || '';
}

export function readCSRFCookie() {
  const match = document.cookie.match(/(?:^|;\s*)rock_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

export function currentCSRF() {
  return csrfToken || readCSRFCookie();
}

export function onUnauthorized(fn) {
  unauthorizedHandler = fn;
}

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message || `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'internal';
    this.details = details;
  }
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export async function request(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  let body = options.body;
  if (body !== undefined && body !== null && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  if (MUTATING.has(method)) {
    const token = currentCSRF();
    if (token) headers['X-CSRF-Token'] = token;
  }
  const res = await fetch(path, {
    method,
    headers,
    body,
    credentials: 'same-origin',
    cache: 'no-store',
  });
  if (res.status === 401 && unauthorizedHandler) unauthorizedHandler();
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const err = (data && data.error) || {};
    throw new ApiError(res.status, err.code, err.message, err.details);
  }
  return data;
}

export const api = {
  get: (path) => request(path),
  post: (path, body) => request(path, { method: 'POST', body }),
  put: (path, body, headers) => request(path, { method: 'PUT', body, headers }),
  del: (path) => request(path, { method: 'DELETE' }),
};
