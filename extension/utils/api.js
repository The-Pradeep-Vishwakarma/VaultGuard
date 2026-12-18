const API_BASE = 'http://localhost:3000/api';

// chrome.storage.session lives in memory only and is wiped when the browser closes
export const session = {
  get: () => chrome.storage.session.get(['token', 'encKey', 'email']),
  set: data => chrome.storage.session.set(data),
  clear: () => chrome.storage.session.clear(),
};

async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (auth) {
    const { token } = await session.get();
    if (token) headers.Authorization = `Bearer ${token}`;
  }
  let res;
  try {
    res = await fetch(API_BASE + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  } catch {
    throw new Error('Cannot reach the server. Start the backend (npm start) and try again.');
  }
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const api = {
  register: (email, authKey) => request('/auth/register', { method: 'POST', body: { email, authKey }, auth: false }),
  login: (email, authKey) => request('/auth/login', { method: 'POST', body: { email, authKey }, auth: false }),
  list: () => request('/passwords'),
  create: body => request('/passwords', { method: 'POST', body }),
  update: (id, body) => request(`/passwords/${id}`, { method: 'PUT', body }),
  remove: id => request(`/passwords/${id}`, { method: 'DELETE' }),
  setBreach: (id, is_compromised, breach_count) =>
    request(`/passwords/${id}/breach`, { method: 'PATCH', body: { is_compromised, breach_count } }),
};
