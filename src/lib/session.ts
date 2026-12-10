const SESSION_STORAGE_KEY = 'agentgate_session_id';

export function getVisitorSessionId(): string {
  try {
    let sid = window.localStorage.getItem(SESSION_STORAGE_KEY);
    if (!sid) {
      sid = `sess_${globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
      window.localStorage.setItem(SESSION_STORAGE_KEY, sid);
    }
    return sid;
  } catch {
    return 'sess_ephemeral';
  }
}

export function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('X-AgentGate-Session', getVisitorSessionId());
  return fetch(input, { ...init, headers });
}
