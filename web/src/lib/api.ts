import type {
  AuditLogItem,
  LoginResponse,
  MeResponse,
  PasskeyItem,
  PasskeyOptionsResponse,
  SessionView,
  User,
} from './types';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

interface Envelope<T> {
  code: string;
  message?: string;
  data?: T;
}

export async function request<T>(path: string, options: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    'X-Requested-With': 'fetch',
  };

  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }

  const resp = await fetch(path, {
    method,
    headers,
    body,
    credentials: 'include',
  });

  let payload: Envelope<T> | null = null;
  try {
    payload = (await resp.json()) as Envelope<T>;
  } catch {
    payload = null;
  }

  if (!resp.ok) {
    throw new ApiError(
      payload?.message || `请求失败 (${resp.status})`,
      resp.status,
      payload?.code || 'ERROR',
    );
  }

  return (payload?.data ?? payload) as T;
}

export const authApi = {
  checkSession: (redirect?: string) =>
    request<{ authenticated: boolean; redirect?: string }>(
      `/api/auth/check${redirect ? `?redirect=${encodeURIComponent(redirect)}` : ''}`,
    ),

  register: (body: { username: string; password: string; nickname?: string; redirect?: string }) =>
    request<LoginResponse>('/api/auth/register', { method: 'POST', body }),

  loginPassword: (body: { identifier: string; password: string; redirect?: string }) =>
    request<LoginResponse>('/api/auth/login/password', { method: 'POST', body }),

  sendSMS: (phone: string, scene: 'login' | 'bind' | 'reset') =>
    request<{ sent: boolean; cooldown_seconds: number }>('/api/auth/sms/send', {
      method: 'POST',
      body: { phone, scene },
    }),

  loginSMS: (body: { phone: string; code: string; redirect?: string }) =>
    request<LoginResponse>('/api/auth/login/sms', { method: 'POST', body }),

  sendEmail: (email: string, scene: 'login' | 'bind' | 'reset') =>
    request<{ sent: boolean; cooldown_seconds: number }>('/api/auth/email/send', {
      method: 'POST',
      body: { email, scene },
    }),

  loginEmail: (body: { email: string; code: string; redirect?: string }) =>
    request<LoginResponse>('/api/auth/login/email', { method: 'POST', body }),

  passkeyLoginOptions: () =>
    request<PasskeyOptionsResponse>('/api/auth/passkey/login/options', { method: 'POST' }),

  passkeyLoginVerify: (body: { challenge_id: string; credential: unknown; redirect?: string }) =>
    request<LoginResponse>('/api/auth/passkey/login/verify', { method: 'POST', body }),

  passkeyRegisterOptions: () =>
    request<PasskeyOptionsResponse>('/api/auth/passkey/register/options', { method: 'POST' }),

  passkeyRegisterVerify: (body: { challenge_id: string; device_name: string; credential: unknown }) =>
    request<{ passkey: PasskeyItem }>('/api/auth/passkey/register/verify', { method: 'POST', body }),

  listPasskeys: () => request<{ passkeys: PasskeyItem[] }>('/api/auth/passkeys'),

  renamePasskey: (id: number, device_name: string) =>
    request<{ renamed: boolean }>(`/api/auth/passkeys/${id}`, {
      method: 'PATCH',
      body: { device_name },
    }),

  deletePasskey: (id: number) =>
    request<{ deleted: boolean }>(`/api/auth/passkeys/${id}`, { method: 'DELETE' }),

  me: () => request<MeResponse>('/api/auth/me'),

  logout: () => request<{ logged_out: boolean }>('/api/auth/logout', { method: 'POST' }),

  listSessions: () => request<{ sessions: SessionView[] }>('/api/auth/sessions'),

  revokeSession: (sid: string) =>
    request<{ revoked: boolean }>(`/api/auth/sessions/${encodeURIComponent(sid)}`, {
      method: 'DELETE',
    }),

  logoutAll: () => request<{ revoked_all: boolean }>('/api/auth/logout-all', { method: 'POST' }),

  changePassword: (body: { old_password?: string; new_password: string; kick_all: boolean }) =>
    request<{ changed: boolean; relogin_required: boolean }>('/api/account/password/change', {
      method: 'POST',
      body,
    }),

  resetPassword: (body: { channel: 'sms' | 'email'; target: string; code: string; new_password: string }) =>
    request<{ reset: boolean }>('/api/account/password/reset', { method: 'POST', body }),

  bindPhone: (phone: string, code: string) =>
    request<{ bound: boolean }>('/api/account/bind/phone', {
      method: 'POST',
      body: { phone, code },
    }),

  bindEmail: (email: string, code: string) =>
    request<{ bound: boolean }>('/api/account/bind/email', {
      method: 'POST',
      body: { email, code },
    }),

  listMyAudits: () => request<{ logs: AuditLogItem[] }>('/api/account/audit-logs'),

  adminListUsers: (limit = 50, offset = 0) =>
    request<{ users: User[]; total: number }>(`/api/admin/users?limit=${limit}&offset=${offset}`),

  adminCreateUser: (body: {
    username: string;
    password: string;
    email?: string;
    phone?: string;
    nickname?: string;
    roles?: string[];
  }) => request<{ user: User }>('/api/admin/users', { method: 'POST', body }),

  adminUpdateUserStatus: (id: number, status: 'active' | 'disabled' | 'locked') =>
    request<{ updated: boolean }>(`/api/admin/users/${id}/status`, {
      method: 'PATCH',
      body: { status },
    }),

  adminListAudits: (limit = 50) =>
    request<{ logs: AuditLogItem[] }>(`/api/admin/audit-logs?limit=${limit}`),
};
