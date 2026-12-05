export interface User {
  id: number;
  username?: string;
  email?: string;
  email_verified: boolean;
  phone?: string;
  phone_verified: boolean;
  nickname: string;
  avatar_url: string;
  roles: string[];
  status: 'active' | 'disabled' | 'locked';
  session_version: number;
  created_at: string;
  updated_at: string;
}

export interface SessionInfo {
  session_id: string;
  auth_method: string;
  created_at: string;
  last_active_at: string;
}

export interface MeResponse {
  user: User;
  has_password: boolean;
  passkey_count: number;
  session: SessionInfo;
}

export interface SessionView {
  session_id: string;
  auth_method: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_active_at: string;
  current: boolean;
}

export interface PasskeyItem {
  id: number;
  user_id: number;
  attestation_type: string;
  aaguid?: string;
  sign_count: number;
  transports: string[];
  backup_eligible: boolean;
  backup_state: boolean;
  device_name: string;
  created_at: string;
  last_used_at?: string;
}

export interface AuditLogItem {
  id: number;
  user_id?: number;
  event_type: string;
  auth_method: string;
  ip: string;
  user_agent: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface LoginResponse {
  user: User;
  redirect: string;
}

export interface PasskeyOptionsResponse {
  challenge_id: string;
  options: {
    publicKey: Record<string, unknown>;
  };
}
