export function base64urlToBuffer(b64url: string): ArrayBuffer {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    arr[i] = raw.charCodeAt(i);
  }
  return arr.buffer;
}

export function bufferToBase64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let str = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    str += String.fromCharCode(bytes[i]);
  }
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

interface RawDescriptor {
  type: PublicKeyCredentialType;
  id: string;
  transports?: AuthenticatorTransport[];
}

export function prepareCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const opts = structuredClone(raw) as Record<string, unknown>;
  opts.challenge = base64urlToBuffer(opts.challenge as string);
  const user = opts.user as Record<string, unknown>;
  user.id = base64urlToBuffer(user.id as string);
  if (Array.isArray(opts.excludeCredentials)) {
    opts.excludeCredentials = (opts.excludeCredentials as RawDescriptor[]).map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    }));
  }
  return opts as unknown as PublicKeyCredentialCreationOptions;
}

export function prepareRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const opts = structuredClone(raw) as Record<string, unknown>;
  opts.challenge = base64urlToBuffer(opts.challenge as string);
  if (Array.isArray(opts.allowCredentials)) {
    opts.allowCredentials = (opts.allowCredentials as RawDescriptor[]).map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    }));
  }
  return opts as unknown as PublicKeyCredentialRequestOptions;
}

export function serializeCreationCredential(cred: PublicKeyCredential) {
  const resp = cred.response as AuthenticatorAttestationResponse;
  const responsePayload: Record<string, unknown> = {
    attestationObject: bufferToBase64url(resp.attestationObject),
    clientDataJSON: bufferToBase64url(resp.clientDataJSON),
  };
  if (typeof resp.getTransports === 'function') {
    responsePayload.transports = resp.getTransports();
  }
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults?.() ?? {},
    response: responsePayload,
  };
}

export function serializeAssertionCredential(cred: PublicKeyCredential) {
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults?.() ?? {},
    response: {
      authenticatorData: bufferToBase64url(resp.authenticatorData),
      clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      signature: bufferToBase64url(resp.signature),
      userHandle: resp.userHandle ? bufferToBase64url(resp.userHandle) : null,
    },
  };
}

export function fmtTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

export function parseUASummary(ua: string): string {
  if (!ua) return '未知设备';
  const os = /Windows/i.test(ua)
    ? 'Windows'
    : /Mac OS X|Macintosh/i.test(ua)
      ? 'macOS'
      : /iPhone|iPad/i.test(ua)
        ? 'iOS'
        : /Android/i.test(ua)
          ? 'Android'
          : /Linux/i.test(ua)
            ? 'Linux'
            : '其他系统';
  const browser = /Edg\//i.test(ua)
    ? 'Edge'
    : /Chrome\//i.test(ua)
      ? 'Chrome'
      : /Firefox\//i.test(ua)
        ? 'Firefox'
        : /Safari\//i.test(ua)
          ? 'Safari'
          : '浏览器';
  return `${os} · ${browser}`;
}
