import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Fingerprint,
  KeyRound,
  Smartphone,
  Mail,
  Laptop,
  History,
  LogOut,
  Shield,
  Plus,
  Trash2,
  Pencil,
  Check,
  X,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { ApiError, authApi } from '../lib/api';
import type { AuditLogItem, MeResponse, PasskeyItem, SessionView } from '../lib/types';
import {
  fmtTime,
  parseUASummary,
  prepareCreationOptions,
  serializeCreationCredential,
} from '../lib/webauthn';
import { BrandLogo } from '../components/BrandLogo';
import { useToast } from '../components/Toast';
import { useCooldown } from '../hooks/useCooldown';

type Section = 'overview' | 'passkeys' | 'credentials' | 'sessions' | 'audits';

export function SecurityPage() {
  const { notify } = useToast();
  const [section, setSection] = useState<Section>('overview');
  const [loading, setLoading] = useState(true);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [passkeys, setPasskeys] = useState<PasskeyItem[]>([]);
  const [sessions, setSessions] = useState<SessionView[]>([]);
  const [audits, setAudits] = useState<AuditLogItem[]>([]);

  // Passkey creation & rename
  const [deviceName, setDeviceName] = useState('');
  const [addingPasskey, setAddingPasskey] = useState(false);
  const [editingPkId, setEditingPkId] = useState<number | null>(null);
  const [editingPkName, setEditingPkName] = useState('');

  // Change password
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [kickAll, setKickAll] = useState(true);

  // Bind phone / email
  const [bindPhone, setBindPhone] = useState('');
  const [bindPhoneCode, setBindPhoneCode] = useState('');
  const phoneCd = useCooldown(60);

  const [bindEmail, setBindEmail] = useState('');
  const [bindEmailCode, setBindEmailCode] = useState('');
  const emailCd = useCooldown(60);

  const loadAll = useCallback(async () => {
    try {
      const meData = await authApi.me();
      setMe(meData);
      const [pkRes, sessRes, auditRes] = await Promise.all([
        authApi.listPasskeys(),
        authApi.listSessions(),
        authApi.listMyAudits(),
      ]);
      setPasskeys(pkRes.passkeys || []);
      setSessions(sessRes.sessions || []);
      setAudits(auditRes.logs || []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        window.location.href = `/login?redirect=${encodeURIComponent(window.location.href)}`;
        return;
      }
      notify(err instanceof Error ? err.message : '加载用户信息失败', 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleAddPasskey = async () => {
    if (!window.PublicKeyCredential) {
      notify('当前浏览器不支持 Passkey / WebAuthn', 'error');
      return;
    }
    setAddingPasskey(true);
    try {
      const { challenge_id, options } = await authApi.passkeyRegisterOptions();
      const cred = (await navigator.credentials.create({
        publicKey: prepareCreationOptions(options.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) return;

      await authApi.passkeyRegisterVerify({
        challenge_id,
        device_name: deviceName.trim() || `${parseUASummary(navigator.userAgent)} Passkey`,
        credential: serializeCreationCredential(cred),
      });
      setDeviceName('');
      notify('Passkey 绑定成功', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '绑定 Passkey 失败', 'error');
    } finally {
      setAddingPasskey(false);
    }
  };

  const handleRenamePasskey = async (id: number) => {
    if (!editingPkName.trim()) return;
    try {
      await authApi.renamePasskey(id, editingPkName.trim());
      setEditingPkId(null);
      notify('设备名称已更新', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '重命名失败', 'error');
    }
  };

  const handleDeletePasskey = async (id: number) => {
    try {
      await authApi.deletePasskey(id);
      notify('Passkey 已移除', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '删除失败', 'error');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await authApi.changePassword({
        old_password: oldPassword,
        new_password: newPassword,
        kick_all: kickAll,
      });
      if (res.relogin_required) {
        notify('密码已更新，请重新登录', 'success');
        window.location.href = '/login';
        return;
      }
      setOldPassword('');
      setNewPassword('');
      notify('密码修改成功', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '修改密码失败', 'error');
    }
  };

  const handleSendBindSMS = async () => {
    if (!bindPhone.trim()) return notify('请输入手机号', 'error');
    try {
      const res = await authApi.sendSMS(bindPhone, 'bind');
      phoneCd.start(res.cooldown_seconds || 60);
      notify('短信验证码已发送', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '发送失败', 'error');
    }
  };

  const handleBindPhone = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await authApi.bindPhone(bindPhone, bindPhoneCode);
      setBindPhone('');
      setBindPhoneCode('');
      notify('手机号绑定成功', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '绑定失败', 'error');
    }
  };

  const handleSendBindEmail = async () => {
    if (!bindEmail.trim()) return notify('请输入邮箱地址', 'error');
    try {
      const res = await authApi.sendEmail(bindEmail, 'bind');
      emailCd.start(res.cooldown_seconds || 60);
      notify('邮箱验证码已发送', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '发送失败', 'error');
    }
  };

  const handleBindEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await authApi.bindEmail(bindEmail, bindEmailCode);
      setBindEmail('');
      setBindEmailCode('');
      notify('邮箱绑定成功', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '绑定失败', 'error');
    }
  };

  const handleRevokeSession = async (sid: string) => {
    try {
      await authApi.revokeSession(sid);
      notify('目标设备已下线', 'success');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : '操作失败', 'error');
    }
  };

  const handleLogout = async () => {
    await authApi.logout();
    window.location.href = '/login';
  };

  const handleLogoutAll = async () => {
    await authApi.logoutAll();
    window.location.href = '/login';
  };

  if (loading || !me) {
    return (
      <div className="min-h-screen paper-grain flex items-center justify-center text-[#5C6560] gap-2.5 text-sm">
        <Loader2 className="w-5 h-5 animate-spin text-[#2F5D50]" />
        <span>正在加载安全中心...</span>
      </div>
    );
  }

  const { user } = me;
  const isAdmin = (user.roles || []).includes('admin');
  const displayName = user.nickname || user.username || `用户 #${user.id}`;
  const credentialScore = [
    me.has_password,
    passkeys.length > 0,
    Boolean(user.phone && user.phone_verified),
    Boolean(user.email && user.email_verified),
  ].filter(Boolean).length;

  const navItems: {
    id: Section;
    label: string;
    count?: number;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    { id: 'overview', label: '账号概览', icon: Shield },
    { id: 'passkeys', label: 'Passkey', count: passkeys.length, icon: Fingerprint },
    { id: 'credentials', label: '密码与绑定', icon: KeyRound },
    { id: 'sessions', label: '在线设备', count: sessions.length, icon: Laptop },
    { id: 'audits', label: '安全日志', icon: History },
  ];

  return (
    <div className="min-h-screen paper-grain">
      {/* Top Navbar — floating pill navigation in center like fy-huang.cn */}
      <header className="sticky top-0 z-30 border-b border-[#E8E1D5]/90 bg-[#FAF8F4]/90 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
          <BrandLogo compact />

          {/* Desktop Centered Pill Nav */}
          <nav className="hidden lg:flex items-center gap-1 rounded-full border border-[#E4DDD0] bg-white p-1 shadow-[0_6px_20px_-16px_rgba(30,36,33,0.28)]">
            {navItems.map(({ id, label, count, icon: Icon }) => {
              const active = section === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setSection(id)}
                  className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition cursor-pointer ${
                    active
                      ? 'bg-[#1E2421] text-white shadow-sm'
                      : 'text-[#5A635E] hover:text-[#1E2421]'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{label}</span>
                  {typeof count === 'number' && (
                    <span
                      className={`ml-0.5 rounded-full px-1.5 py-0.5 leading-none text-[10px] font-semibold ${
                        active
                          ? 'bg-white/20 text-white'
                          : 'bg-[#F2EDE4] text-[#5C6560]'
                      }`}
                    >
                      {count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2">
            {isAdmin && (
              <Link
                to="/admin"
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-white hover:bg-[#F5F1E8] border border-[#D9CFC0] text-[#3A433E] text-xs font-medium transition"
              >
                <ShieldAlert className="w-3.5 h-3.5 text-[#2F5D50]" />
                管理后台
              </Link>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[#C85A32] hover:bg-[#B24C27] text-white text-xs font-medium shadow-sm transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              全站登出
            </button>
          </div>
        </div>

        {/* Mobile/Tablet scrollable nav */}
        <div className="lg:hidden border-t border-[#E8E1D5]/70 px-4 py-2 overflow-x-auto">
          <div className="flex items-center gap-1.5 min-w-max">
            {navItems.map(({ id, label, count, icon: Icon }) => {
              const active = section === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setSection(id)}
                  className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
                    active
                      ? 'bg-[#1E2421] text-white'
                      : 'bg-white border border-[#E4DDD0] text-[#5A635E]'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{label}</span>
                  {typeof count === 'number' && (
                    <span className={`text-[10px] ${active ? 'text-white/80' : 'text-[#8C948F]'}`}>
                      {count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </header>

      <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 sm:py-10 space-y-8">
        {/* Editorial Hero Header + 2x2 Summary Stat Grid (matching fy-huang.cn) */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-end">
          <div className="lg:col-span-6 space-y-3">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#E4DDD0] bg-white px-3 py-1 text-[11px] font-medium text-[#5C6560]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#2F5D50]" />
              UID #{user.id} · 本次认证方式：{me.session.auth_method}
            </div>
            <div className="flex items-center gap-3.5">
              <div className="w-12 h-12 rounded-2xl bg-[#2F5D50] text-[#FAF8F4] flex items-center justify-center font-serif-editorial font-bold text-xl shadow-sm shrink-0">
                {displayName.slice(0, 1).toUpperCase()}
              </div>
              <div className="min-w-0">
                <h1 className="font-serif-editorial text-3xl sm:text-[34px] font-bold tracking-tight text-[#1E2421] truncate leading-tight">
                  {displayName}
                </h1>
              </div>
            </div>
            <p className="text-sm text-[#5C6560] leading-relaxed max-w-lg">
              统一管理你在同主域下所有受信任业务系统的登录凭证、无密码通行密钥与在线设备会话。
            </p>
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              {(user.roles || []).map((r) => (
                <span
                  key={r}
                  className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-[#2F5D50]/10 text-[#2F5D50]"
                >
                  {r}
                </span>
              ))}
              <span className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-[#F2EDE4] text-[#5C6560]">
                安全项已完成 {credentialScore}/4
              </span>
            </div>
          </div>

          <div className="lg:col-span-6 grid grid-cols-2 gap-3">
            <StatMetricCard
              label="Passkey 密钥"
              value={String(passkeys.length)}
              unit="台"
              accent="ink"
              icon={<Fingerprint className="w-4 h-4 text-[#2F5D50]" />}
              onClick={() => setSection('passkeys')}
            />
            <StatMetricCard
              label="在线设备会话"
              value={String(sessions.length)}
              unit="台"
              accent="pine"
              icon={<Laptop className="w-4 h-4 text-[#3B6E8C]" />}
              onClick={() => setSection('sessions')}
            />
            <StatMetricCard
              label="安全保护项"
              value={`${credentialScore}/4`}
              accent="amber"
              icon={<Shield className="w-4 h-4 text-[#C98F2C]" />}
              onClick={() => setSection('credentials')}
            />
            <StatMetricCard
              label="最近审计记录"
              value={String(audits.length)}
              unit="条"
              accent="terracotta"
              icon={<History className="w-4 h-4 text-[#C85A32]" />}
              onClick={() => setSection('audits')}
            />
          </div>
        </section>

        {/* Main Content Sections */}
        <main className="space-y-6">
          {section === 'overview' && (
            <div className="paper-card rounded-3xl p-6 sm:p-7 space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
                <div>
                  <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                    SECURITY OVERVIEW
                  </div>
                  <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                    账号安全状态
                  </h2>
                  <p className="text-xs text-[#5C6560] mt-1">
                    完善多种登录方式与 Passkey，可在不牺牲便捷性的前提下显著提升账号防护等级
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <InfoTile
                  icon={<KeyRound className="w-4 h-4 text-[#2F5D50]" />}
                  title="账号密码"
                  value={me.has_password ? '已设置 (Argon2id)' : '未设置'}
                  ok={me.has_password}
                  actionLabel="前往管理"
                  onAction={() => setSection('credentials')}
                />
                <InfoTile
                  icon={<Fingerprint className="w-4 h-4 text-[#3B6E8C]" />}
                  title="Passkey 生物识别"
                  value={passkeys.length > 0 ? `已绑定 ${passkeys.length} 台设备` : '未绑定'}
                  ok={passkeys.length > 0}
                  actionLabel="管理 Passkey"
                  onAction={() => setSection('passkeys')}
                />
                <InfoTile
                  icon={<Smartphone className="w-4 h-4 text-[#C98F2C]" />}
                  title="绑定手机号"
                  value={user.phone || '未绑定'}
                  ok={Boolean(user.phone && user.phone_verified)}
                  actionLabel="去绑定"
                  onAction={() => setSection('credentials')}
                />
                <InfoTile
                  icon={<Mail className="w-4 h-4 text-[#C85A32]" />}
                  title="绑定邮箱"
                  value={user.email || '未绑定'}
                  ok={Boolean(user.email && user.email_verified)}
                  actionLabel="去绑定"
                  onAction={() => setSection('credentials')}
                />
              </div>
            </div>
          )}

          {section === 'passkeys' && (
            <div className="paper-card rounded-3xl p-6 sm:p-7 space-y-6">
              <div>
                <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                  FIDO2 / WEBAUTHN
                </div>
                <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                  Passkey / FIDO2 密钥管理
                </h2>
                <p className="text-xs text-[#5C6560] mt-1">
                  使用 Touch ID、Face ID、Windows Hello 或硬件安全密钥实现防钓鱼无密码登录
                </p>
              </div>

              <div className="flex flex-col sm:flex-row gap-2.5 p-4 rounded-2xl bg-[#FAF8F4] border border-[#E8E1D5]">
                <input
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  placeholder="输入设备备注名（如 MacBook Pro Touch ID）"
                  className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                />
                <button
                  type="button"
                  disabled={addingPasskey}
                  onClick={handleAddPasskey}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white text-sm font-medium shadow-sm transition cursor-pointer whitespace-nowrap"
                >
                  {addingPasskey ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Plus className="w-4 h-4" />
                  )}
                  绑定新 Passkey
                </button>
              </div>

              <div className="space-y-3">
                {passkeys.length === 0 ? (
                  <div className="rounded-2xl border border-dashed border-[#D9CFC0] bg-[#FAF8F4]/70 py-12 text-center text-sm text-[#8C948F]">
                    尚未绑定任何 Passkey，点击上方按钮即可快速启用无密码登录
                  </div>
                ) : (
                  passkeys.map((pk) => (
                    <div
                      key={pk.id}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-2xl bg-[#FAF8F4] border border-[#E8E1D5] px-4 py-4"
                    >
                      <div className="flex items-start gap-3 min-w-0">
                        <div className="w-10 h-10 rounded-full bg-[#2F5D50]/10 text-[#2F5D50] flex items-center justify-center shrink-0 mt-0.5">
                          <Fingerprint className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          {editingPkId === pk.id ? (
                            <div className="flex items-center gap-1.5">
                              <input
                                value={editingPkName}
                                onChange={(e) => setEditingPkName(e.target.value)}
                                className="editorial-input px-2.5 py-1 text-xs w-48"
                              />
                              <button
                                type="button"
                                onClick={() => handleRenamePasskey(pk.id)}
                                className="p-1.5 rounded-full bg-[#2F5D50]/10 text-[#2F5D50] hover:bg-[#2F5D50]/20 cursor-pointer"
                              >
                                <Check className="w-3.5 h-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingPkId(null)}
                                className="p-1.5 rounded-full bg-[#F2EDE4] text-[#5C6560] hover:text-[#1E2421] cursor-pointer"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          ) : (
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-semibold text-sm text-[#1E2421]">
                                {pk.device_name}
                              </span>
                              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-white border border-[#E4DDD0] text-[#5C6560]">
                                签名计数: {pk.sign_count}
                              </span>
                              {pk.backup_state && (
                                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-[#3B6E8C]/12 text-[#3B6E8C] font-medium">
                                  云同步
                                </span>
                              )}
                            </div>
                          )}
                          <div className="text-xs text-[#8C948F] mt-1">
                            绑定于 {fmtTime(pk.created_at)} · 最近使用 {fmtTime(pk.last_used_at)}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 self-end sm:self-center">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingPkId(pk.id);
                            setEditingPkName(pk.device_name);
                          }}
                          className="p-2 rounded-full bg-white hover:bg-[#F2EDE4] border border-[#E4DDD0] text-[#5C6560] hover:text-[#1E2421] transition cursor-pointer"
                          title="重命名"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeletePasskey(pk.id)}
                          className="p-2 rounded-full bg-[#C85A32]/10 hover:bg-[#C85A32]/20 text-[#C85A32] transition cursor-pointer"
                          title="删除"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {section === 'credentials' && (
            <div className="space-y-6">
              {/* Change Password */}
              <div className="paper-card rounded-3xl p-6 sm:p-7">
                <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                  PASSWORD
                </div>
                <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5 mb-5">
                  {me.has_password ? '修改登录密码' : '设置初始登录密码'}
                </h2>
                <form onSubmit={handleChangePassword} className="space-y-4 max-w-md">
                  {me.has_password && (
                    <div>
                      <label className="block text-xs font-medium text-[#5C6560] mb-1.5">原密码</label>
                      <input
                        type="password"
                        value={oldPassword}
                        onChange={(e) => setOldPassword(e.target.value)}
                        required
                        className="editorial-input px-3.5 py-2.5 text-sm"
                      />
                    </div>
                  )}
                  <div>
                    <label className="block text-xs font-medium text-[#5C6560] mb-1.5">
                      新密码（至少 8 位）
                    </label>
                    <input
                      type="password"
                      minLength={8}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      required
                      className="editorial-input px-3.5 py-2.5 text-sm"
                    />
                  </div>
                  <label className="flex items-center gap-2 text-xs text-[#5C6560] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={kickAll}
                      onChange={(e) => setKickAll(e.target.checked)}
                      className="rounded border-[#D9CFC0] accent-[#2F5D50]"
                    />
                    修改密码后强制退出所有在线设备
                  </label>
                  <button
                    type="submit"
                    className="px-5 py-2.5 rounded-full bg-[#C85A32] hover:bg-[#B24C27] text-white text-sm font-medium shadow-sm transition cursor-pointer"
                  >
                    保存密码
                  </button>
                </form>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* Bind Phone */}
                <div className="paper-card rounded-3xl p-6 sm:p-7">
                  <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                    MOBILE PHONE
                  </div>
                  <h2 className="font-serif-editorial text-lg font-bold text-[#1E2421] mt-0.5 mb-1">
                    绑定 / 换绑手机号
                  </h2>
                  <p className="text-xs text-[#8C948F] mb-4">当前：{user.phone || '未绑定'}</p>
                  <form onSubmit={handleBindPhone} className="space-y-3">
                    <input
                      value={bindPhone}
                      onChange={(e) => setBindPhone(e.target.value)}
                      placeholder="13800138000 或 +8613800138000"
                      required
                      className="editorial-input px-3.5 py-2.5 text-sm"
                    />
                    <div className="flex gap-2">
                      <input
                        value={bindPhoneCode}
                        onChange={(e) => setBindPhoneCode(e.target.value)}
                        maxLength={6}
                        placeholder="短信验证码"
                        required
                        className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                      />
                      <button
                        type="button"
                        disabled={phoneCd.active}
                        onClick={handleSendBindSMS}
                        className="px-3.5 rounded-xl bg-[#FAF8F4] hover:bg-[#F2EDE4] disabled:opacity-50 border border-[#D9CFC0] text-xs font-medium text-[#3A433E] whitespace-nowrap transition cursor-pointer"
                      >
                        {phoneCd.active ? `${phoneCd.remaining}s` : '获取验证码'}
                      </button>
                    </div>
                    <button
                      type="submit"
                      className="w-full py-2.5 rounded-full bg-[#2F5D50] hover:bg-[#244A3F] text-white text-sm font-medium shadow-sm transition cursor-pointer"
                    >
                      确认绑定手机号
                    </button>
                  </form>
                </div>

                {/* Bind Email */}
                <div className="paper-card rounded-3xl p-6 sm:p-7">
                  <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                    EMAIL ADDRESS
                  </div>
                  <h2 className="font-serif-editorial text-lg font-bold text-[#1E2421] mt-0.5 mb-1">
                    绑定 / 换绑邮箱
                  </h2>
                  <p className="text-xs text-[#8C948F] mb-4">当前：{user.email || '未绑定'}</p>
                  <form onSubmit={handleBindEmail} className="space-y-3">
                    <input
                      type="email"
                      value={bindEmail}
                      onChange={(e) => setBindEmail(e.target.value)}
                      placeholder="you@example.com"
                      required
                      className="editorial-input px-3.5 py-2.5 text-sm"
                    />
                    <div className="flex gap-2">
                      <input
                        value={bindEmailCode}
                        onChange={(e) => setBindEmailCode(e.target.value)}
                        maxLength={6}
                        placeholder="邮箱验证码"
                        required
                        className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                      />
                      <button
                        type="button"
                        disabled={emailCd.active}
                        onClick={handleSendBindEmail}
                        className="px-3.5 rounded-xl bg-[#FAF8F4] hover:bg-[#F2EDE4] disabled:opacity-50 border border-[#D9CFC0] text-xs font-medium text-[#3A433E] whitespace-nowrap transition cursor-pointer"
                      >
                        {emailCd.active ? `${emailCd.remaining}s` : '获取验证码'}
                      </button>
                    </div>
                    <button
                      type="submit"
                      className="w-full py-2.5 rounded-full bg-[#2F5D50] hover:bg-[#244A3F] text-white text-sm font-medium shadow-sm transition cursor-pointer"
                    >
                      确认绑定邮箱
                    </button>
                  </form>
                </div>
              </div>
            </div>
          )}

          {section === 'sessions' && (
            <div className="paper-card rounded-3xl p-6 sm:p-7 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
                <div>
                  <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                    ACTIVE SESSIONS
                  </div>
                  <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                    当前在线设备
                  </h2>
                  <p className="text-xs text-[#5C6560] mt-1">
                    下线任意设备后，该设备在所有同域子系统中的会话会立即失效
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleLogoutAll}
                  className="px-4 py-2 rounded-full bg-[#C85A32]/10 hover:bg-[#C85A32]/15 border border-[#C85A32]/25 text-[#C85A32] text-xs font-medium transition cursor-pointer self-start sm:self-auto"
                >
                  踢出全部设备
                </button>
              </div>
              <div className="space-y-3">
                {sessions.map((s) => (
                  <div
                    key={s.session_id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-2xl bg-[#FAF8F4] border border-[#E8E1D5] px-4 py-4"
                  >
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm text-[#1E2421]">
                          {parseUASummary(s.user_agent)}
                        </span>
                        <span className="text-xs text-[#5C6560] font-mono">{s.ip || '未知 IP'}</span>
                        <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-white border border-[#E4DDD0] text-[#5C6560]">
                          {s.auth_method}
                        </span>
                        {s.current && (
                          <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-[#2F5D50]/12 text-[#2F5D50] font-medium">
                            当前会话
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[#8C948F] mt-1.5">
                        登录于 {fmtTime(s.created_at)} · 最近活跃 {fmtTime(s.last_active_at)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(s.session_id)}
                      className="px-3.5 py-1.5 rounded-full bg-white hover:bg-[#C85A32]/10 hover:text-[#C85A32] hover:border-[#C85A32]/30 border border-[#D9CFC0] text-[#3A433E] text-xs font-medium transition cursor-pointer self-end sm:self-center"
                    >
                      下线
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {section === 'audits' && (
            <div className="paper-card rounded-3xl p-6 sm:p-7">
              <div className="mb-5">
                <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                  AUDIT TRAIL
                </div>
                <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                  最近安全活动
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[#E8E1D5] text-xs text-[#8C948F]">
                      <th className="py-3 pr-4 font-medium">时间</th>
                      <th className="py-3 pr-4 font-medium">事件</th>
                      <th className="py-3 pr-4 font-medium">方式</th>
                      <th className="py-3 font-medium">IP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EFE9DE]">
                    {audits.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-10 text-center text-[#8C948F] text-xs">
                          暂无安全活动记录
                        </td>
                      </tr>
                    ) : (
                      audits.map((log) => (
                        <tr key={log.id} className="text-[#5C6560] text-xs hover:bg-[#FAF8F4] transition">
                          <td className="py-3.5 pr-4 whitespace-nowrap">{fmtTime(log.created_at)}</td>
                          <td className="py-3.5 pr-4 font-medium text-[#1E2421]">{log.event_type}</td>
                          <td className="py-3.5 pr-4">
                            <span className="px-2.5 py-0.5 rounded-full bg-[#F2EDE4] text-[#2F5D50] font-medium">
                              {log.auth_method}
                            </span>
                          </td>
                          <td className="py-3.5 font-mono text-[#8C948F]">{log.ip || '-'}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

function StatMetricCard({
  label,
  value,
  unit,
  icon,
  accent,
  onClick,
}: {
  label: string;
  value: string;
  unit?: string;
  icon: React.ReactNode;
  accent: 'ink' | 'pine' | 'amber' | 'terracotta';
  onClick: () => void;
}) {
  const valueColor =
    accent === 'terracotta'
      ? 'text-[#C85A32]'
      : accent === 'pine'
        ? 'text-[#2F5D50]'
        : accent === 'amber'
          ? 'text-[#C98F2C]'
          : 'text-[#1E2421]';

  return (
    <button
      type="button"
      onClick={onClick}
      className="group text-left rounded-2xl border border-[#E8E1D5] bg-white px-4 py-3.5 shadow-[0_10px_28px_-22px_rgba(30,36,33,0.3)] hover:border-[#D5C9B6] transition cursor-pointer"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-[#8C948F]">{label}</span>
        <span className="opacity-85 group-hover:scale-105 transition-transform">{icon}</span>
      </div>
      <div className="mt-2 flex items-baseline gap-1">
        <span className={`font-serif-editorial text-2xl font-bold leading-none ${valueColor}`}>
          {value}
        </span>
        {unit && <span className="text-xs text-[#8C948F]">{unit}</span>}
      </div>
    </button>
  );
}

function InfoTile({
  icon,
  title,
  value,
  ok,
  actionLabel,
  onAction,
}: {
  icon: React.ReactNode;
  title: string;
  value: string;
  ok: boolean;
  actionLabel: string;
  onAction: () => void;
}) {
  return (
    <div className="rounded-2xl bg-[#FAF8F4] border border-[#E8E1D5] p-4 flex flex-col justify-between gap-3.5 hover:border-[#D9CFC0] transition">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 text-sm font-semibold text-[#1E2421]">
          <div className="flex h-8 w-8 items-center justify-center rounded-full bg-white border border-[#E8E1D5]">
            {icon}
          </div>
          <span>{title}</span>
        </div>
        <span
          className={`text-[11px] font-medium px-2.5 py-0.5 rounded-full ${
            ok
              ? 'bg-[#2F5D50]/12 text-[#2F5D50]'
              : 'bg-[#C98F2C]/15 text-[#9C6C1B]'
          }`}
        >
          {ok ? '已启用' : '待完善'}
        </span>
      </div>
      <div className="flex items-center justify-between gap-2 pt-1">
        <span className="text-xs text-[#5C6560] truncate">{value}</span>
        <button
          type="button"
          onClick={onAction}
          className="text-xs text-[#C85A32] hover:text-[#A94724] font-medium whitespace-nowrap cursor-pointer"
        >
          {actionLabel} →
        </button>
      </div>
    </div>
  );
}
