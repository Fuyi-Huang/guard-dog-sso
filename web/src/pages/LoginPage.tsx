import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  KeyRound,
  Smartphone,
  Mail,
  Fingerprint,
  Lock,
  User as UserIcon,
  ArrowRight,
  Loader2,
  Eye,
  EyeOff,
  ChevronLeft,
} from 'lucide-react';
import { authApi } from '../lib/api';
import { prepareRequestOptions, serializeAssertionCredential } from '../lib/webauthn';
import { BrandLogo } from '../components/BrandLogo';
import { useToast } from '../components/Toast';
import { useCooldown } from '../hooks/useCooldown';

type ViewMode = 'password' | 'sms' | 'email' | 'register' | 'reset';

export function LoginPage() {
  const [searchParams] = useSearchParams();
  const redirect = searchParams.get('redirect') || '';
  const { notify } = useToast();

  const [mode, setMode] = useState<ViewMode>('password');
  const [submitting, setSubmitting] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [showPwd, setShowPwd] = useState(false);

  // Password login
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');

  // SMS login
  const [smsPhone, setSmsPhone] = useState('');
  const [smsCode, setSmsCode] = useState('');
  const smsCd = useCooldown(60);

  // Email login
  const [emailAddr, setEmailAddr] = useState('');
  const [emailCode, setEmailCode] = useState('');
  const emailCd = useCooldown(60);

  // Register
  const [regUsername, setRegUsername] = useState('');
  const [regNickname, setRegNickname] = useState('');
  const [regPassword, setRegPassword] = useState('');

  // Reset password
  const [resetChannel, setResetChannel] = useState<'sms' | 'email'>('sms');
  const [resetTarget, setResetTarget] = useState('');
  const [resetCode, setResetCode] = useState('');
  const [resetNewPwd, setResetNewPwd] = useState('');
  const resetCd = useCooldown(60);

  const conditionalAbortRef = useRef<AbortController | null>(null);

  const navigateAfterLogin = (targetUrl?: string) => {
    window.location.href = targetUrl || '/security';
  };

  // Seamless SSO: if already authenticated, immediately jump to the server-validated redirect target.
  useEffect(() => {
    let active = true;
    const checkExisting = async () => {
      try {
        const res = await authApi.checkSession(redirect);
        if (active && res.authenticated) {
          navigateAfterLogin(res.redirect);
        }
      } catch {
        // Ignore network errors and allow normal login
      }
    };
    void checkExisting();
    return () => {
      active = false;
    };
  }, [redirect]);

  // Trigger Passkey Conditional UI (autofill on username input) when supported.
  useEffect(() => {
    let active = true;
    const startConditional = async () => {
      if (!window.PublicKeyCredential || !PublicKeyCredential.isConditionalMediationAvailable) {
        return;
      }
      try {
        const available = await PublicKeyCredential.isConditionalMediationAvailable();
        if (!available || !active) return;

        const { challenge_id, options } = await authApi.passkeyLoginOptions();
        if (!active) return;

        const controller = new AbortController();
        conditionalAbortRef.current = controller;
        const assertion = (await navigator.credentials.get({
          publicKey: prepareRequestOptions(options.publicKey),
          mediation: 'conditional',
          signal: controller.signal,
        })) as PublicKeyCredential | null;

        if (!assertion || !active) return;
        const data = await authApi.passkeyLoginVerify({
          challenge_id,
          credential: serializeAssertionCredential(assertion),
          redirect,
        });
        navigateAfterLogin(data.redirect);
      } catch {
        // Ignore silent abort / cancellation in conditional UI
      }
    };
    void startConditional();
    return () => {
      active = false;
      conditionalAbortRef.current?.abort();
    };
  }, [redirect]);

  const handlePasskeyLogin = async () => {
    if (!window.PublicKeyCredential) {
      notify('当前浏览器不支持 Passkey / WebAuthn', 'error');
      return;
    }
    conditionalAbortRef.current?.abort();
    conditionalAbortRef.current = null;
    setPasskeyLoading(true);
    try {
      const { challenge_id, options } = await authApi.passkeyLoginOptions();
      const assertion = (await navigator.credentials.get({
        publicKey: prepareRequestOptions(options.publicKey),
      })) as PublicKeyCredential | null;
      if (!assertion) return;

      const data = await authApi.passkeyLoginVerify({
        challenge_id,
        credential: serializeAssertionCredential(assertion),
        redirect,
      });
      notify('Passkey 验证通过，正在跳转...', 'success');
      navigateAfterLogin(data.redirect);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passkey 验证取消或失败';
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        notify(msg, 'error');
      }
    } finally {
      setPasskeyLoading(false);
    }
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const data = await authApi.loginPassword({ identifier, password, redirect });
      navigateAfterLogin(data.redirect);
    } catch (err) {
      notify(err instanceof Error ? err.message : '登录失败', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendSMS = async () => {
    if (!smsPhone.trim()) {
      notify('请先输入手机号', 'error');
      return;
    }
    try {
      const res = await authApi.sendSMS(smsPhone, 'login');
      smsCd.start(res.cooldown_seconds || 60);
      notify('短信验证码已发送，请注意查收', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '短信发送失败', 'error');
    }
  };

  const handleSMSSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const data = await authApi.loginSMS({ phone: smsPhone, code: smsCode, redirect });
      navigateAfterLogin(data.redirect);
    } catch (err) {
      notify(err instanceof Error ? err.message : '登录失败', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendEmail = async () => {
    if (!emailAddr.trim()) {
      notify('请先输入邮箱地址', 'error');
      return;
    }
    try {
      const res = await authApi.sendEmail(emailAddr, 'login');
      emailCd.start(res.cooldown_seconds || 60);
      notify('邮箱验证码已发送，请查收邮件', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '邮件发送失败', 'error');
    }
  };

  const handleEmailSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const data = await authApi.loginEmail({ email: emailAddr, code: emailCode, redirect });
      navigateAfterLogin(data.redirect);
    } catch (err) {
      notify(err instanceof Error ? err.message : '登录失败', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const data = await authApi.register({
        username: regUsername,
        nickname: regNickname,
        password: regPassword,
        redirect,
      });
      notify('注册成功，正在进入...', 'success');
      navigateAfterLogin(data.redirect);
    } catch (err) {
      notify(err instanceof Error ? err.message : '注册失败', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendResetCode = async () => {
    if (!resetTarget.trim()) {
      notify('请先输入手机号或邮箱', 'error');
      return;
    }
    try {
      if (resetChannel === 'sms') {
        const res = await authApi.sendSMS(resetTarget, 'reset');
        resetCd.start(res.cooldown_seconds || 60);
      } else {
        const res = await authApi.sendEmail(resetTarget, 'reset');
        resetCd.start(res.cooldown_seconds || 60);
      }
      notify('重置验证码已发送', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '验证码发送失败', 'error');
    }
  };

  const handleResetSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await authApi.resetPassword({
        channel: resetChannel,
        target: resetTarget,
        code: resetCode,
        new_password: resetNewPwd,
      });
      notify('密码已重置，请使用新密码登录', 'success');
      setMode('password');
      setResetCode('');
      setResetNewPwd('');
    } catch (err) {
      notify(err instanceof Error ? err.message : '重置失败', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const isPrimaryTab = mode === 'password' || mode === 'sms' || mode === 'email';

  return (
    <div className="min-h-screen paper-grain flex flex-col">
      {/* Subtle Top Bar matching warm editorial header */}
      <header className="sticky top-0 z-20 border-b border-[#E8E1D5]/90 bg-[#FAF8F4]/90 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <BrandLogo />
          <div className="hidden sm:inline-flex items-center gap-2 rounded-full border border-[#E4DDD0] bg-white px-3 py-1 text-[11px] font-medium text-[#5C6560]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#2F5D50]" />
            同域统一认证 · Argon2id + WebAuthn
          </div>
        </div>
      </header>

      <main className="flex-1 flex flex-col justify-center items-center px-4 py-10 sm:py-14">
        <div className="w-full max-w-[460px]">
          {/* Editorial Intro */}
          <div className="mb-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#E4DDD0] bg-white px-3 py-1 text-[11px] font-medium text-[#5C6560] mb-3.5">
              <span className="h-1.5 w-1.5 rounded-full bg-[#2F5D50]" />
              {mode === 'register'
                ? 'NEW ACCOUNT · 创建统一身份'
                : mode === 'reset'
                  ? 'PASSWORD RECOVERY · 安全找回'
                  : 'IDENTITY PORTAL · 一次登录全站通行'}
            </div>

            {isPrimaryTab ? (
              <>
                <h1 className="font-serif-editorial text-3xl sm:text-[34px] font-bold tracking-tight text-[#1E2421] leading-tight">
                  欢迎回来
                </h1>
                <p className="text-sm text-[#5C6560] mt-1.5 leading-relaxed">
                  一次安全登录，无缝通行同域下所有受信任子系统。
                </p>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => setMode('password')}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[#5C6560] hover:text-[#2F5D50] transition mb-2.5 cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  返回登录
                </button>
                <h1 className="font-serif-editorial text-3xl sm:text-[34px] font-bold tracking-tight text-[#1E2421] leading-tight">
                  {mode === 'register' ? '创建新账号' : '找回并重置密码'}
                </h1>
                <p className="text-sm text-[#5C6560] mt-1.5 leading-relaxed">
                  {mode === 'register'
                    ? '注册后可在安全中心绑定手机号、邮箱与 Passkey。'
                    : '通过已验证的手机号或邮箱验证码安全重置密码。'}
                </p>
              </>
            )}
          </div>

          {/* Main Paper Card */}
          <div className="paper-card rounded-3xl p-6 sm:p-8">
            {isPrimaryTab && (
              <div className="grid grid-cols-3 gap-1 p-1 rounded-full bg-[#FAF8F4] border border-[#E4DDD0] mb-6">
                {(
                  [
                    { id: 'password', label: '账号密码', icon: KeyRound },
                    { id: 'sms', label: '手机登录', icon: Smartphone },
                    { id: 'email', label: '邮箱登录', icon: Mail },
                  ] as const
                ).map(({ id, label, icon: Icon }) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setMode(id)}
                    className={`flex items-center justify-center gap-1.5 py-2 rounded-full text-xs font-medium transition cursor-pointer ${
                      mode === id
                        ? 'bg-[#1E2421] text-white shadow-sm'
                        : 'text-[#5A635E] hover:text-[#1E2421]'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    {label}
                  </button>
                ))}
              </div>
            )}

            {/* Password form */}
            {mode === 'password' && (
              <form onSubmit={handlePasswordSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">
                    用户名 / 手机号 / 邮箱
                  </label>
                  <div className="relative">
                    <UserIcon className="w-4 h-4 text-[#8C948F] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      autoComplete="username webauthn"
                      placeholder="请输入账号标识"
                      required
                      className="editorial-input pl-10 pr-3.5 py-2.5 text-sm"
                    />
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-medium text-[#5C6560]">密码</label>
                    <button
                      type="button"
                      onClick={() => setMode('reset')}
                      className="text-xs font-medium text-[#C85A32] hover:text-[#A94724] transition cursor-pointer"
                    >
                      忘记密码？
                    </button>
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-[#8C948F] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type={showPwd ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="current-password"
                      placeholder="请输入密码"
                      required
                      className="editorial-input pl-10 pr-10 py-2.5 text-sm"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPwd((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-[#8C948F] hover:text-[#1E2421] transition cursor-pointer"
                      tabIndex={-1}
                    >
                      {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full flex items-center justify-center gap-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white font-medium text-sm py-2.5 shadow-sm transition cursor-pointer mt-1"
                >
                  {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                  <span>立即登录</span>
                  {!submitting && <ArrowRight className="w-4 h-4" />}
                </button>
              </form>
            )}

            {/* SMS form */}
            {mode === 'sms' && (
              <form onSubmit={handleSMSSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">手机号</label>
                  <div className="relative">
                    <Smartphone className="w-4 h-4 text-[#8C948F] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      value={smsPhone}
                      onChange={(e) => setSmsPhone(e.target.value)}
                      placeholder="13800138000 或 +8613800138000"
                      required
                      className="editorial-input pl-10 pr-3.5 py-2.5 text-sm"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">短信验证码</label>
                  <div className="flex gap-2">
                    <input
                      value={smsCode}
                      onChange={(e) => setSmsCode(e.target.value)}
                      placeholder="6 位数字验证码"
                      maxLength={6}
                      required
                      className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                    />
                    <button
                      type="button"
                      disabled={smsCd.active}
                      onClick={handleSendSMS}
                      className="px-4 rounded-xl bg-[#FAF8F4] hover:bg-[#F2EDE4] disabled:opacity-50 border border-[#D9CFC0] text-xs font-medium text-[#3A433E] whitespace-nowrap transition cursor-pointer"
                    >
                      {smsCd.active ? `${smsCd.remaining}s` : '获取验证码'}
                    </button>
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full flex items-center justify-center gap-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white font-medium text-sm py-2.5 shadow-sm transition cursor-pointer"
                >
                  {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>验证码登录</span>
                </button>
              </form>
            )}

            {/* Email form */}
            {mode === 'email' && (
              <form onSubmit={handleEmailSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">邮箱地址</label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-[#8C948F] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="email"
                      value={emailAddr}
                      onChange={(e) => setEmailAddr(e.target.value)}
                      placeholder="you@example.com"
                      required
                      className="editorial-input pl-10 pr-3.5 py-2.5 text-sm"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">邮箱验证码</label>
                  <div className="flex gap-2">
                    <input
                      value={emailCode}
                      onChange={(e) => setEmailCode(e.target.value)}
                      placeholder="6 位数字验证码"
                      maxLength={6}
                      required
                      className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                    />
                    <button
                      type="button"
                      disabled={emailCd.active}
                      onClick={handleSendEmail}
                      className="px-4 rounded-xl bg-[#FAF8F4] hover:bg-[#F2EDE4] disabled:opacity-50 border border-[#D9CFC0] text-xs font-medium text-[#3A433E] whitespace-nowrap transition cursor-pointer"
                    >
                      {emailCd.active ? `${emailCd.remaining}s` : '获取验证码'}
                    </button>
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full flex items-center justify-center gap-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white font-medium text-sm py-2.5 shadow-sm transition cursor-pointer"
                >
                  {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>邮箱登录</span>
                </button>
              </form>
            )}

            {/* Register form */}
            {mode === 'register' && (
              <form onSubmit={handleRegisterSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">用户名</label>
                  <input
                    value={regUsername}
                    onChange={(e) => setRegUsername(e.target.value)}
                    placeholder="3-32 位字母、数字、下划线或短横线"
                    required
                    className="editorial-input px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">昵称（可选）</label>
                  <input
                    value={regNickname}
                    onChange={(e) => setRegNickname(e.target.value)}
                    placeholder="展示名称"
                    className="editorial-input px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">密码（至少 8 位）</label>
                  <input
                    type="password"
                    minLength={8}
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="请设置高强度密码"
                    required
                    className="editorial-input px-3.5 py-2.5 text-sm"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full flex items-center justify-center gap-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white font-medium text-sm py-2.5 shadow-sm transition cursor-pointer"
                >
                  {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>注册并进入</span>
                </button>
              </form>
            )}

            {/* Reset password form */}
            {mode === 'reset' && (
              <form onSubmit={handleResetSubmit} className="space-y-4">
                <div className="grid grid-cols-2 gap-1 p-1 rounded-full bg-[#FAF8F4] border border-[#E4DDD0]">
                  {(['sms', 'email'] as const).map((ch) => (
                    <button
                      key={ch}
                      type="button"
                      onClick={() => setResetChannel(ch)}
                      className={`py-2 rounded-full text-xs font-medium transition cursor-pointer ${
                        resetChannel === ch
                          ? 'bg-[#1E2421] text-white shadow-sm'
                          : 'text-[#5A635E] hover:text-[#1E2421]'
                      }`}
                    >
                      {ch === 'sms' ? '通过手机号验证' : '通过邮箱验证'}
                    </button>
                  ))}
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">
                    {resetChannel === 'sms' ? '已绑定手机号' : '已绑定邮箱'}
                  </label>
                  <input
                    value={resetTarget}
                    onChange={(e) => setResetTarget(e.target.value)}
                    placeholder={resetChannel === 'sms' ? '13800138000' : 'you@example.com'}
                    required
                    className="editorial-input px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">验证码</label>
                  <div className="flex gap-2">
                    <input
                      value={resetCode}
                      onChange={(e) => setResetCode(e.target.value)}
                      maxLength={6}
                      placeholder="6 位验证码"
                      required
                      className="editorial-input flex-1 px-3.5 py-2.5 text-sm"
                    />
                    <button
                      type="button"
                      disabled={resetCd.active}
                      onClick={handleSendResetCode}
                      className="px-4 rounded-xl bg-[#FAF8F4] hover:bg-[#F2EDE4] disabled:opacity-50 border border-[#D9CFC0] text-xs font-medium text-[#3A433E] whitespace-nowrap transition cursor-pointer"
                    >
                      {resetCd.active ? `${resetCd.remaining}s` : '获取验证码'}
                    </button>
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1.5">新密码（至少 8 位）</label>
                  <input
                    type="password"
                    minLength={8}
                    value={resetNewPwd}
                    onChange={(e) => setResetNewPwd(e.target.value)}
                    placeholder="请输入新密码"
                    required
                    className="editorial-input px-3.5 py-2.5 text-sm"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full flex items-center justify-center gap-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] disabled:opacity-60 text-white font-medium text-sm py-2.5 shadow-sm transition cursor-pointer"
                >
                  {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>确认重置密码</span>
                </button>
              </form>
            )}

            {/* Passkey quick login */}
            {isPrimaryTab && (
              <>
                <div className="relative my-6">
                  <div className="absolute inset-0 flex items-center">
                    <div className="w-full border-t border-[#E8E1D5]" />
                  </div>
                  <div className="relative flex justify-center text-xs">
                    <span className="bg-white px-3 text-[#8C948F]">或使用无密码通行密钥</span>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={passkeyLoading}
                  onClick={handlePasskeyLogin}
                  className="w-full flex items-center justify-center gap-2.5 rounded-full bg-white hover:bg-[#FAF8F4] border border-[#D9CFC0] text-[#1E2421] font-medium text-sm py-2.5 transition cursor-pointer"
                >
                  {passkeyLoading ? (
                    <Loader2 className="w-4 h-4 animate-spin text-[#2F5D50]" />
                  ) : (
                    <Fingerprint className="w-4 h-4 text-[#2F5D50]" />
                  )}
                  <span>使用 Passkey / 生物识别登录</span>
                </button>

                <div className="mt-6 text-center text-xs text-[#5C6560]">
                  还没有账号？
                  <button
                    type="button"
                    onClick={() => setMode('register')}
                    className="ml-1 text-[#2F5D50] hover:text-[#1E2421] font-semibold transition cursor-pointer"
                  >
                    立即注册 →
                  </button>
                </div>
              </>
            )}
          </div>

          <p className="text-center text-xs text-[#8C948F] mt-6">
            受 Guard Dog SSO 同域会话保护 · Argon2id + WebAuthn FIDO2
          </p>
        </div>
      </main>
    </div>
  );
}
