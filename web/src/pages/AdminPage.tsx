import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Users,
  UserPlus,
  History,
  ArrowLeft,
  ShieldCheck,
  ShieldOff,
  Loader2,
  X,
} from 'lucide-react';
import { ApiError, authApi } from '../lib/api';
import type { AuditLogItem, User } from '../lib/types';
import { fmtTime } from '../lib/webauthn';
import { BrandLogo } from '../components/BrandLogo';
import { useToast } from '../components/Toast';

export function AdminPage() {
  const { notify } = useToast();
  const [loading, setLoading] = useState(true);
  const [users, setUsers] = useState<User[]>([]);
  const [total, setTotal] = useState(0);
  const [audits, setAudits] = useState<AuditLogItem[]>([]);
  const [showCreate, setShowCreate] = useState(false);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [nickname, setNickname] = useState('');
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  const [creating, setCreating] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [uRes, aRes] = await Promise.all([
        authApi.adminListUsers(50, 0),
        authApi.adminListAudits(50),
      ]);
      setUsers(uRes.users || []);
      setTotal(uRes.total || 0);
      setAudits(aRes.logs || []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        window.location.href = `/login?redirect=${encodeURIComponent(window.location.href)}`;
        return;
      }
      notify(err instanceof Error ? err.message : '加载管理数据失败', 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      await authApi.adminCreateUser({
        username,
        password,
        nickname,
        email: email || undefined,
        phone: phone || undefined,
      });
      setUsername('');
      setPassword('');
      setNickname('');
      setEmail('');
      setPhone('');
      setShowCreate(false);
      notify('用户创建成功', 'success');
      await loadData();
    } catch (err) {
      notify(err instanceof Error ? err.message : '创建用户失败', 'error');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleStatus = async (u: User) => {
    const nextStatus = u.status === 'active' ? 'disabled' : 'active';
    try {
      await authApi.adminUpdateUserStatus(u.id, nextStatus);
      notify(nextStatus === 'disabled' ? '已禁用账号并强制踢下线' : '已恢复账号启用', 'success');
      await loadData();
    } catch (err) {
      notify(err instanceof Error ? err.message : '更新状态失败', 'error');
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen paper-grain flex items-center justify-center text-[#5C6560] gap-2.5 text-sm">
        <Loader2 className="w-5 h-5 animate-spin text-[#2F5D50]" />
        <span>正在加载管理后台...</span>
      </div>
    );
  }

  const activeCount = users.filter((u) => u.status === 'active').length;

  return (
    <div className="min-h-screen paper-grain">
      <header className="sticky top-0 z-30 border-b border-[#E8E1D5]/90 bg-[#FAF8F4]/90 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
          <BrandLogo compact />
          <div className="flex items-center gap-2">
            <Link
              to="/security"
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-white hover:bg-[#F5F1E8] border border-[#D9CFC0] text-[#3A433E] text-xs font-medium transition"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              返回个人安全中心
            </Link>
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-[#C85A32] hover:bg-[#B24C27] text-white text-xs font-medium shadow-sm transition cursor-pointer"
            >
              <UserPlus className="w-3.5 h-3.5" />
              新建用户
            </button>
          </div>
        </div>
      </header>

      <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 sm:py-10 space-y-8">
        {/* Hero + Metrics */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-end">
          <div className="lg:col-span-5 space-y-2.5">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#E4DDD0] bg-white px-3 py-1 text-[11px] font-medium text-[#5C6560]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#2F5D50]" />
              ADMIN CONSOLE · 全局权限与审计
            </div>
            <h1 className="font-serif-editorial text-3xl sm:text-[34px] font-bold tracking-tight text-[#1E2421] leading-tight">
              身份管理后台
            </h1>
            <p className="text-sm text-[#5C6560] leading-relaxed">
              统筹管理全站用户账号状态、创建新成员，并实时追踪全局认证审计记录。
            </p>
          </div>

          <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div className="rounded-2xl border border-[#E8E1D5] bg-white p-5 shadow-[0_10px_28px_-22px_rgba(30,36,33,0.3)]">
              <div className="text-xs text-[#8C948F] flex items-center justify-between">
                <span>总用户数</span>
                <Users className="w-4 h-4 text-[#2F5D50]" />
              </div>
              <div className="font-serif-editorial text-3xl font-bold text-[#1E2421] mt-2.5">
                {total}
              </div>
            </div>
            <div className="rounded-2xl border border-[#E8E1D5] bg-white p-5 shadow-[0_10px_28px_-22px_rgba(30,36,33,0.3)]">
              <div className="text-xs text-[#8C948F] flex items-center justify-between">
                <span>当前页活跃账号</span>
                <ShieldCheck className="w-4 h-4 text-[#2F5D50]" />
              </div>
              <div className="font-serif-editorial text-3xl font-bold text-[#2F5D50] mt-2.5">
                {activeCount}
              </div>
            </div>
            <div className="rounded-2xl border border-[#E8E1D5] bg-white p-5 shadow-[0_10px_28px_-22px_rgba(30,36,33,0.3)]">
              <div className="text-xs text-[#8C948F] flex items-center justify-between">
                <span>最近审计事件</span>
                <History className="w-4 h-4 text-[#C85A32]" />
              </div>
              <div className="font-serif-editorial text-3xl font-bold text-[#C85A32] mt-2.5">
                {audits.length}
              </div>
            </div>
          </div>
        </section>

        {/* Users Table */}
        <div className="paper-card rounded-3xl p-6 sm:p-7">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 mb-5">
            <div>
              <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                DIRECTORY
              </div>
              <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                用户管理
              </h2>
              <p className="text-xs text-[#5C6560] mt-1">
                禁用账号后会立即失效其全部全站会话
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[#1E2421] hover:bg-[#2F5D50] text-white text-xs font-medium shadow-sm transition cursor-pointer self-start sm:self-auto"
            >
              <UserPlus className="w-3.5 h-3.5" />
              新建用户
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[#E8E1D5] text-xs text-[#8C948F]">
                  <th className="py-3 pr-4 font-medium">UID</th>
                  <th className="py-3 pr-4 font-medium">用户名 / 昵称</th>
                  <th className="py-3 pr-4 font-medium">手机号</th>
                  <th className="py-3 pr-4 font-medium">邮箱</th>
                  <th className="py-3 pr-4 font-medium">角色</th>
                  <th className="py-3 pr-4 font-medium">状态</th>
                  <th className="py-3 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFE9DE] text-xs">
                {users.map((u) => (
                  <tr key={u.id} className="text-[#5C6560] hover:bg-[#FAF8F4] transition">
                    <td className="py-3.5 pr-4 font-mono text-[#8C948F]">{u.id}</td>
                    <td className="py-3.5 pr-4">
                      <div className="font-semibold text-[#1E2421]">{u.username || '-'}</div>
                      <div className="text-[#8C948F] mt-0.5">{u.nickname || '-'}</div>
                    </td>
                    <td className="py-3.5 pr-4">{u.phone || '-'}</td>
                    <td className="py-3.5 pr-4">{u.email || '-'}</td>
                    <td className="py-3.5 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {(u.roles || []).map((role) => (
                          <span
                            key={role}
                            className="px-2 py-0.5 rounded-full bg-[#F2EDE4] text-[#5C6560] text-[11px]"
                          >
                            {role}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3.5 pr-4">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                          u.status === 'active'
                            ? 'bg-[#2F5D50]/12 text-[#2F5D50]'
                            : 'bg-[#C85A32]/12 text-[#C85A32]'
                        }`}
                      >
                        {u.status}
                      </span>
                    </td>
                    <td className="py-3.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleToggleStatus(u)}
                        className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-xs font-medium transition cursor-pointer ${
                          u.status === 'active'
                            ? 'bg-[#C85A32]/10 hover:bg-[#C85A32]/20 text-[#C85A32]'
                            : 'bg-[#2F5D50]/12 hover:bg-[#2F5D50]/20 text-[#2F5D50]'
                        }`}
                      >
                        {u.status === 'active' ? (
                          <>
                            <ShieldOff className="w-3.5 h-3.5" /> 禁用并踢出
                          </>
                        ) : (
                          <>
                            <ShieldCheck className="w-3.5 h-3.5" /> 恢复启用
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Global Audit Logs */}
        <div className="paper-card rounded-3xl p-6 sm:p-7">
          <div className="mb-5">
            <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
              GLOBAL AUDIT LOGS
            </div>
            <h2 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
              全局安全审计日志（最近 50 条）
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E8E1D5] text-[#8C948F]">
                  <th className="py-3 pr-4 font-medium">时间</th>
                  <th className="py-3 pr-4 font-medium">UID</th>
                  <th className="py-3 pr-4 font-medium">事件</th>
                  <th className="py-3 pr-4 font-medium">认证方式</th>
                  <th className="py-3 font-medium">来源 IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFE9DE] text-[#5C6560]">
                {audits.map((log) => (
                  <tr key={log.id} className="hover:bg-[#FAF8F4] transition">
                    <td className="py-3 pr-4 whitespace-nowrap">{fmtTime(log.created_at)}</td>
                    <td className="py-3 pr-4 font-mono text-[#8C948F]">{log.user_id ?? '-'}</td>
                    <td className="py-3 pr-4 font-medium text-[#1E2421]">{log.event_type}</td>
                    <td className="py-3 pr-4">
                      <span className="px-2.5 py-0.5 rounded-full bg-[#F2EDE4] text-[#2F5D50] font-medium">
                        {log.auth_method}
                      </span>
                    </td>
                    <td className="py-3 font-mono text-[#8C948F]">{log.ip || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Create User Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-[#1E2421]/50 backdrop-blur-[2px]"
            onClick={() => setShowCreate(false)}
          />
          <div className="relative z-10 rounded-3xl border border-[#E8E1D5] bg-white p-6 sm:p-7 w-full max-w-md shadow-[0_24px_60px_-20px_rgba(30,36,33,0.45)]">
            <div className="flex items-start justify-between mb-5">
              <div>
                <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-[#8C948F]">
                  CREATE USER
                </div>
                <h3 className="font-serif-editorial text-xl font-bold text-[#1E2421] mt-0.5">
                  新建用户
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="p-1.5 rounded-full text-[#8C948F] hover:bg-[#FAF8F4] hover:text-[#1E2421] transition cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateUser} className="space-y-3.5">
              <div>
                <label className="block text-xs font-medium text-[#5C6560] mb-1">用户名 *</label>
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  className="editorial-input px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#5C6560] mb-1">
                  初始密码（至少 8 位）*
                </label>
                <input
                  type="password"
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  className="editorial-input px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#5C6560] mb-1">昵称</label>
                <input
                  value={nickname}
                  onChange={(e) => setNickname(e.target.value)}
                  className="editorial-input px-3 py-2 text-sm"
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1">手机号</label>
                  <input
                    value={phone}
                    onChange={(e) => setPhone(e.target.value)}
                    placeholder="可选"
                    className="editorial-input px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#5C6560] mb-1">邮箱</label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="可选"
                    className="editorial-input px-3 py-2 text-sm"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="px-4 py-2 rounded-full border border-[#D9CFC0] bg-white hover:bg-[#FAF8F4] text-[#3A433E] text-xs font-medium transition cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="inline-flex items-center gap-1.5 px-5 py-2 rounded-full bg-[#C85A32] hover:bg-[#B24C27] text-white text-xs font-medium shadow-sm transition cursor-pointer"
                >
                  {creating && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  确认创建
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
