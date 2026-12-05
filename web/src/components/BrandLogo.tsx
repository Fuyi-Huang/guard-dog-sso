import { ShieldCheck } from 'lucide-react';

export function BrandLogo({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-2xl bg-[#2F5D50] text-[#FAF8F4] shadow-sm">
        <ShieldCheck className="w-[18px] h-[18px]" strokeWidth={2.1} />
      </div>
      <div className="leading-tight">
        <div className="flex items-baseline gap-2">
          <span className="font-serif-editorial text-lg font-bold tracking-tight text-[#1E2421]">
            Guard Dog
          </span>
          <span className="text-[10px] font-medium uppercase tracking-[0.18em] text-[#8C948F]">
            SSO
          </span>
        </div>
        {!compact && (
          <div className="text-[11px] text-[#7A827D] mt-0.5">
            统一身份认证与安全中心
          </div>
        )}
      </div>
    </div>
  );
}
