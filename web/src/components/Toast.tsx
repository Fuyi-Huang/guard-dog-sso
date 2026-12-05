import React, { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertCircle, X } from 'lucide-react';

type ToastType = 'success' | 'error';

interface ToastItem {
  id: number;
  type: ToastType;
  message: string;
}

interface ToastContextValue {
  notify: (message: string, type?: ToastType) => void;
}

const ToastContext = createContext<ToastContextValue>({
  notify: () => {},
});

export function useToast() {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const remove = useCallback((id: number) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const notify = useCallback(
    (message: string, type: ToastType = 'success') => {
      const id = Date.now() + Math.random();
      setItems((prev) => [...prev, { id, type, message }]);
      window.setTimeout(() => remove(id), 4000);
    },
    [remove],
  );

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div className="fixed top-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none">
        {items.map((item) => (
          <div
            key={item.id}
            className={`pointer-events-auto flex items-start gap-2.5 rounded-2xl px-4 py-3 text-sm bg-white/95 backdrop-blur-md border shadow-[0_14px_32px_-18px_rgba(30,36,33,0.32)] transition-all ${
              item.type === 'success'
                ? 'border-[#2F5D50]/25 text-[#1E2421]'
                : 'border-[#C85A32]/30 text-[#1E2421]'
            }`}
          >
            <div
              className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full ${
                item.type === 'success'
                  ? 'bg-[#2F5D50]/12 text-[#2F5D50]'
                  : 'bg-[#C85A32]/12 text-[#C85A32]'
              }`}
            >
              {item.type === 'success' ? (
                <CheckCircle2 className="w-3.5 h-3.5" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5" />
              )}
            </div>
            <span className="flex-1 leading-snug text-[13px] text-[#1E2421]">{item.message}</span>
            <button
              type="button"
              onClick={() => remove(item.id)}
              className="text-[#8C948F] hover:text-[#1E2421] transition cursor-pointer"
              aria-label="关闭通知"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
