'use client';
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { isTheme, themeKey, type ThemeChoice } from '../lib/theme';
const Context = createContext<{ choice: ThemeChoice; select: (choice: ThemeChoice) => void }>({
  choice: 'system',
  select: () => {},
});
function apply(choice: ThemeChoice) {
  const theme =
    choice === 'system'
      ? window.matchMedia?.('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'
      : choice;
  document.documentElement.dataset.openpcTheme = theme;
  document.documentElement.classList.toggle('dark', theme !== 'light');
  document.documentElement.style.colorScheme = theme === 'light' ? 'light' : 'dark';
}
export function AppearanceProvider({ children }: { children: ReactNode }) {
  const [choice, setChoice] = useState<ThemeChoice>('system');
  useEffect(() => {
    let value: ThemeChoice = 'system';
    try {
      const saved = localStorage.getItem(themeKey);
      if (isTheme(saved)) value = saved;
    } catch {}
    setChoice(value);
    apply(value);
  }, []);
  useEffect(() => {
    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    const changed = () => {
      if (choice === 'system') apply('system');
    };
    const storage = (event: StorageEvent) => {
      if (event.key !== themeKey && event.key !== null) return;
      const value = isTheme(event.newValue) ? event.newValue : 'system';
      setChoice(value);
      apply(value);
    };
    media?.addEventListener('change', changed);
    window.addEventListener('storage', storage);
    return () => {
      media?.removeEventListener('change', changed);
      window.removeEventListener('storage', storage);
    };
  }, [choice]);
  const select = useCallback((value: ThemeChoice) => {
    setChoice(value);
    apply(value);
    try {
      localStorage.setItem(themeKey, value);
    } catch {}
  }, []);
  return <Context.Provider value={{ choice, select }}>{children}</Context.Provider>;
}
export function useAppearance() {
  return useContext(Context);
}
