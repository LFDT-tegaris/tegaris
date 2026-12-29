export const themeKey = 'openpc:appearance:v1';
export const themes = ['light', 'dim', 'midnight', 'dark', 'system'] as const;
export type ThemeChoice = (typeof themes)[number];
export function isTheme(value: string | null): value is ThemeChoice {
  return themes.some((item) => item === value);
}
/** This fixed script runs before hydration; it never interpolates user input. */
export const themeBootstrap = `(()=>{let t='system';try{const s=localStorage.getItem('openpc:appearance:v1');if(['light','dim','midnight','dark','system'].includes(s))t=s}catch(_){}let d=t==='system'?(typeof matchMedia==='function'&&matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'):t;let e=document.documentElement;e.dataset.openpcTheme=d;e.classList.toggle('dark',d!=='light');e.style.colorScheme=d==='light'?'light':'dark'})();`;
