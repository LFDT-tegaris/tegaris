'use client';
import { IconButton, Popover, Portal } from '@chakra-ui/react';
import { Settings } from 'lucide-react';
import { useState } from 'react';
import { useAppearance } from './theme-provider';
import type { ThemeChoice } from '../lib/theme';
const choices: { id: ThemeChoice; label: string; sample: string }[] = [
  { id: 'light', label: 'Light', sample: '#ffffff' },
  { id: 'dim', label: 'Dim', sample: '#232b37' },
  { id: 'midnight', label: 'Midnight', sample: '#1b2e48' },
  { id: 'dark', label: 'Dark', sample: '#101112' },
  { id: 'system', label: 'Auto (System)', sample: 'linear-gradient(90deg,#fff 50%,#101112 50%)' },
];
export function ThemeSettings() {
  const { choice, select } = useAppearance();
  const [open, setOpen] = useState(false);
  return (
    <Popover.Root
      open={open}
      onOpenChange={({ open }) => setOpen(open)}
      positioning={{ placement: 'bottom-end' }}
    >
      <Popover.Trigger asChild>
        <IconButton
          aria-label="Website settings"
          variant="ghost"
          size="sm"
          className="cursor-pointer bg-transparent text-[var(--ui-muted)] hover:bg-[var(--ui-subtle)] hover:text-[var(--ui-text)]"
        >
          <Settings size={17} />
        </IconButton>
      </Popover.Trigger>
      <Portal>
        <Popover.Positioner>
          <Popover.Content className="z-[1000] w-auto min-w-[240px] border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 text-[var(--ui-text)] shadow-lg">
            <Popover.Body>
              <p className="text-sm font-semibold">Color theme</p>
              <p className="mt-1 text-xs text-[var(--ui-muted)]">
                {choices.find((item) => item.id === choice)?.label}
              </p>
              <div className="mt-3 flex gap-2" role="group" aria-label="Color theme">
                {choices.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-label={item.label}
                    aria-pressed={choice === item.id}
                    title={item.label}
                    onClick={() => {
                      select(item.id);
                      setOpen(false);
                    }}
                    className="h-8 w-8 cursor-pointer rounded-full border-2 border-[var(--ui-border)] outline-offset-2 aria-pressed:outline-2 aria-pressed:outline-[var(--ui-text)]"
                    style={{ background: item.sample }}
                  />
                ))}
              </div>
            </Popover.Body>
          </Popover.Content>
        </Popover.Positioner>
      </Portal>
    </Popover.Root>
  );
}
