'use client';
import { IconButton, Menu, Portal } from '@chakra-ui/react';
import { MoreHorizontal } from 'lucide-react';
import type { ReactNode, Ref } from 'react';
export function PageActionsMenu({
  children,
  triggerRef,
  onOpenChange,
  trigger,
}: {
  children: ReactNode;
  trigger?: ReactNode;
  triggerRef?: Ref<HTMLButtonElement>;
  onOpenChange?: (open: boolean) => void;
}) {
  return (
    <Menu.Root
      positioning={{ placement: 'bottom-end' }}
      onOpenChange={({ open }) => onOpenChange?.(open)}
    >
      <Menu.Trigger asChild>
        {trigger ?? (
          <IconButton
            ref={triggerRef}
            aria-label="More actions"
            variant="outline"
            className="cursor-pointer border-[var(--ui-border)] bg-[var(--ui-surface)] text-[var(--ui-text)] hover:bg-[var(--ui-subtle)]"
          >
            <MoreHorizontal size={18} />
          </IconButton>
        )}
      </Menu.Trigger>
      <Portal>
        <Menu.Positioner>
          <Menu.Content className="z-[1000] min-w-[210px] rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg">
            {children}
          </Menu.Content>
        </Menu.Positioner>
      </Portal>
    </Menu.Root>
  );
}
export function PageActionItem({
  value,
  children,
  disabled,
}: {
  value: string;
  children: ReactNode;
  disabled?: boolean;
}) {
  return (
    <Menu.Item
      value={value}
      disabled={disabled}
      asChild
      className="flex cursor-pointer items-center gap-2 rounded px-3 py-2 text-sm text-[var(--ui-text)] outline-none data-[highlighted]:bg-[var(--ui-subtle)]"
    >
      {children as React.ReactElement}
    </Menu.Item>
  );
}
