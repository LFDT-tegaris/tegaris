'use client';
import Link from 'next/link';
import { Box, Button, Flex, Popover, Portal } from '@chakra-ui/react';
import { usePathname } from 'next/navigation';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  FileText,
  UsersRound,
  ShieldCheck,
  Settings2,
  Database,
  Network,
  Bell,
  Activity,
  Code2,
  FileCode2,
  Search,
  KeyRound,
  ClipboardList,
  ChevronDown,
} from 'lucide-react';
import { actorKey, useSession } from './session';
import { SessionOverview } from './session-overview';
import { SessionActions } from './session-actions';
import { groups } from './navigation';
import { hasPlatformBootstrapOriginal } from '../lib/platform-bootstrap-custody';
import { workItemOriginalPresent } from '../lib/work-item-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from '../lib/deployment-custody';
import { contractOriginalPresent } from '../lib/contract-custody';
import { readerAdmissionPresent } from '../lib/reader-admission';
import { readerSetupPresent } from '../lib/reader-setup';
import { ThemeSettings } from './theme-settings';
import { BrandMark } from './brand-mark';
import { explorerAuthorizePath } from '../features/explorer-login/contract';
import { explorerInvitePagePath } from '../features/explorer-login/invite-contract';
import { useExplorerWorkbenchScope } from '../features/explorer-login/wallet-admin-cache';
import { ContextSelection } from './context-selection';

function itemIcon(label: string) {
  const value = label.toLowerCase();
  if (/contract|abi/.test(value)) return FileCode2;
  if (/user|participant|group|directory|invitation/.test(value)) return UsersRound;
  if (/role|permission|policy|access|security|approval/.test(value)) return ShieldCheck;
  if (/credential|authenticator|session|recovery/.test(value)) return KeyRound;
  if (/provider|rpc|network/.test(value)) return Network;
  if (/notification/.test(value)) return Bell;
  if (/fact|evidence|explorer/.test(value)) return Database;
  if (/deploy|client|indexer|integration/.test(value)) return Code2;
  if (/search/.test(value)) return Search;
  if (/work items|requests/.test(value)) return ClipboardList;
  if (/interaction|monitor|capacity|incident/.test(value)) return Activity;
  if (/setting|configuration|module|target/.test(value)) return Settings2;
  return FileText;
}
export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  if (path === explorerAuthorizePath || path === explorerInvitePagePath) {
    return (
      <Flex className="min-h-screen flex-col bg-[var(--ui-subtle)] px-6 py-10">
        <Flex className="mx-auto w-full max-w-[960px] items-center justify-center gap-2.5 text-[var(--ui-link)]">
          <BrandMark />
        </Flex>
        <Box
          as="main"
          className="mx-auto flex w-full max-w-[960px] flex-1 items-start justify-center pt-14"
        >
          {children}
        </Box>
      </Flex>
    );
  }
  return <WorkbenchShell>{children}</WorkbenchShell>;
}

function WorkbenchShell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [handoffBlocked, setHandoffBlocked] = useState(false);
  const [contractHandoffBlocked, setContractHandoffBlocked] = useState(false);
  const popoverRef = useRef<HTMLDivElement>(null);
  const session = useSession();
  useExplorerWorkbenchScope(actorKey(session.isError ? undefined : session.data));
  useLayoutEffect(() => {
    if (!open) return;
    function positionPopover() {
      const popover = popoverRef.current;
      const parent = popover?.parentElement;
      if (!popover || !parent) return;
      const parentTop = parent.getBoundingClientRect().top;
      const height = popover.getBoundingClientRect().height;
      const top = Math.max(8, Math.min(parentTop - 8, window.innerHeight - height - 8));
      popover.style.top = `${top - parentTop}px`;
    }
    positionPopover();
    window.addEventListener('resize', positionPopover);
    window.addEventListener('scroll', positionPopover, true);
    return () => {
      window.removeEventListener('resize', positionPopover);
      window.removeEventListener('scroll', positionPopover, true);
    };
  }, [open, collapsed]);
  useEffect(() => {
    try {
      setCollapsed(localStorage.getItem('openpc-pilot-nav') === 'collapsed');
    } catch {
      // Keep the navigation usable when browser storage is unavailable.
    }
  }, []);
  useEffect(() => {
    setOpen(null);
    setContractHandoffBlocked(false);
  }, [path]);
  function toggle() {
    setCollapsed((value) => {
      try {
        localStorage.setItem('openpc-pilot-nav', value ? 'expanded' : 'collapsed');
      } catch {
        // The current tab can still use the selected layout.
      }
      return !value;
    });
  }
  const platform = session.data?.authenticated && session.data.contextMode === 'PLATFORM';
  const participant = session.data?.authenticated && session.data.contextMode === 'PARTICIPANT';
  const publicInvitation = path === '/invitations/accept' || path === '/govern/memberships';
  const signInScreen = !session.data?.authenticated || session.isError;
  if (signInScreen) {
    return (
      <Flex className="min-h-screen flex-col bg-[var(--ui-subtle)] px-6 py-10">
        <Flex className="mx-auto w-full max-w-[960px] items-center justify-center gap-2.5 text-[var(--ui-link)]">
          <BrandMark />
        </Flex>
        <Box
          as="main"
          className="mx-auto flex w-full max-w-[960px] flex-1 items-start justify-center pt-14"
        >
          {publicInvitation || path === '/session' ? children : <SessionOverview />}
        </Box>
      </Flex>
    );
  }
  const setupPath = path.startsWith('/authenticators/setup') || publicInvitation;
  const principalKind = session.data?.presentation?.principalKind;
  if (platform && !setupPath && principalKind !== 'PLATFORM_OPERATOR') {
    const contexts = session.data?.availableContexts ?? [];
    return (
      <Flex className="min-h-screen flex-col bg-[var(--ui-subtle)] px-6 py-10">
        <Flex className="mx-auto w-full max-w-[960px] items-center justify-center text-[var(--ui-link)]">
          <BrandMark />
        </Flex>
        <Box
          as="main"
          className="mx-auto mt-14 w-full max-w-[650px] rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-8"
        >
          {principalKind !== 'USER' ? (
            <>
              <h1>Workspace unavailable</h1>
              <p>Account details could not be loaded. Refresh to try again.</p>
            </>
          ) : contexts.length && session.data?.sessionId ? (
            <ContextSelection
              sessionId={session.data.sessionId}
              contexts={contexts}
              participantName={session.data.presentation?.participantName}
              revalidate={() => session.refetch()}
              autoSelectSingle
            />
          ) : (
            <>
              <h1>No Participant workspace available</h1>
              <p>Contact your administrator for access.</p>
            </>
          )}
        </Box>
      </Flex>
    );
  }
  const visible = groups.filter(
    (group) =>
      group.label === 'Workspace' ||
      (platform ? group.platform : participant ? !group.platform : false),
  );
  // Select the most specific route across the visible groups. A parent such as
  // /platform must not stay highlighted when /platform/participants matches.
  const activeGroup = visible
    .flatMap((group) =>
      group.sections.flatMap((section) =>
        section.items
          .filter(
            (item) =>
              item.pilot &&
              (item.href === '/'
                ? path === '/'
                : path === item.href || path.startsWith(item.href + '/')),
          )
          .map((item) => ({ label: group.label, length: item.href.length })),
      ),
    )
    .sort((a, b) => b.length - a.length)[0]?.label;
  return (
    <div className={`shell ${collapsed ? 'collapsed' : ''}`}>
      <aside className="sidebar">
        <Link className="brand" href="/" aria-label="Tegaris home">
          <BrandMark iconOnly={collapsed} />
        </Link>
        <button
          className="sidebar-collapse"
          onClick={toggle}
          aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
        >
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
        <div className="nav-label">{!collapsed && 'WORKSPACE'}</div>
        <nav
          className="primary-nav"
          aria-label="Primary navigation"
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              (event.target as HTMLElement)
                .closest('.nav-group')
                ?.querySelector<HTMLButtonElement>('.nav-trigger')
                ?.focus();
              setOpen(null);
            }
          }}
        >
          {visible.map(({ label, icon: Icon, sections }) => {
            const active = activeGroup === label;
            return (
              <div
                className="nav-group"
                key={label}
                onMouseEnter={() => setOpen(label)}
                onMouseLeave={() => setOpen(null)}
                onBlur={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOpen(null);
                }}
              >
                <button
                  className={`nav-trigger ${active ? 'active' : ''}`}
                  aria-label={label}
                  aria-expanded={open === label}
                  onFocus={() => setOpen(label)}
                  onClick={() => setOpen(label)}
                >
                  <Icon size={19} aria-hidden="true" />
                  {!collapsed && (
                    <>
                      <span>{label}</span>
                      <ChevronRight className="nav-chevron" size={15} />
                    </>
                  )}
                </button>
                {open === label && (
                  <div ref={popoverRef} className="nav-popover">
                    {sections.map((section) => (
                      <div className="nav-section" key={section.label}>
                        {section.label !== label && (
                          <div className="nav-section-title">{section.label}</div>
                        )}
                        {section.items.map((item) => {
                          const ItemIcon = itemIcon(item.label);
                          return item.pilot ? (
                            <Link
                              key={item.href}
                              href={item.href}
                              aria-current={path === item.href ? 'page' : undefined}
                              onClick={() => setOpen(null)}
                            >
                              <ItemIcon size={15} aria-hidden="true" />
                              {item.label}
                            </Link>
                          ) : (
                            <a
                              key={item.href}
                              href={item.href}
                              onClick={(event) => {
                                if (
                                  (item.href.startsWith('/govern/participants') &&
                                    hasPlatformBootstrapOriginal()) ||
                                  (item.href.startsWith('/operate/support') &&
                                    workItemOriginalPresent()) ||
                                  (item.href.startsWith('/develop/deployments') &&
                                    (deploymentOriginalPresent() || legacyDeploymentPresent())) ||
                                  (item.href.startsWith('/develop/modules') &&
                                    contractOriginalPresent()) ||
                                  (item.href.startsWith('/configure/settings') &&
                                    (readerAdmissionPresent() || readerSetupPresent()))
                                ) {
                                  event.preventDefault();
                                  setHandoffBlocked(true);
                                }
                              }}
                            >
                              <ItemIcon size={15} aria-hidden="true" />
                              {item.label}
                              <ArrowUpRight size={13} aria-label="Existing Workbench" />
                            </a>
                          );
                        })}
                      </div>
                    ))}
                    {handoffBlocked && (
                      <p role="alert" className="px-3 text-sm text-[var(--ui-warning)]">
                        Check the saved original request before opening Workbench.
                      </p>
                    )}
                    {sections.some((section) => section.items.some((item) => !item.pilot)) && (
                      <p className="nav-popover-note">↗ Opens in existing Workbench</p>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </nav>
        <div className="side-footer">
          <CircleHelp size={18} />
          {!collapsed && <span>Tegaris workspace</span>}
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <div>
            <span className={`context-dot ${session.data?.authenticated ? '' : 'neutral'}`} />{' '}
            <strong>
              {platform ? 'Platform workspace' : participant ? 'Participant workspace' : 'Tegaris'}
            </strong>
          </div>
          <div className="flex items-center gap-3">
            <ThemeSettings />
            {session.data?.sessionId && session.data.availableContexts?.length ? (
              <Popover.Root positioning={{ placement: 'bottom-end' }}>
                <Popover.Trigger asChild>
                  <Button
                    variant="outline"
                    size="sm"
                    className="cursor-pointer border-[var(--ui-border)] bg-[var(--ui-surface)] text-[var(--ui-text)]"
                  >
                    <UsersRound size={16} aria-hidden="true" />
                    {participant
                      ? `Participant …${session.data.participantId?.slice(-8) ?? ''}`
                      : 'Choose Participant'}
                    <ChevronDown size={15} aria-hidden="true" />
                  </Button>
                </Popover.Trigger>
                <Portal>
                  <Popover.Positioner>
                    <Popover.Content className="z-[1000] w-[min(440px,calc(100vw-2rem))] border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 shadow-lg">
                      <Popover.Body>
                        <ContextSelection
                          compact
                          participantName={session.data.presentation?.participantName}
                          sessionId={session.data.sessionId}
                          contexts={session.data.availableContexts}
                          current={
                            participant &&
                            session.data.participantId &&
                            session.data.privacyDomainId
                              ? {
                                  participantId: session.data.participantId,
                                  privacyDomainId: session.data.privacyDomainId,
                                }
                              : undefined
                          }
                          revalidate={() => session.refetch()}
                        />
                        <p className="mt-4 text-sm text-[var(--ui-muted)]">
                          To change Participant, sign out and sign in again.
                        </p>
                      </Popover.Body>
                    </Popover.Content>
                  </Popover.Positioner>
                </Portal>
              </Popover.Root>
            ) : null}
            {session.data?.sessionId && (
              <SessionActions
                placement="account"
                sessionId={session.data.sessionId}
                revalidate={() => session.refetch()}
              />
            )}
          </div>
        </header>
        <main
          className="content"
          onClickCapture={(event) => {
            const target = event.target;
            if (!(target instanceof Element)) return;
            const link = target.closest('a[href]');
            if (!(link instanceof HTMLAnchorElement)) return;
            const destination = new URL(link.href, window.location.href);
            if (
              destination.origin === window.location.origin &&
              destination.pathname === '/develop/modules' &&
              contractOriginalPresent()
            ) {
              event.preventDefault();
              setContractHandoffBlocked(true);
            }
          }}
        >
          {contractHandoffBlocked && (
            <p role="alert" className="mb-4 text-sm text-[var(--ui-warning)]">
              Check the saved contract request before opening the older Workbench.
            </p>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
