'use client';
import Link from 'next/link';
import { Box, SimpleGrid } from '@chakra-ui/react';
import {
  ArrowRight,
  FileCode2,
  ShieldCheck,
  Radio,
  UsersRound,
  ClipboardCheck,
} from 'lucide-react';
import { Gate } from '../components/gate';
import { useSession } from '../components/session';
import { SessionSkeleton } from '../components/details-skeleton';
import { PlatformOverview } from '../components/platform-overview';

const destinations = [
  {
    href: '/contracts',
    icon: FileCode2,
    title: 'Contracts',
    description: 'Inspect contract bindings, methods and event definitions.',
    action: 'View contracts',
    color: 'violet',
  },
  {
    href: '/events',
    icon: ShieldCheck,
    title: 'Event policies',
    description: 'Explore saved policy versions and simulate event visibility.',
    action: 'View policies',
    color: '',
  },
  {
    href: '/readers',
    icon: UsersRound,
    title: 'Simulation readers',
    description: 'Find current human assignments available to select in a simulation.',
    action: 'View readers',
    color: '',
  },
  {
    href: '/lifecycle/releases',
    icon: ClipboardCheck,
    title: 'Policy lifecycle',
    description: 'Inspect approval, release and activation owner records.',
    action: 'View lifecycle',
    color: 'violet',
  },
];
export default function HomePage() {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.data?.authenticated && session.data.contextMode === 'PLATFORM')
    return <PlatformOverview />;
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Event visibility</h1>
          <p>Configure and review access to your contract events.</p>
        </div>
      </div>
      <Gate>
        <Box as="section" className="intro">
          <Box className="intro-icon">
            <Radio size={23} />
          </Box>
          <Box>
            <div className="kicker">GOVERNANCE WORKSPACE</div>
            <h2>Control who can see events</h2>
            <p>Explore policies and contract bindings in your current Participant workspace.</p>
          </Box>
        </Box>
        <Box className="section-title">
          <h2>Explore your workspace</h2>
        </Box>
        <SimpleGrid columns={2} gap="14px" maxW="940px">
          {destinations.map(({ href, icon: Icon, title, description, action, color }) => (
            <Link className="action-card" href={href} key={href}>
              <span className={`action-icon ${color}`}>
                <Icon aria-hidden="true" />
              </span>
              <h3>{title}</h3>
              <p>{description}</p>
              <span className="card-link">
                {action}
                <ArrowRight size={15} aria-hidden="true" />
              </span>
            </Link>
          ))}
        </SimpleGrid>
      </Gate>
    </>
  );
}
