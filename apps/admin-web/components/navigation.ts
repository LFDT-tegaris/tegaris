import {
  Activity,
  Boxes,
  Code2,
  FolderCog,
  Home,
  Landmark,
  Settings2,
  ShieldCheck,
  UsersRound,
} from 'lucide-react';

type Item = { label: string; href: string; pilot?: boolean };
type Group = {
  label: string;
  icon: typeof Home;
  sections: { label: string; items: Item[] }[];
  platform?: boolean;
};
const pilot = (label: string, href: string): Item => ({
  label,
  href,
  pilot: true,
});
export const groups: Group[] = [
  {
    label: 'Workspace',
    icon: Home,
    sections: [
      {
        label: 'Workspace',
        items: [
          pilot('Overview', '/'),
          pilot('Session and context', '/session'),
          pilot('Search and saved views', '/search'),
        ],
      },
    ],
  },
  {
    label: 'Administration',
    icon: UsersRound,
    sections: [
      {
        label: 'People and accounts',
        items: [
          pilot('Users and principals', '/principals'),
          pilot('Invitations', '/invitations'),
          pilot('Groups', '/groups'),
          pilot('Directory', '/directory'),
          pilot('My authenticators', '/authenticators'),
          pilot('Workload certificates', '/workload-credentials'),
          pilot('Workload reviews', '/workload-reviews'),
          pilot('Account recovery', '/account-recovery'),
        ],
      },
      {
        label: 'Roles and access',
        items: [
          pilot('Roles', '/roles'),
          pilot('Permission assignments', '/assignments'),
          pilot('Participant permission bounds', '/envelopes'),
          pilot('Access review', '/access-reviews'),
        ],
      },
    ],
  },
  {
    label: 'Policies',
    icon: ShieldCheck,
    sections: [
      {
        label: 'Policy management',
        items: [
          pilot('Policy sets', '/policies/sets'),
          pilot('Policy versions', '/policies/versions'),
          pilot('Event policies', '/events'),
          pilot('Simulation readers', '/readers'),
          pilot('Other visibility policies', '/policies/versions'),
          pilot('Policy lifecycle', '/lifecycle/releases'),
        ],
      },
    ],
  },
  {
    label: 'Configuration',
    icon: Settings2,
    sections: [
      {
        label: 'Resources',
        items: [
          pilot('RPC providers', '/providers'),
          pilot('Runtime targets', '/targets'),
          pilot('Source admission', '/facts/sources'),
          pilot('Contracts', '/contracts'),
          pilot('Modules', '/modules'),
        ],
      },
    ],
  },
  {
    label: 'Operations',
    icon: Activity,
    sections: [
      {
        label: 'Runtime',
        items: [
          pilot('Interaction governance', '/interactions'),
          pilot('Fact artifacts', '/facts'),
          pilot('Fact sources and projections', '/facts/sources'),
          pilot('Privacy Explorer', '/privacy-explorer'),
        ],
      },
      {
        label: 'Monitoring and evidence',
        items: [
          pilot('Evidence audit', '/evidence'),
          pilot('Incidents', '/incidents'),
          pilot('Capacity', '/capacity'),
          pilot('Recovery', '/recovery'),
        ],
      },
      {
        label: 'Notifications and support',
        items: [
          pilot('Notifications', '/notifications'),
          pilot('Notification endpoints', '/notification-endpoints'),
          pilot('Work items', '/work-items'),
          pilot('Support diagnostics', '/support'),
        ],
      },
    ],
  },
  {
    label: 'Development',
    icon: Code2,
    sections: [
      {
        label: 'Deployments',
        items: [
          pilot('Deployment overview', '/deployments'),
          pilot('Check installed context', '/deployments/readiness'),
          pilot('Prepare deployment', '/deployments/intent'),
          pilot('Review and submit', '/deployments/submission'),
        ],
      },
      {
        label: 'Integration',
        items: [
          pilot('Client and indexer compatibility', '/indexers'),
          pilot('OpenExplorer boundary', '/openexplorer'),
          pilot('Conformance', '/conformance'),
        ],
      },
    ],
  },
  {
    label: 'Platform',
    icon: Landmark,
    platform: true,
    sections: [
      {
        label: 'Overview',
        items: [pilot('Platform overview', '/platform'), pilot('Contracts', '/platform/contracts')],
      },
    ],
  },
  {
    label: 'Participants',
    icon: UsersRound,
    platform: true,
    sections: [
      {
        label: 'Participant lifecycle',
        items: [
          pilot('Participants', '/platform/participants'),
          pilot('Creation requests', '/platform/requests'),
          pilot('Approvals', '/platform/reviews'),
        ],
      },
    ],
  },
  {
    label: 'Authority',
    icon: ShieldCheck,
    platform: true,
    sections: [
      {
        label: 'Platform authority',
        items: [
          pilot('Platform authority handoff', '/platform/handoff'),
          pilot('Administration policy', '/platform/administration-policy'),
          pilot('Administrator recovery', '/platform/recovery'),
        ],
      },
    ],
  },
];
export { Boxes, FolderCog };
