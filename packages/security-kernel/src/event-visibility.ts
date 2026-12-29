/** Static event family values shared by authoring and browser projections. */
export const eventVisibility = Object.freeze({
  moduleId: 'pc.policy.event-visibility',
  rpcModuleId: 'pc.policy.rpc-surface',
  purpose: 'EVENT_READ',
  methods: ['eth_getLogs', 'eth_subscribe', 'eth_unsubscribe'] as const,
});

export const eventTopicEncodings = ['SCALAR', 'WORD', 'PREHASHED'] as const;
export type EventTopicEncoding = (typeof eventTopicEncodings)[number];
