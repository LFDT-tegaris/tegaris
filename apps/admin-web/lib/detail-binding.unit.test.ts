import { expect, it } from 'vitest';
import { workItemQuery, workItemCommand } from './workbench-shared/lib/work-item-workflow.js';
import {
  notificationQuery,
  notificationCommand,
} from './workbench-shared/lib/notification-workflow.js';
import {
  endpointQuery,
  endpointCommand,
} from './workbench-shared/lib/notification-endpoint-workflow.js';

it('accepts direct detail reads without weakening mutation or operation bindings', () => {
  const ref = 'urn:openpc:resource:018f0000-0000-7000-8000-000000000801';
  expect(workItemQuery.safeParse({ view: 'DETAIL', workItemRef: ref }).success).toBe(true);
  expect(notificationQuery.safeParse({ view: 'DETAIL', notificationRef: ref }).success).toBe(true);
  expect(endpointQuery.safeParse({ view: 'DETAIL', endpointRef: ref }).success).toBe(true);
  expect(workItemQuery.safeParse({ view: 'OPERATION', operationId: ref.slice(-36) }).success).toBe(
    false,
  );
  expect(
    notificationQuery.safeParse({ view: 'OPERATION', operationId: ref.slice(-36) }).success,
  ).toBe(false);
  expect(endpointQuery.safeParse({ view: 'REPLACEMENTS', endpointRef: ref }).success).toBe(false);
  expect(workItemCommand.safeParse({ command: 'CLAIM', workItemRef: ref }).success).toBe(false);
  expect(
    notificationCommand.safeParse({ command: 'ACKNOWLEDGE', notificationRef: ref }).success,
  ).toBe(false);
  expect(endpointCommand.safeParse({ command: 'REVIEW_UPDATE', endpointRef: ref }).success).toBe(
    false,
  );
});
