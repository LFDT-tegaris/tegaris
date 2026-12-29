import { describe, expect, it } from 'vitest';

import {
  envelopeFixtureId,
  envelopeFixtureScope,
} from '../../../../packages/security-kernel/src/identity-envelope/fixture.js';
import type { EnvelopeProposal } from '../../../../packages/security-kernel/src/identity-envelope/types.js';
import { projectUsableEnvelopePermission } from './identity-envelope-proposal.js';

function proposal(): EnvelopeProposal {
  const usable = envelopeFixtureScope();
  usable.administration = {
    participantIds: [],
    privacyDomainIds: [],
    resourceIds: [],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [],
    actionIntentIds: [],
  };
  return {
    envelopeId: envelopeFixtureId(60),
    semanticRevision: '1',
    participantId: envelopeFixtureId(1),
    participantEpoch: '1',
    authorityEpoch: '1',
    delegationEpoch: '0',
    issuance: 'PLATFORM_ROOT',
    usable,
    grantable: usable,
    issuer: {
      kind: 'PLATFORM',
      authority: {} as EnvelopeProposal['issuer']['authority'],
      platformContextId: envelopeFixtureId(4),
      platformAuthorityEpoch: '1',
      platformAuthorityDigest: `sha256:${'1'.padStart(64, '0')}`,
      parent: null,
    },
  };
}

describe('typed envelope flat permission projection', () => {
  it('preserves a runtime-only capability and its exact dimensions', () => {
    const value = proposal();
    expect(projectUsableEnvelopePermission(value)).toEqual({
      privacyDomainIds: value.usable.runtime.privacyDomainIds,
      actionIntentIds: [],
      runtimeCapabilityIds: ['CALL_RESULT_DISCLOSURE'],
      resourceIds: value.usable.runtime.resourceIds,
      riskClasses: ['HIGH'],
    });
  });

  it('rejects mixed slices instead of projecting an authority cross-product', () => {
    const value = proposal();
    value.usable.administration = {
      ...value.usable.runtime,
      actionIntentIds: ['ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'],
    };
    expect(() => projectUsableEnvelopePermission(value)).toThrow();
  });
});
