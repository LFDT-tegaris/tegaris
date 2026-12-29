import type { NextRequest } from 'next/server';
import { approvalCandidateResponseSchema } from '../../../../../../services/module-registry/src/approval-candidate-contract';
import { grantProposal } from '../../../../lib/workbench-shared/components/grant-workflow-contract';
import { localOwnerFetch, type LocalConfig, type IdentitySession } from './local-runtime';
import { publicHeaders, ownerJson } from './local-governance-api';

export async function readGrantApprovalCandidate(
  runtime: LocalConfig,
  session: IdentitySession,
  id: string,
  request: NextRequest,
) {
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent('urn:openpc:resource:' + id)}/candidate`,
    {
      cache: 'no-store',
      signal: request.signal,
      headers: publicHeaders(runtime, session),
    },
  ).catch(() => undefined);
  return ownerJson(response, approvalCandidateResponseSchema, request);
}
export async function readExactGrantProposal(
  runtime: LocalConfig,
  session: IdentitySession,
  id: string,
  candidateDigest: string,
  request: NextRequest,
) {
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/v1/participants/${session.participantId}/grant-proposals/${encodeURIComponent(candidateDigest)}?approvalRequestId=${id}`,
    {
      cache: 'no-store',
      signal: request.signal,
      headers: {
        ...publicHeaders(runtime, session),
        Authorization: `Bearer ${session.sessionToken}`,
      },
    },
  ).catch(() => undefined);
  return ownerJson(response, grantProposal, request);
}
