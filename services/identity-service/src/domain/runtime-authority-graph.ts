import {
  readRuntimeAuthorityRoots,
  readRuntimePrincipals,
  readRuntimeWorkloadCredentials,
  readRuntimeWalletBindings,
  readRuntimeWalletRpcLeases,
  readRuntimeAssignments,
  readRuntimeGrantRevisions,
  readRuntimeDelegations,
  readRuntimeEnvelopes,
  readRuntimeRevocations,
  readRuntimeNextTransition,
  readRuntimeHumanMemberships,
  readRuntimeRoles,
} from '../db/runtime-authority-graph-reads.js';
import { verifyTypedRuntimeEnvelope } from '../db/typed-runtime-envelope-verification.js';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';
import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';

import type {
  SourceValue,
  CredentialSource,
  AuthoritySource,
} from './runtime-authority-sources.js';
export type { SourceValue, AuthoritySource } from './runtime-authority-sources.js';

/** Stored projection content is a deterministic JSON view of the owning SQL
 * records. It is content-addressed by the signed actor projection; it is not a
 * replacement grant, signature schema, or independently trusted assertion. */
export function sourceBytes(value: SourceValue): Buffer {
  function ordered(item: SourceValue): SourceValue {
    if (Array.isArray(item)) return item.map(ordered);
    if (item !== null && typeof item === 'object') {
      return Object.fromEntries(
        Object.entries(item)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([key, entry]) => [key, ordered(entry)]),
      );
    }
    if (typeof item === 'number' && !Number.isSafeInteger(item))
      throw new Error('Inexact authority source');
    return item;
  }
  return Buffer.from(JSON.stringify(ordered(value)));
}
export const sourceDigest = (value: SourceValue): Buffer =>
  createHash('sha256').update(sourceBytes(value)).digest();

/** The signed snapshot attests this projection. Raw multi-context envelope
 * bytes are not forwarded to a target in just one privacy domain. */
export function scopedPermission(source: SourceValue, privacyDomainId: string): SourceValue {
  if (source === null || Array.isArray(source) || typeof source !== 'object')
    throw new Error('Invalid authority permission source');
  return {
    ...Object.fromEntries(
      Object.entries(source).filter(
        ([key, value]) =>
          key !== 'semantic_cbor' &&
          key !== 'cose_sign1' &&
          key !== 'privacy_domain_ids' &&
          key !== 'last_mutation_operation_id' &&
          // Bootstrap provenance remains in its control-store receipt owner;
          // it is not part of the target's permission record contract.
          key !== 'bootstrap_mandate_id' &&
          key !== 'bootstrap_platform_participant_id' &&
          key !== 'creator_participant_id' &&
          // Ordinary envelopes acquire this nullable persistence column. Omit
          // only its empty value; genuine recovery metadata still fails the
          // runtime's closed permission contract and cannot become CALL authority.
          (key !== 'recovery_case_id' || value !== null) &&
          // Fact admission checks this separate live Control binding under
          // custody; it is not an extension of the permission record format.
          key !== 'platform_context_id' &&
          key !== 'platform_authority_epoch',
      ),
    ),
    privacy_domain_ids: [privacyDomainId],
  };
}

/** Retained credentials are evidence, while only live credentials establish a
 * current workload identity. Never select one of two live audiences. */
export function currentWorkloadCredentialBinding(credentials: readonly CredentialSource[]) {
  const currentIds = new Set(
    credentials
      .filter(
        (credential) =>
          credential.source.state === 'ACTIVE' && credential.source.valid_now === true,
      )
      .map((credential) => credential.workloadId),
  );
  if (currentIds.size > 1) throw new Error('Ambiguous workload principal binding');
  const workloadId = [...currentIds][0];
  if (workloadId === undefined) return undefined;
  return {
    workloadId,
    credentials: credentials.filter((credential) => credential.workloadId === workloadId),
  };
}
interface ActorAuthoritySource {
  readonly principalId: string;
  readonly principal: SourceValue;
  /** Scoped associations constrain recovered signers; they confer no permission. */
  readonly walletBindings: readonly SourceValue[];
  /** Root first; every source constraint remains available to the local owner. */
  readonly grantRevision: string | null;
  readonly paths: readonly (readonly SourceValue[])[];
  readonly envelopes: readonly SourceValue[];
  readonly revocations: readonly SourceValue[];
}
export interface WorkloadAuthoritySource extends ActorAuthoritySource {
  readonly kind: 'WORKLOAD';
  readonly workloadId: string;
  readonly credentials: readonly SourceValue[];
}
export interface HumanAuthoritySource extends ActorAuthoritySource {
  readonly kind: 'USER';
  readonly identitySubjectId: string;
  readonly membership: SourceValue;
  readonly rpcLeases: readonly SourceValue[];
}
export type RuntimeActorAuthoritySource = WorkloadAuthoritySource | HumanAuthoritySource;
export interface RuntimeAuthorityGraph {
  readonly participant: SourceValue;
  readonly privacy: SourceValue;
  readonly actors: readonly RuntimeActorAuthoritySource[];
  readonly nextTransitionNs: bigint | undefined;
}

const MAX_SOURCE_ROWS = 16_384;
function bounded<T>(rows: T[]): T[] {
  if (rows.length > MAX_SOURCE_ROWS) throw new Error('Identity authority graph capacity exceeded');
  return rows;
}

/** Caller holds the participant UPDATE fence for this entire transaction. The
 * supported graph mutation owners take at least a SHARE fence on that root
 * before their narrower write locks; that excludes concurrent publication.
 * Inactive grant versions remain in the scope commitment, outside serving payloads. */
export async function readRuntimeAuthorityGraph(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
): Promise<RuntimeAuthorityGraph> {
  const roots = await readRuntimeAuthorityRoots(client, participantId, privacyDomainId);
  if (roots.length !== 1) throw new Error('Identity authority context unavailable');
  const principals = bounded(await readRuntimePrincipals(client, participantId));
  const credentials = bounded(await readRuntimeWorkloadCredentials(client, participantId));
  const memberships = bounded(await readRuntimeHumanMemberships(client, participantId));
  const roles = bounded(await readRuntimeRoles(client, participantId));
  const membershipById = new Map(memberships.map((m) => [m.principalId, m]));
  const roleById = new Map(roles.map((r) => [r.roleId, r.source]));
  const walletBindings = bounded(
    await readRuntimeWalletBindings(client, participantId, privacyDomainId),
  );
  const assignments = bounded(await readRuntimeAssignments(client, participantId));
  const rpcLeases = bounded(
    await readRuntimeWalletRpcLeases(client, participantId, privacyDomainId),
  );
  const delegations = bounded(await readRuntimeDelegations(client, participantId));
  const revisions = new Map(
    bounded(await readRuntimeGrantRevisions(client, participantId, privacyDomainId)).map((r) => [
      r.principal,
      r.revision,
    ]),
  );
  const leavesByPrincipal = new Map<string, AuthoritySource[]>();
  for (const grant of [...assignments, ...delegations]) {
    const leaves = leavesByPrincipal.get(grant.principalId) ?? [];
    leaves.push(grant);
    leavesByPrincipal.set(grant.principalId, leaves);
  }
  const envelopes = bounded(
    await readRuntimeEnvelopes(
      client,
      participantId,
      assignments.flatMap((a) => (a.envelopeId === null ? [] : [a.envelopeId])),
    ),
  );
  const targets = [...principals, ...assignments, ...delegations, ...envelopes].map(
    (row) => row.id,
  );
  const revocations = bounded(await readRuntimeRevocations(client, participantId, targets));
  const assignmentById = new Map(assignments.map((a) => [a.id, a]));
  const delegationById = new Map(delegations.map((d) => [d.id, d]));
  const envelopeById = new Map(envelopes.map((e) => [e.id, e]));
  const principalById = new Map(principals.map((p) => [p.id, p]));
  function ancestry(leaf: AuthoritySource): AuthoritySource[] {
    const path = [leaf];
    const seen = new Set([leaf.id]);
    let cursor = leaf;
    while (cursor.parentId !== null) {
      const parent = (cursor.parentKind === 'ASSIGNMENT' ? assignmentById : delegationById).get(
        cursor.parentId,
      );
      if (parent === undefined || seen.has(parent.id) || path.length > 32)
        throw new Error('Invalid retained authority ancestry');
      seen.add(parent.id);
      path.push(parent);
      cursor = parent;
    }
    return path.reverse();
  }
  const verifiedEnvelopes = new Set<string>();
  const actors: RuntimeActorAuthoritySource[] = [];
  for (const principal of principals.filter((p) => p.kind === 'WORKLOAD' || p.kind === 'USER')) {
    const binding =
      principal.kind === 'WORKLOAD'
        ? currentWorkloadCredentialBinding(
            credentials.filter((c) => c.principalId === principal.id),
          )
        : undefined;
    const membership = membershipById.get(principal.id);
    if (principal.kind === 'WORKLOAD' && binding === undefined) continue;
    const leaves = leavesByPrincipal.get(principal.id) ?? [];
    const paths = leaves.map(ancestry).filter((path) => {
      // Administrative role V2 and membership never become human runtime roles.
      if (
        principal.kind === 'USER' &&
        roleById.get(path[0]!.roleId ?? '')?.role_class !== authorityRoleClasses.runtime
      )
        return false;
      const envelopeId = path[0]!.envelopeId;
      const envelope = envelopeId === null ? undefined : envelopeById.get(envelopeId)?.source;
      if (
        envelope === undefined ||
        envelope === null ||
        Array.isArray(envelope) ||
        typeof envelope !== 'object'
      )
        throw new Error('Missing authority envelope');
      return [...path.map((grant) => grant.source), envelope].every((source) => {
        const privacy = (source as { readonly privacy_domain_ids?: SourceValue })
          .privacy_domain_ids;
        return Array.isArray(privacy) && privacy.includes(privacyDomainId);
      });
    });
    if (principal.kind === 'USER' && membership === undefined) {
      if (paths.length > 0) throw new Error('Runtime human membership source unavailable');
      continue;
    }
    const relevantIds = new Set([
      principal.id,
      ...paths.flatMap((path) => path.flatMap((a) => [a.id, a.principalId])),
    ]);
    const relevantEnvelopes = new Map<string, SourceValue>();
    for (const path of paths) {
      const envelopeId = path[0]!.envelopeId;
      const envelope = envelopeId === null ? undefined : envelopeById.get(envelopeId);
      if (envelope === undefined) throw new Error('Missing authority envelope');
      const state = envelope.source as { readonly [key: string]: SourceValue };
      if (
        envelope.representation === 'TYPED_V1' &&
        state.state === 'ACTIVE' &&
        state.valid_now === true &&
        !verifiedEnvelopes.has(envelope.id)
      ) {
        await verifyTypedRuntimeEnvelope(client, { participantId, privacyDomainId }, envelope);
        verifiedEnvelopes.add(envelope.id);
      }
      relevantIds.add(envelope.id);
      relevantEnvelopes.set(envelope.id, scopedPermission(envelope.source, privacyDomainId));
    }
    const actorWalletBindings = walletBindings
      .filter((binding) => binding.principalId === principal.id)
      .map((binding) => binding.source);
    if (actorWalletBindings.length > 4096)
      throw new Error('Actor wallet association capacity exceeded');
    actors.push({
      principalId: principal.id,
      grantRevision: revisions.get(principal.id) ?? null,
      ...(principal.kind === 'WORKLOAD'
        ? {
            kind: 'WORKLOAD' as const,
            workloadId: binding!.workloadId,
            credentials: binding!.credentials.map((c) => c.source),
          }
        : {
            kind: 'USER' as const,
            identitySubjectId: membership!.identitySubjectId,
            membership: membership!.source,
            rpcLeases: rpcLeases
              .filter((lease) => lease.principalId === principal.id)
              .map((lease) => lease.source),
          }),
      principal: principal.source,
      walletBindings: actorWalletBindings,
      paths: paths.map((path) =>
        path.map((a) => {
          const owner = principalById.get(a.principalId);
          if (owner === undefined) throw new Error('Missing authority principal');
          const role = a.roleId === null ? undefined : roleById.get(a.roleId);
          return {
            grant: scopedPermission(
              {
                ...a.source,
                ...(role?.role_class === authorityRoleClasses.runtime
                  ? { runtime_role_scope: role }
                  : {}),
              },
              privacyDomainId,
            ),
            principal: owner.source,
          };
        }),
      ),
      envelopes: [...relevantEnvelopes]
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([, value]) => value),
      revocations: revocations.filter((r) => relevantIds.has(r.targetId)).map((r) => r.source),
    });
  }
  if (actors.length === 0 || actors.length > 8192)
    throw new Error('Identity snapshot actor capacity exceeded');
  // Time transitions invalidate the whole head even if no row was written.
  const ns = await readRuntimeNextTransition(client, participantId);
  return {
    ...roots[0]!,
    actors,
    nextTransitionNs: ns === null || ns === undefined ? undefined : BigInt(ns),
  };
}
