import {
  readExplorerWalletPublication,
  type ApprovedExplorerPublication,
} from '../explorer/wallet-publication.js';
import {
  runtimeSnapshotLifetimeMs,
  workloadAssertionLifetimeMs,
} from './runtime-snapshot-lifetime.js';
import { lockPublicationTarget } from '../db/runtime-publication/locks.js';
import {
  advanceScopeVersion,
  ensureActorSets,
  insertPublication,
  insertPublicationContent,
  writePublicationHead,
  insertPublicationProfile,
} from '../db/runtime-publication/writes.js';
import {
  readPublishedTargets,
  readActorSets,
  readPublicationClock,
  readReusableHead,
} from '../db/runtime-publication/reads.js';
import { createHash } from 'node:crypto';
import {
  localQaDurationMultiplier,
  type LocalQaDurationEnvironment,
} from '../../../../packages/security-kernel/src/local-qa-duration-profile.js';
import type { Pool, PoolClient } from 'pg';
import { humanWalletRpcRuntimePolicy } from './wallet-rpc-policy.js';
import {
  encodeIdentityAuthorityScope,
  encodeIdentityAuthorityVector,
  encodeIdentityAuthContextAssertionPayload,
  encodeIdentityRuntimeSnapshot,
  identityApplicableDenyScopeSetDigest,
  identitySemanticDigest,
  identityWorkloadRuntimeBindings,
  identityRuntimeContextBindings,
  runtimeIdentityProfile,
  runtimeIdentityProfiles,
  runtimeIdentityProfileRegistryDigest,
  humanWalletAuthenticationProfile,
  type IdentityAuthorityEntry,
  type IdentityRuntimeAuthorityProfile,
  type IdentitySnapshotActor,
} from '@openpc/security-kernel';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import { identityActorKeyDigest } from './identity-runtime-authorization.js';
import { localOperationId } from './local-operation-id.js';
import { lockAuthorityFence } from '../db/authority-fence.js';
import {
  fenceBoundAuthorities,
  revalidateBoundAuthorities,
  type BoundAuthority,
} from '../db/authority-fence.js';
import { assertPublicationSessionCurrent } from '../db/runtime-publication/reads.js';
import { authorizeFoundationPolicy } from './foundation-policy-authorization.js';
import type {
  PolicyAuthorizationContext,
  PolicyAuthorizationRequest,
} from './policy-authorization.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import {
  readRuntimeAuthorityGraph,
  sourceBytes,
  sourceDigest,
  type SourceValue,
} from './runtime-authority-graph.js';

export interface RuntimePublicationContext {
  readonly privacyDomainId: string;
  readonly targetRuntimeId: string;
}
export interface RuntimeWorkloadSubject {
  readonly participantId: string;
  readonly principalId: string;
  readonly workloadId: string;
  readonly uriSan: string;
  readonly keyId: string;
  readonly certificateFingerprint: Buffer;
  readonly notAfter: Date;
}
export interface PublishedWorkloadRuntime {
  readonly snapshotId: string;
  readonly manifestDigest: string;
  readonly assertionPayload: string;
  readonly assertionCoseSign1: string;
  readonly expiresAtNs: string;
}
interface Content {
  readonly kind: 'SHARD' | 'ROLE_ASSIGNMENTS' | 'PARTICIPANT_ENVELOPES';
  readonly payload: Buffer;
  readonly digest: Buffer;
  readonly ordinal: number;
}
const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest();
const workloadMask = runtimeIdentityProfiles.workload.mask;

/** Sole SQL publication owner. The signing configuration is service-owned;
 * request data selects a target/privacy context and cannot supply authority. */
export class RuntimeSnapshotPublisher {
  constructor(
    private readonly crypto: IdentityRuntimeCryptoAdapter,
    private readonly profile: IdentityRuntimeAuthorityProfile,
    private readonly providerTrust: {
      readonly scope: readonly [string, string, string];
      readonly state: SourceValue;
    },
    private readonly snapshotLifetimeMs = 60_000,
    durationEnvironment: LocalQaDurationEnvironment &
      Parameters<typeof workloadAssertionLifetimeMs>[0] = {},
    private readonly assertionLifetimeMs = workloadAssertionLifetimeMs(durationEnvironment),
    private readonly resolveExplorerPublication?: () => ApprovedExplorerPublication | undefined,
  ) {
    if (
      !Number.isInteger(snapshotLifetimeMs) ||
      snapshotLifetimeMs < 60_000 ||
      snapshotLifetimeMs >
        (durationEnvironment.OPENPC_TEST_TTL_OVERRIDES === '1'
          ? runtimeSnapshotLifetimeMs(durationEnvironment)
          : 3_600_000 * localQaDurationMultiplier(durationEnvironment))
    )
      throw new Error('Invalid runtime snapshot lifetime');
    if (
      profile.profileId !== 'pc.identity.r1.workload-mtls' ||
      profile.profileVersion !== 1n ||
      profile.profileClass !== 1 ||
      profile.highValueActionId !== undefined ||
      profile.applicability.length !== 12 ||
      profile.applicability.some((v, i) => v !== workloadMask[i])
    )
      throw new Error('Invalid workload runtime release profile');
  }

  private async version(
    client: PoolClient,
    participantId: string,
    domainCode: number,
    tuple: readonly (string | Buffer)[],
    state: SourceValue,
  ): Promise<IdentityAuthorityEntry> {
    const scope = encodeIdentityAuthorityScope(domainCode, tuple);
    const result = await advanceScopeVersion(client, [
      participantId,
      domainCode,
      scope.digest,
      scope.payload,
      sourceDigest(state),
    ]);
    const row = result.rows[0];
    if (row === undefined || !row.scope_cbor.equals(scope.payload))
      throw new Error('Authority scope conflict');
    return {
      domainCode,
      applicability: 1,
      scopeDigest: scope.digest,
      version: BigInt(row.version),
    };
  }

  /** Runs inside the certificate-authentication transaction, after its root
   * UPDATE fence. No publication or assertion escapes a rolled-back transaction. */
  async publishForAuthenticatedWorkload(
    client: PoolClient,
    context: RuntimePublicationContext,
    subject: RuntimeWorkloadSubject,
  ): Promise<PublishedWorkloadRuntime> {
    const publication = await this.buildSnapshot(
      client,
      context,
      subject.participantId,
      BigInt(subject.notAfter.getTime()) * 1_000_000n,
    );
    const actor = publication.actors.find((a) =>
      a.projection.actorKeyDigest.equals(
        identityActorKeyDigest(subject.participantId, subject.principalId),
      ),
    );
    if (
      actor === undefined ||
      !publication.workloads.some(
        (a) => a.principalId === subject.principalId && a.workloadId === subject.workloadId,
      )
    )
      throw new Error('Authenticated workload missing from complete snapshot');
    const bindings = identityWorkloadRuntimeBindings({
      ...subject,
      ...context,
      publicKeyDigest: Buffer.from(subject.keyId.slice(7), 'hex'),
    });
    // The reusable snapshot may have a local QA lifetime. A request assertion
    // uses its independent configured limit and all shorter signed source bounds.
    const assertionExpiry = publication.issuedAtNs + BigInt(this.assertionLifetimeMs) * 1_000_000n;
    const assertionExpiresAtNs =
      publication.expiresAtNs < assertionExpiry ? publication.expiresAtNs : assertionExpiry;
    const assertion = encodeIdentityAuthContextAssertionPayload({
      assertionId: localOperationId(),
      actorKeyDigest: actor.projection.actorKeyDigest,
      actorKind: 1,
      participantContextDigest: bindings.participantContextDigest,
      audienceDigest: bindings.targetScopeDigest,
      senderBindingKind: 2,
      assuranceProfileDigest: publication.profileDigest,
      authorityVectorDigest: actor.projection.authorityVectorDigest,
      issuedAtNs: publication.issuedAtNs,
      expiresAtNs: assertionExpiresAtNs,
      authenticationEvidenceDigest: bindings.authenticationEvidenceDigest,
      senderCredentialBindingDigest: subject.certificateFingerprint,
    });
    const signedAssertion = await this.crypto.signCanonicalAssertion(assertion);
    return {
      snapshotId: publication.snapshotId,
      manifestDigest: publication.manifestDigest,
      assertionPayload: assertion.toString('base64'),
      assertionCoseSign1: signedAssertion.coseSign1.toString('base64'),
      expiresAtNs: assertionExpiresAtNs.toString(),
    };
  }

  /** Source-owner refresh, including after a credential is revoked. This issues
   * no authentication assertion and runs in its own scoped transaction, so
   * unavailable signing/capacity can never roll back the original revocation. */
  async refreshTargetSnapshot(
    client: PoolClient,
    participantId: string,
    context: RuntimePublicationContext,
  ) {
    await lockAuthorityFence(client, participantId, {
      participant: [{ id: participantId, write: true }],
    });
    const result = await this.buildSnapshot(client, context, participantId);
    return {
      snapshotId: result.snapshotId,
      manifestDigest: result.manifestDigest,
      expiresAtNs: result.expiresAtNs.toString(),
    };
  }

  async prepareForAdministrator(
    client: PoolClient,
    participantId: string,
    context: RuntimePublicationContext,
    authority: BoundAuthority,
    foundation: {
      authorization: PolicyAuthorizationContext;
      request: PolicyAuthorizationRequest;
      trustKeyFile: string;
    },
  ) {
    await lockAuthorityFence(client, participantId, {
      participant: [{ id: participantId, write: true }],
    });
    const held = await fenceBoundAuthorities(client, participantId, [authority]);
    const assertCurrent = async () => {
      await assertPublicationSessionCurrent(client, [
        participantId,
        context.privacyDomainId,
        authority.sessionId,
        authority.principalId,
      ]);
      const current = await authorizeFoundationPolicy(
        client,
        foundation.request,
        foundation.authorization,
        foundation.trustKeyFile,
      );
      if (current.digest !== foundation.authorization.foundationPolicyDigest)
        throw new Error('Runtime publication policy changed');
    };
    await assertCurrent();
    const result = await this.refreshTargetSnapshot(client, participantId, context);
    await revalidateBoundAuthorities(client, participantId, [authority], held);
    await assertCurrent();
    return result;
  }

  /** Bounded service-owned reconciliation of durable target heads. Targets are
   * selected from previously authenticated publication, never a caller list. */
  async refreshPublishedTargets(pool: Pool, participantId: string, privacyDomainId: string) {
    const scope = {
      participantId,
      privacyDomainId,
      actionIntentId: 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1',
    };
    const targets = await runScopedTransaction(pool, scope, localOperationId, async (client) => {
      const rows = await readPublishedTargets(client, [participantId, privacyDomainId]);
      if (rows.rows.length > 256)
        throw new Error('Runtime snapshot reconciliation capacity exceeded');
      return rows.rows;
    });
    let failed = 0;
    for (const target of targets) {
      try {
        await runScopedTransaction(pool, scope, localOperationId, (client) =>
          this.refreshTargetSnapshot(client, participantId, {
            privacyDomainId,
            targetRuntimeId: target.target_runtime_id,
          }),
        );
      } catch {
        // One invalidated target cannot starve other targets. Failed heads keep
        // their original hard expiry; reconciliation never extends stale state.
        failed++;
      }
    }
    return { attempted: targets.length, failed };
  }

  private async explorerWallets(
    client: PoolClient,
    target: RuntimePublicationContext & { participantId: string },
  ) {
    if (!this.resolveExplorerPublication) return undefined;
    // Explorer availability cannot stop publication for existing RPC consumers.
    await client.query('savepoint explorer_wallet_publication');
    try {
      const approved = this.resolveExplorerPublication();
      const projection = approved
        ? await readExplorerWalletPublication(client, approved, target)
        : undefined;
      await client.query('release savepoint explorer_wallet_publication');
      return projection;
    } catch {
      await client.query('rollback to savepoint explorer_wallet_publication');
      await client.query('release savepoint explorer_wallet_publication');
      return undefined;
    }
  }

  private async buildSnapshot(
    client: PoolClient,
    context: RuntimePublicationContext,
    participantId: string,
    credentialExpiry?: bigint,
  ) {
    const target = await lockPublicationTarget(client, [
      participantId,
      context.privacyDomainId,
      context.targetRuntimeId,
    ]);
    if (target.rowCount !== 1) throw new Error('Runtime target context unavailable');
    const graph = await readRuntimeAuthorityGraph(client, participantId, context.privacyDomainId);
    const explorer = await this.explorerWallets(client, { ...context, participantId });
    const signedProfile = await this.crypto.signAuthorityProfile(this.profile);
    const humanProfile = runtimeIdentityProfile('human', this.profile.signerId);
    const signedHumanProfile = await this.crypto.signAuthorityProfile(humanProfile);
    const profiles = [signedProfile, signedHumanProfile];
    const registryDigest = runtimeIdentityProfileRegistryDigest(
      profiles.map((p) => p.semanticDigest),
    );
    const bindings = identityRuntimeContextBindings({
      participantId,
      ...context,
    });
    const encodedActors: IdentitySnapshotActor[] = [];
    const content: Content[] = [];
    for (const actor of graph.actors) {
      const human = actor.kind === 'USER';
      const actorProfile = human ? humanProfile : this.profile;
      const signedActorProfile = human ? signedHumanProfile : signedProfile;
      const setDomains = human ? [3, 4, 6, 7] : [4, 6, 7, 9];
      const sets = await ensureActorSets(client, [
        participantId,
        context.privacyDomainId,
        actor.principalId,
        setDomains,
      ]);
      // Immutable sets intentionally use DO NOTHING; an UPDATE would trip their guard.
      void sets;
      const existing = await readActorSets(client, [
        participantId,
        context.privacyDomainId,
        actor.principalId,
      ]);
      const ids = new Map(existing.rows.map((r) => [r.domain_code, r.set_id]));
      if (setDomains.some((code) => !ids.has(code)))
        throw new Error('Incomplete actor authority sets');
      const explorerWallets =
        actor.kind === 'USER' ? explorer?.forHuman(actor.identitySubjectId) : undefined;
      const rolePayload = sourceBytes({
        participant_id: participantId,
        participant: graph.participant,
        privacy_domain_id: context.privacyDomainId,
        principal_id: actor.principalId,
        ...(actor.kind === 'WORKLOAD'
          ? { workload_id: actor.workloadId, credentials: actor.credentials }
          : {
              identity_subject_id: actor.identitySubjectId,
              membership: actor.membership,
              rpc_leases: actor.rpcLeases,
              wallet_rpc_authentication: humanWalletRpcRuntimePolicy(this.profile.signerId),
              ...(explorerWallets === undefined
                ? {}
                : { explorer_wallet_verifications: explorerWallets }),
            }),
        principal: actor.principal,
        paths: actor.paths,
        wallet_bindings: actor.walletBindings,
        revocations: actor.revocations,
      });
      const envelopePayload = sourceBytes(actor.envelopes);
      if (rolePayload.length > 4_194_304 || envelopePayload.length > 4_194_304)
        throw new Error('Runtime authority content capacity exceeded');
      const roles = sha256(rolePayload);
      const envelopes = sha256(envelopePayload);
      content.push(
        { kind: 'ROLE_ASSIGNMENTS', payload: rolePayload, digest: roles, ordinal: 0 },
        { kind: 'PARTICIPANT_ENVELOPES', payload: envelopePayload, digest: envelopes, ordinal: 0 },
      );
      const entries: IdentityAuthorityEntry[] = workloadMask.map((_, i) => ({
        domainCode: i + 1,
        applicability: 0,
        scopeDigest: Buffer.alloc(32),
        version: 0n,
      }));
      const set = async (code: number, tuple: readonly (string | Buffer)[], state: SourceValue) => {
        entries[code - 1] = await this.version(client, participantId, code, tuple, state);
      };
      await set(
        1,
        human
          ? [
              runtimeIdentityProfiles.human.id,
              humanWalletAuthenticationProfile.purpose,
              this.profile.signerId,
            ]
          : this.providerTrust.scope,
        human ? humanWalletRpcRuntimePolicy(this.profile.signerId) : this.providerTrust.state,
      );
      if (actor.kind === 'WORKLOAD') {
        await set(2, ['WORKLOAD', actor.workloadId], actor.principal);
        await set(9, [ids.get(9)!, actor.workloadId, participantId], actor.credentials);
      } else {
        await set(2, ['USER', actor.identitySubjectId], {
          principal: actor.principal,
          membership: actor.membership,
        });
        await set(3, [ids.get(3)!], {
          walletBindings: actor.walletBindings,
          rpcLeases: actor.rpcLeases,
          ...(explorerWallets === undefined
            ? {}
            : { explorerWalletVerifications: explorerWallets }),
        });
      }
      await set(4, [ids.get(4)!, participantId], {
        participant: graph.participant,
        principal: actor.principal,
        privacy: graph.privacy,
        walletBindings: actor.walletBindings,
        ...(actor.kind === 'USER' ? { membership: actor.membership } : {}),
      });
      await set(6, [ids.get(6)!, participantId, actor.principalId], {
        grantRevision: actor.grantRevision,
        paths: actor.paths,
        revocations: actor.revocations,
      });
      await set(7, [ids.get(7)!, participantId], actor.envelopes);
      const denyScopes = identityApplicableDenyScopeSetDigest([
        `urn:openpc:participant:${participantId}`,
        `urn:openpc:privacy-domain:${context.privacyDomainId}`,
        `urn:openpc:principal:${actor.principalId}`,
        actor.kind === 'WORKLOAD' ? actor.workloadId : `urn:openpc:user:${actor.identitySubjectId}`,
      ]);
      await set(12, [denyScopes], {
        revocations: actor.revocations,
        participant: graph.participant,
        principal: actor.principal,
      });
      const authorityVector = {
        profileId: actorProfile.profileId,
        profileVersion: actorProfile.profileVersion,
        profileSemanticDigest: signedActorProfile.semanticDigest,
        entries,
      };
      encodedActors.push({
        authorityVector,
        projection: {
          actorKeyDigest: identityActorKeyDigest(participantId, actor.principalId),
          actorKind: human ? 0 : 1,
          participantContextDigest: bindings.participantContextDigest,
          roleAssignmentSetDigest: roles,
          participantEnvelopeDigest: envelopes,
          authorityVectorDigest: identitySemanticDigest(
            3001,
            encodeIdentityAuthorityVector(authorityVector),
          ),
        },
      });
    }
    const clock = await readPublicationClock(client, []);
    const issuedAtNs = BigInt(clock.rows[0]!.ns);
    let expiresAtNs = issuedAtNs + BigInt(this.snapshotLifetimeMs) * 1_000_000n;
    if (graph.nextTransitionNs !== undefined && graph.nextTransitionNs < expiresAtNs)
      expiresAtNs = graph.nextTransitionNs;
    if (credentialExpiry !== undefined && credentialExpiry < expiresAtNs)
      expiresAtNs = credentialExpiry;
    if (expiresAtNs <= issuedAtNs) throw new Error('Authority changed during publication');
    const stateDigest = sourceDigest({
      authorityVectors: encodedActors.map((a) =>
        a.projection.authorityVectorDigest.toString('hex'),
      ),
      participant: graph.participant,
      privacy: graph.privacy,
      actors: graph.actors.map((actor) => ({
        ...actor,
        ...(explorer && actor.kind === 'USER'
          ? { explorerWalletVerifications: explorer.forHuman(actor.identitySubjectId) }
          : {}),
      })),
      profileRegistry: registryDigest.toString('hex'),
      providerTrust: this.providerTrust.state,
      snapshotLifetimeMs: this.snapshotLifetimeMs,
    });
    // Leave time for Fleet to stage, activate, and observe the replacement.
    // An authority transition still caps what a new snapshot can improve.
    const refreshHeadroomNs = issuedAtNs + 30_000_000_000n;
    const minimumReusableExpiryNs =
      expiresAtNs <= refreshHeadroomNs ? expiresAtNs - 1n : refreshHeadroomNs;
    const head = await readReusableHead(client, [
      participantId,
      context.privacyDomainId,
      context.targetRuntimeId,
      stateDigest,
      signedProfile.semanticDigest,
      minimumReusableExpiryNs.toString(),
    ]);
    let snapshotId: string;
    let manifestDigest: Buffer;
    if (head.rows.length === 1) {
      snapshotId = head.rows[0]!.snapshot_id;
      manifestDigest = head.rows[0]!.manifest_digest;
      if (BigInt(head.rows[0]!.expires_at_ns) < expiresAtNs)
        expiresAtNs = BigInt(head.rows[0]!.expires_at_ns);
    } else {
      snapshotId = localOperationId();
      const snapshot = encodeIdentityRuntimeSnapshot({
        snapshotId,
        targetScopeDigest: bindings.targetScopeDigest,
        releaseProfileRegistryDigest: registryDigest,
        issuedAtNs,
        hardExpiryNs: expiresAtNs,
        signerId: this.profile.signerId,
        actors: encodedActors,
      });
      manifestDigest = snapshot.manifestSemanticDigest;
      const signed = await this.crypto.signCanonicalSnapshotManifest(snapshot.manifestPayload);
      await insertPublication(client, [
        snapshotId,
        participantId,
        context.privacyDomainId,
        context.targetRuntimeId,
        stateDigest,
        manifestDigest,
        snapshot.manifestPayload,
        signed.coseSign1,
        signedProfile.payload,
        signedProfile.coseSign1,
        signedProfile.semanticDigest,
        issuedAtNs.toString(),
        expiresAtNs.toString(),
        encodedActors.length,
        snapshot.shards.length,
        registryDigest,
      ]);
      for (const profile of profiles)
        await insertPublicationProfile(client, [
          participantId,
          context.privacyDomainId,
          snapshotId,
          profile.semanticDigest,
          profile.payload,
          profile.coseSign1,
        ]);
      content.push(
        ...snapshot.shards.map((s, ordinal) => ({
          kind: 'SHARD' as const,
          payload: s.payload,
          digest: sha256(s.payload),
          ordinal,
        })),
      );
      const seen = new Set<string>();
      for (const artifact of content) {
        const key = `${artifact.kind}/${artifact.digest.toString('hex')}`;
        if (seen.has(key)) continue;
        seen.add(key);
        await insertPublicationContent(client, [
          participantId,
          context.privacyDomainId,
          snapshotId,
          artifact.digest,
          artifact.kind,
          artifact.ordinal,
          artifact.payload,
        ]);
      }
      await writePublicationHead(client, [
        participantId,
        context.privacyDomainId,
        context.targetRuntimeId,
        snapshotId,
      ]);
    }
    return {
      snapshotId,
      manifestDigest: `sha256:${manifestDigest.toString('hex')}`,
      issuedAtNs,
      expiresAtNs,
      actors: encodedActors,
      workloads: graph.actors
        .filter((a) => a.kind === 'WORKLOAD')
        .map((a) => ({
          principalId: a.principalId,
          workloadId: a.workloadId,
        })),
      profileDigest: signedProfile.semanticDigest,
      humanProfileDigest: signedHumanProfile.semanticDigest,
    };
  }
}
