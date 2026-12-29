import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { constants } from 'node:fs';
import { open, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute } from 'node:path';
import type { Pool } from 'pg';
import { z } from 'zod';
import { sha256 } from '../configuration/digest.js';
import { uuidv7 } from '../configuration/governed-mutation-http.js';
import { LocalEvidenceVault, sinkDurabilityReceipt } from './local-vault.js';
import { EvidenceCustodyError, evidenceScope, type EvidenceScope } from './segment.js';
import { RPC_EVIDENCE_FORMAT, type RpcEvidenceSource } from './rpc-source.js';

const domain = Buffer.from('openpc.rpc-evidence-custody-ack.v1\0');
const reference = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$/u);
const hash = z.string().regex(/^[0-9a-f]{64}$/u);
const ordinal = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= 18446744073709551615n);
const checkpointPayload = z.strictObject({
  version: z.literal('OPENPC_RPC_ARCHIVE_CHECKPOINT_V1'),
  binding: z.strictObject({
    participant_id: z.uuid(),
    privacy_domain_id: z.uuid(),
    target_runtime_id: z.uuid(),
    spool_id: reference,
    key_id: reference,
  }),
  sink_id: reference,
  through_sequence: ordinal,
  source_digest: hash,
  checkpoint_digest: hash,
  receipt_digest: hash,
  assurance: z.literal('LOCAL_FSYNC_READBACK'),
});
const signedCheckpoint = z.strictObject({
  key_id: reference,
  payload: z.array(z.number().int().min(0).max(255)).min(1).max(4096),
  signature: z.array(z.number().int().min(0).max(255)).length(64),
});
export const rpcArchiveAcknowledgementConfiguration = z.strictObject({
  outputFile: z.string().refine(isAbsolute),
  signingKeyFile: z.string().refine(isAbsolute),
  signingKeyId: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});
type Configuration = z.infer<typeof rpcArchiveAcknowledgementConfiguration>;

/** A local maintenance publisher. It never accepts a browser-supplied receipt
 * or advances archival state from the mere presence of a copied object. */
export class RpcArchiveAcknowledgementPublisher {
  private constructor(
    private readonly config: Configuration,
    private readonly key: KeyObject,
    private readonly publicKey: KeyObject,
  ) {}

  static async open(value: Configuration) {
    const config = rpcArchiveAcknowledgementConfiguration.parse(value);
    const file = await open(config.signingKeyFile, constants.O_RDONLY | constants.O_NOFOLLOW);
    let bytes: Buffer | undefined;
    try {
      const metadata = await file.stat();
      if (!metadata.isFile() || (metadata.mode & 0o077) !== 0 || metadata.size > 4096)
        throw new EvidenceCustodyError('INVALID');
      bytes = await file.readFile();
      const key = createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' });
      if (key.asymmetricKeyType !== 'ed25519') throw new EvidenceCustodyError('INVALID');
      const publicKey = createPublicKey(key);
      const spki = publicKey.export({ format: 'der', type: 'spki' });
      if (sha256(spki.subarray(-32)) !== config.signingKeyId)
        throw new EvidenceCustodyError('INTEGRITY');
      return new RpcArchiveAcknowledgementPublisher(config, key, publicKey);
    } finally {
      bytes?.fill(0);
      await file.close();
    }
  }

  async publish(
    pool: Pool,
    value: EvidenceScope,
    source: RpcEvidenceSource,
    sink: LocalEvidenceVault,
  ) {
    const scope = evidenceScope.parse(value);
    const client = await pool.connect();
    try {
      // A separate primary transaction cannot observe uncommitted archival
      // progress from ingest/export, including an uncertain prior COMMIT.
      await client.query('begin read only');
      await client.query(
        `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,'ACT-EVIDENCE_EXPORT_RECORDS-V1',true)`,
        [scope.participantId, scope.privacyDomainId, uuidv7()],
      );
      const lock = await client.query<{ locked: boolean }>(
        `select pg_try_advisory_xact_lock(hashtextextended($1,0)) locked`,
        [`rpc-evidence-ack:${scope.participantId}:${scope.privacyDomainId}:${scope.streamId}`],
      );
      if (lock.rows[0]?.locked !== true) {
        await client.query('rollback');
        return false;
      }
      const selected = await client.query<{
        sequence: string;
        segment_id: string;
        object_digest: string;
        previous_checkpoint_digest: string | null;
        receipt: unknown;
        receipt_digest: string;
        checkpoint_digest: string;
        source_digest: string;
        record_id: string;
      }>(
        `select cp.through_sequence::text sequence,cp.segment_id,cp.object_digest,
          cp.previous_checkpoint_digest,cp.receipt,cp.receipt_digest,cp.checkpoint_digest,
          catalogue.receipt_digest source_digest,catalogue.record_id
        from control.evidence_checkpoint cp join control.evidence_catalogue catalogue
          on catalogue.participant_id=cp.participant_id and catalogue.privacy_domain_id=cp.privacy_domain_id
          and catalogue.stream_id=cp.stream_id and catalogue.sequence=cp.through_sequence
        where cp.participant_id=$1 and cp.privacy_domain_id=$2 and cp.stream_id=$3 and cp.sink_id=$4
          and catalogue.source_format=$5 order by cp.through_sequence desc limit 1`,
        [
          scope.participantId,
          scope.privacyDomainId,
          scope.streamId,
          sink.sinkId,
          RPC_EVIDENCE_FORMAT,
        ],
      );
      const row = selected.rows[0];
      if (!row) {
        await client.query('commit');
        return false;
      }
      const receipt = sinkDurabilityReceipt.parse(row.receipt);
      const object = receipt.object;
      if (
        object.participantId !== scope.participantId ||
        object.privacyDomainId !== scope.privacyDomainId ||
        object.streamId !== scope.streamId ||
        object.sinkId !== sink.sinkId ||
        object.segmentId !== row.segment_id ||
        object.throughSequence !== row.sequence ||
        object.objectDigest !== row.object_digest ||
        receipt.receiptDigest !== row.receipt_digest ||
        row.record_id !==
          `rpc:${sha256([source.targetRuntimeId, source.spoolId]).slice(7)}:${row.sequence}`
      )
        throw new EvidenceCustodyError('INTEGRITY');
      const verified = await sink.verify(object);
      if (
        verified.receiptDigest !== row.receipt_digest ||
        sha256({
          ...scope,
          sinkId: sink.sinkId,
          segmentId: row.segment_id,
          throughSequence: row.sequence,
          objectDigest: row.object_digest,
          previousCheckpointDigest: row.previous_checkpoint_digest,
          receiptDigest: row.receipt_digest,
        }) !== row.checkpoint_digest
      )
        throw new EvidenceCustodyError('INTEGRITY');
      const payload = checkpointPayload.parse({
        version: 'OPENPC_RPC_ARCHIVE_CHECKPOINT_V1',
        binding: {
          participant_id: scope.participantId,
          privacy_domain_id: scope.privacyDomainId,
          target_runtime_id: source.targetRuntimeId,
          spool_id: source.spoolId,
          key_id: source.keyId,
        },
        sink_id: sink.sinkId,
        through_sequence: row.sequence,
        source_digest: row.source_digest.slice(7),
        checkpoint_digest: row.checkpoint_digest.slice(7),
        receipt_digest: row.receipt_digest.slice(7),
        assurance: verified.assurance,
      });
      await this.publishFile(payload);
      await client.query('commit');
      return true;
    } catch (error) {
      await client.query('rollback').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  private async publishFile(payload: z.infer<typeof checkpointPayload>) {
    let previous: z.infer<typeof checkpointPayload> | undefined;
    try {
      const file = await open(this.config.outputFile, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const metadata = await file.stat();
        if (!metadata.isFile() || metadata.size > 32768 || (metadata.mode & 0o077) !== 0)
          throw new EvidenceCustodyError('INTEGRITY');
        const signed = signedCheckpoint.parse(JSON.parse((await file.readFile()).toString('utf8')));
        const bytes = Buffer.from(signed.payload);
        if (
          signed.key_id !== this.config.signingKeyId ||
          !verify(
            null,
            Buffer.concat([domain, bytes]),
            this.publicKey,
            Buffer.from(signed.signature),
          )
        )
          throw new EvidenceCustodyError('INTEGRITY');
        previous = checkpointPayload.parse(JSON.parse(bytes.toString('utf8')));
      } finally {
        await file.close();
      }
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw error;
    }
    if (previous) {
      if (
        JSON.stringify(previous.binding) !== JSON.stringify(payload.binding) ||
        previous.sink_id !== payload.sink_id ||
        BigInt(previous.through_sequence) > BigInt(payload.through_sequence)
      )
        throw new EvidenceCustodyError('CONFLICT');
      if (previous.through_sequence === payload.through_sequence) {
        if (JSON.stringify(previous) !== JSON.stringify(payload))
          throw new EvidenceCustodyError('CONFLICT');
        return;
      }
    }
    const bytes = Buffer.from(JSON.stringify(payload));
    const signed = {
      key_id: this.config.signingKeyId,
      payload: [...bytes],
      signature: [...sign(null, Buffer.concat([domain, bytes]), this.key)],
    };
    const directory = await open(
      dirname(this.config.outputFile),
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
    try {
      const metadata = await directory.stat();
      if ((metadata.mode & 0o077) !== 0) throw new EvidenceCustodyError('INVALID');
      const pending = this.config.outputFile + '.next';
      await unlink(pending).catch((error) => {
        if (error.code !== 'ENOENT') throw error;
      });
      const file = await open(
        pending,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
        0o600,
      );
      try {
        await file.writeFile(JSON.stringify(signed));
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(pending, this.config.outputFile);
      await directory.sync();
    } finally {
      await directory.close();
    }
  }
}
