import { walletRpcProtocol } from '../../../../packages/security-kernel/src/wallet-rpc.js';

/** Identity's one-use authentication custody. These rows create no browser
 * session, administrative permission or invocation grant. */
export const walletRpcGuardsSql = `
ALTER TABLE control.wallet_rpc_challenge FORCE ROW LEVEL SECURITY;
ALTER TABLE control.wallet_rpc_lease FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.wallet_rpc_challenge,control.wallet_rpc_lease FROM PUBLIC,openpc_control_runtime,openpc_control_platform_runtime,openpc_control_worker,openpc_control_reader;
GRANT SELECT ON control.wallet_rpc_challenge,control.wallet_rpc_lease TO openpc_control_runtime,openpc_control_reader,openpc_control_worker;
GRANT INSERT,UPDATE ON control.wallet_rpc_challenge,control.wallet_rpc_lease TO openpc_control_runtime;

CREATE OR REPLACE FUNCTION openpc.guard_wallet_rpc_challenge()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,control AS $$
DECLARE maximum_ms bigint:=${walletRpcProtocol.normalChallengeMs}; now_ms numeric:=floor(extract(epoch from clock_timestamp())*1000);
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-RETAINED'; END IF;
 IF NEW.participant_id<>current_setting('openpc.participant_id')::uuid
  OR NEW.privacy_domain_id<>current_setting('openpc.privacy_domain_id')::uuid
  OR current_setting('openpc.action_intent_id')<>'${walletRpcProtocol.authenticationAction}' THEN
  RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-CONTEXT'; END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL OR NEW.consumed_lease_id IS NULL
   OR NEW.consumed_at>clock_timestamp() OR NEW.consumed_at<transaction_timestamp()
   OR OLD.expires_at_ms<=now_ms OR OLD.issued_at_ms>now_ms
   OR (to_jsonb(NEW)-ARRAY['consumed_at','consumed_lease_id']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['consumed_at','consumed_lease_id']) THEN
    RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-CONSUMPTION'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.duration_policy_digest IS NOT NULL THEN
  IF current_setting('openpc.test_ttl_profile',true) IS DISTINCT FROM 'LOCAL_TEST'
   OR 'sha256:'||encode(NEW.duration_policy_digest,'hex') IS DISTINCT FROM current_setting('openpc.test_ttl_digest',true) THEN
    RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-DURATION'; END IF;
  maximum_ms:=current_setting('openpc.test_wallet_rpc_challenge_ttl_ms',true)::bigint;
 END IF;
 IF maximum_ms IS NULL OR maximum_ms NOT BETWEEN 1 AND 2147483647
  OR NEW.expires_at_ms>NEW.issued_at_ms+maximum_ms OR NEW.issued_at_ms>now_ms OR NEW.expires_at_ms<=now_ms
  OR NEW.consumed_at IS NOT NULL OR NEW.consumed_lease_id IS NOT NULL
  OR NEW.operation_id<>current_setting('openpc.operation_id')::uuid THEN
   RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-INITIAL'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.wallet_binding wallet
  JOIN control.principal principal ON principal.participant_id=wallet.participant_id AND principal.principal_id=wallet.subject_id
  JOIN control.participant_membership member ON member.participant_id=principal.participant_id AND member.membership_id=principal.principal_id
  JOIN control.participant participant ON participant.participant_id=wallet.participant_id
  JOIN control.privacy_domain privacy ON privacy.participant_id=wallet.participant_id AND privacy.privacy_domain_id=wallet.privacy_domain_id
  WHERE wallet.wallet_binding_id=NEW.wallet_binding_id AND wallet.participant_id=NEW.participant_id AND wallet.privacy_domain_id=NEW.privacy_domain_id
   AND wallet.subject_id=NEW.principal_id AND wallet.binding_epoch=NEW.wallet_epoch AND wallet.state='ACTIVE'
   AND principal.kind='USER' AND principal.state='ACTIVE' AND participant.state='ACTIVE' AND participant.archived_at IS NULL AND privacy.state='ACTIVE'
   AND NEW.challenge_document=jsonb_build_object('challengeId',NEW.challenge_id,'participantId',NEW.participant_id,
    'privacyDomainId',NEW.privacy_domain_id,'targetRuntimeId',NEW.target_runtime_id,'walletBindingId',NEW.wallet_binding_id,
    'principalId',NEW.principal_id,'identitySubjectId',member.identity_subject_id,'audience','urn:openpc:rpc-proxy:'||NEW.target_runtime_id::text,
    'walletAddress',wallet.wallet_address,'chainId',wallet.chain_id::text,'walletEpoch',NEW.wallet_epoch::text,
    'nonce',encode(NEW.nonce,'hex'),'issuedAtMs',NEW.issued_at_ms::text,'expiresAtMs',NEW.expires_at_ms::text))
  OR NOT EXISTS(SELECT 1 FROM control.runtime_target target JOIN control.identity_runtime_snapshot_head head
   ON head.participant_id=target.participant_id AND head.privacy_domain_id=target.privacy_domain_id AND head.target_runtime_id=target.runtime_target_id
   WHERE target.participant_id=NEW.participant_id AND target.privacy_domain_id=NEW.privacy_domain_id AND target.runtime_target_id=NEW.target_runtime_id
    AND target.state NOT IN ('OFFLINE','QUARANTINED','INCOMPATIBLE','NACKED')
    AND (target.state <> 'FAILED' OR target.active_generation_digest IS NOT NULL)) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-WALLET-CHALLENGE-SOURCE'; END IF;
 RETURN NEW;
END $$;
ALTER FUNCTION openpc.guard_wallet_rpc_challenge() OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.guard_wallet_rpc_challenge() FROM PUBLIC;
DROP TRIGGER IF EXISTS wallet_rpc_challenge_custody ON control.wallet_rpc_challenge;
CREATE TRIGGER wallet_rpc_challenge_custody BEFORE INSERT OR UPDATE OR DELETE ON control.wallet_rpc_challenge
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_wallet_rpc_challenge();

CREATE OR REPLACE FUNCTION openpc.guard_wallet_rpc_lease()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,control AS $$
DECLARE maximum_ms bigint:=${walletRpcProtocol.normalLeaseMs}; now_ms numeric:=floor(extract(epoch from clock_timestamp())*1000);
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-RETAINED'; END IF;
 IF NEW.participant_id<>current_setting('openpc.participant_id')::uuid
  OR NEW.privacy_domain_id<>current_setting('openpc.privacy_domain_id')::uuid
  OR current_setting('openpc.action_intent_id')<>'${walletRpcProtocol.authenticationAction}' THEN
  RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-CONTEXT'; END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.state<>'ACTIVE' OR NEW.state<>'REVOKED' OR NEW.lease_epoch<>OLD.lease_epoch+1
   OR NEW.revoked_at IS NULL OR NEW.operation_id=OLD.operation_id
   OR NEW.operation_id<>current_setting('openpc.operation_id')::uuid
   OR (to_jsonb(NEW)-ARRAY['state','lease_epoch','revoked_at','operation_id']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','lease_epoch','revoked_at','operation_id']) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-TRANSITION'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.duration_policy_digest IS NOT NULL THEN
  IF current_setting('openpc.test_ttl_profile',true) IS DISTINCT FROM 'LOCAL_TEST'
   OR 'sha256:'||encode(NEW.duration_policy_digest,'hex') IS DISTINCT FROM current_setting('openpc.test_ttl_digest',true) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-DURATION'; END IF;
  maximum_ms:=current_setting('openpc.test_wallet_rpc_lease_ttl_ms',true)::bigint;
 END IF;
 IF maximum_ms IS NULL OR maximum_ms NOT BETWEEN 1 AND 2147483647 OR NEW.expires_at_ms>NEW.issued_at_ms+maximum_ms
  OR NEW.issued_at_ms>now_ms OR NEW.expires_at_ms<=now_ms OR NEW.issued_at_ms%1000<>0 OR NEW.expires_at_ms%1000<>0
  OR NEW.state<>'ACTIVE' OR NEW.lease_epoch<>1 OR NEW.revoked_at IS NOT NULL
  OR NEW.operation_id<>current_setting('openpc.operation_id')::uuid
  OR NEW.audience<>'urn:openpc:rpc-proxy:'||NEW.target_runtime_id::text THEN
  RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-INITIAL'; END IF;
 IF NEW.claims_document<>jsonb_build_object('iss','${walletRpcProtocol.issuer}','aud',NEW.audience,'sub',NEW.identity_subject_id,
  'jti',NEW.lease_id,'version',1,'iat',NEW.issued_at_ms/1000,'exp',NEW.expires_at_ms/1000,
  'participantId',NEW.participant_id,'privacyDomainId',NEW.privacy_domain_id,'principalId',NEW.principal_id,
  'principalEpoch',NEW.principal_epoch::text,'participantEpoch',NEW.participant_epoch::text,'targetRuntimeId',NEW.target_runtime_id,
  'walletBindingId',NEW.wallet_binding_id,'walletEpoch',NEW.wallet_epoch::text,'chainId',NEW.chain_id::text,'walletAddress',NEW.wallet_address)
  OR NOT EXISTS(SELECT 1 FROM control.wallet_rpc_challenge challenge
   WHERE challenge.participant_id=NEW.participant_id AND challenge.privacy_domain_id=NEW.privacy_domain_id AND challenge.challenge_id=NEW.challenge_id
    AND challenge.principal_id=NEW.principal_id AND challenge.wallet_binding_id=NEW.wallet_binding_id AND challenge.wallet_epoch=NEW.wallet_epoch
    AND challenge.target_runtime_id=NEW.target_runtime_id AND challenge.consumed_lease_id=NEW.lease_id
    AND challenge.consumed_at IS NOT NULL AND challenge.expires_at_ms>now_ms)
  OR NOT EXISTS(SELECT 1 FROM control.wallet_binding wallet JOIN control.principal principal
   ON principal.participant_id=wallet.participant_id AND principal.principal_id=wallet.subject_id
   JOIN control.participant participant ON participant.participant_id=wallet.participant_id
   JOIN control.participant_membership member ON member.participant_id=principal.participant_id AND member.membership_id=principal.principal_id
   WHERE wallet.participant_id=NEW.participant_id AND wallet.privacy_domain_id=NEW.privacy_domain_id AND wallet.wallet_binding_id=NEW.wallet_binding_id
    AND wallet.subject_id=NEW.principal_id AND wallet.binding_epoch=NEW.wallet_epoch AND wallet.state='ACTIVE'
    AND wallet.wallet_address=NEW.wallet_address AND wallet.chain_id=NEW.chain_id AND principal.kind='USER' AND principal.state='ACTIVE'
    AND principal.authority_epoch=NEW.principal_epoch AND participant.state='ACTIVE' AND participant.authority_epoch=NEW.participant_epoch
    AND member.identity_subject_id=NEW.identity_subject_id) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-PROVENANCE'; END IF;
 RETURN NEW;
END $$;
ALTER FUNCTION openpc.guard_wallet_rpc_lease() OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.guard_wallet_rpc_lease() FROM PUBLIC;
DROP TRIGGER IF EXISTS wallet_rpc_lease_custody ON control.wallet_rpc_lease;
CREATE TRIGGER wallet_rpc_lease_custody BEFORE INSERT OR UPDATE OR DELETE ON control.wallet_rpc_lease
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_wallet_rpc_lease();

CREATE OR REPLACE FUNCTION openpc.require_wallet_rpc_lease_commit()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.consumed_lease_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM control.wallet_rpc_lease lease
  WHERE lease.participant_id=NEW.participant_id AND lease.privacy_domain_id=NEW.privacy_domain_id
   AND lease.lease_id=NEW.consumed_lease_id AND lease.challenge_id=NEW.challenge_id) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-WALLET-LEASE-ATOMIC-COMMIT'; END IF;
 RETURN NULL;
END $$;
ALTER FUNCTION openpc.require_wallet_rpc_lease_commit() OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.require_wallet_rpc_lease_commit() FROM PUBLIC;
DROP TRIGGER IF EXISTS wallet_rpc_challenge_lease_commit ON control.wallet_rpc_challenge;
CREATE CONSTRAINT TRIGGER wallet_rpc_challenge_lease_commit AFTER UPDATE ON control.wallet_rpc_challenge
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_wallet_rpc_lease_commit();
`;
