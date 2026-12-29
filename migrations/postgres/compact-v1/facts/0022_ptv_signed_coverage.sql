-- Content-addressed pages are not permission evidence without the signed root.
CREATE TABLE facts.ptv_index_page (
    participant_id text NOT NULL,
    privacy_domain_id text NOT NULL,
    runtime_target_id text NOT NULL,
    chain_id numeric(20,0) NOT NULL,
    prefix text NOT NULL,
    first_hash text NOT NULL,
    last_hash text NOT NULL,
    entry_count integer NOT NULL CHECK(entry_count BETWEEN 1 AND 512),
    page_digest bytea NOT NULL CHECK (page_digest=sha256(payload)),
    payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 2 AND 1048576),
    PRIMARY KEY(participant_id,privacy_domain_id,runtime_target_id,chain_id,page_digest)
);
CREATE FUNCTION facts.ptv_page_bounds() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE page jsonb:=convert_from(NEW.payload,'UTF8')::jsonb;
BEGIN
    NEW.first_hash:=page->0->>'transactionHash';
    NEW.last_hash:=page->-1->>'transactionHash';
    NEW.prefix:=left(NEW.first_hash,5);
    NEW.entry_count:=jsonb_array_length(page);
    IF EXISTS(SELECT 1 FROM jsonb_array_elements(page) e WHERE left(e->>'transactionHash',5) IS DISTINCT FROM NEW.prefix) THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_PAGE_RANGE';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER derive_ptv_page_bounds BEFORE INSERT ON facts.ptv_index_page
    FOR EACH ROW EXECUTE FUNCTION facts.ptv_page_bounds();
REVOKE ALL ON facts.ptv_index_page FROM PUBLIC;
ALTER TABLE facts.ptv_index_page ENABLE ROW LEVEL SECURITY;
ALTER TABLE facts.ptv_index_page FORCE ROW LEVEL SECURITY;
CREATE POLICY scoped_read ON facts.ptv_index_page FOR SELECT
    TO openpc_fact_bridge_writer,openpc_policy_fact_reader,openpc_facts_lifecycle_owner
    USING(facts.matches_context(participant_id,privacy_domain_id));
CREATE POLICY scoped_write ON facts.ptv_index_page FOR INSERT TO openpc_fact_bridge_writer
    WITH CHECK(facts.matches_context(participant_id,privacy_domain_id));
GRANT SELECT ON facts.ptv_index_page TO openpc_fact_bridge_writer,openpc_policy_fact_reader,openpc_facts_lifecycle_owner;
GRANT INSERT ON facts.ptv_index_page TO openpc_fact_bridge_writer;
CREATE TRIGGER ptv_page_immutable BEFORE UPDATE OR DELETE ON facts.ptv_index_page
    FOR EACH ROW EXECUTE FUNCTION facts.reject_immutable_mutation();

CREATE INDEX ptv_unpublished ON facts.ptv_current_occurrence
    (participant_id,privacy_domain_id,runtime_target_id,chain_id) WHERE NOT published;
ALTER TABLE facts.ptv_index_publication ADD COLUMN coverage jsonb;
-- Any change to the eligibility of an original invalidates the clean-page
-- shortcut in the same transaction. Current admission still verifies custody.
CREATE FUNCTION facts.dirty_ptv_occurrence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF TG_TABLE_NAME='canonical_fact' THEN
    UPDATE facts.ptv_current_occurrence SET published=false WHERE candidate_id=NEW.candidate_id AND published;
  ELSIF TG_TABLE_NAME='readiness_gate' THEN
    UPDATE facts.ptv_current_occurrence h SET published=false FROM facts.canonical_fact f
      WHERE f.participant_id=NEW.participant_id AND f.privacy_domain_id=NEW.privacy_domain_id
      AND f.generation_id=NEW.generation_id AND h.candidate_id=f.candidate_id AND h.published;
  ELSE
    UPDATE facts.ptv_current_occurrence h SET published=false FROM facts.semantic_occurrence o
      WHERE o.participant_id=NEW.participant_id AND o.privacy_domain_id=NEW.privacy_domain_id
      AND o.occurrence_digest=NEW.occurrence_digest AND h.candidate_id=o.candidate_id AND h.published;
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION facts.dirty_ptv_occurrence() OWNER TO openpc_facts_lifecycle_owner;
REVOKE ALL ON FUNCTION facts.dirty_ptv_occurrence() FROM PUBLIC;
CREATE TRIGGER ptv_fact_changed AFTER UPDATE OF state ON facts.canonical_fact
    FOR EACH ROW WHEN (OLD.schema_id=21306 AND NEW.state IS DISTINCT FROM OLD.state)
    EXECUTE FUNCTION facts.dirty_ptv_occurrence();
CREATE TRIGGER ptv_shard_changed AFTER UPDATE ON facts.readiness_gate
    FOR EACH ROW WHEN (OLD.state='READY' AND NEW IS DISTINCT FROM OLD)
    EXECUTE FUNCTION facts.dirty_ptv_occurrence();
CREATE TRIGGER ptv_conflict AFTER INSERT ON facts.occurrence_conflict
    FOR EACH ROW EXECUTE FUNCTION facts.dirty_ptv_occurrence();

-- Keep legacy expiry enforcement. Only the separate signed coverage protocol
-- can attest immutable occurrences against a fresh canonical checkpoint.
CREATE OR REPLACE FUNCTION facts.commit_ptv_index(material bytea,cose bytea,nonce bytea,mac bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE old_pages jsonb; dirty_prefixes text[]; bounds record; page_id text; page jsonb; previous_hash text; seen bigint:=0; covered boolean; m jsonb; s jsonb; entry jsonb; head record; matched record;
  known_count bigint; now_ms bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
  IF material IS NULL OR octet_length(material)>1048576 OR cose IS NULL
    OR octet_length(cose) NOT BETWEEN 65 AND 1049600 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_MATERIAL';
  END IF;
  m:=convert_from(material,'UTF8')::jsonb; s:=m->'scope';
  covered:=m ? 'coverage';
  IF jsonb_typeof(m) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(m))<>(15+covered::integer)
    OR m-ARRAY['schemaId','schemaVersion','schemaDigest','purpose','scope','publicationId','sequence',
      'predecessorDigest','sourceDigest','entries','entriesDigest','notBeforeMs','expiresAtMs','maxAgeMs','signerKeyId','coverage']<>'{}'
    OR jsonb_typeof(s) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(s))<>5
    OR s-ARRAY['participantId','privacyDomainId','runtimeTargetId','chainId','genesisHash']<>'{}'
    OR (covered AND NOT coalesce(
        m->>'schemaId'='21310' AND m->>'schemaVersion'='1.0.0'
        AND m->>'purpose'='openpc:ptv-covered-index:v1'
        AND m->>'schemaDigest'='sha256:29295a6cf19aa39405c71d00edc32f7bd1eb75d5dbabd917d371d9cac00adf31'
        AND jsonb_typeof(m->'coverage')='object'
        AND m->'entries'='[]'::jsonb AND jsonb_array_length(m->'coverage'->'pages')<=8192
        AND jsonb_typeof(m->'coverage'->'entryCount')='number'
        AND (m->'coverage'->>'observedAtMs')::bigint BETWEEN 1 AND (m->>'notBeforeMs')::bigint
        AND (m->>'expiresAtMs')::bigint-(m->'coverage'->>'observedAtMs')::bigint<=(m->>'maxAgeMs')::bigint
        AND m->'coverage'->>'anchorHash'~'^0x[0-9a-f]{64}$'
        AND m->'coverage'->>'profileDigest'~'^sha256:[0-9a-f]{64}$'
        AND m->'coverage'->>'evidenceDigest'~'^sha256:[0-9a-f]{64}$',false))
    OR (NOT covered AND ((m->>'schemaId') IS DISTINCT FROM '21308' OR m->>'schemaVersion' IS DISTINCT FROM '2.0.0'
    OR m->>'schemaDigest' IS DISTINCT FROM 'sha256:56489acf664c49cc19031b08e69566b785bfaaaa251fc5470e0a27144884fb00'
    OR m->>'purpose' IS DISTINCT FROM 'openpc:ptv-transaction-index:v2'))
    OR jsonb_typeof(m->'entries') IS DISTINCT FROM 'array' OR jsonb_array_length(m->'entries')>4096
    OR coalesce(s->>'genesisHash','')!~'^0x[0-9a-f]{64}$'
    OR EXISTS(SELECT 1 FROM unnest(ARRAY['schemaDigest','sourceDigest','entriesDigest','signerKeyId']) k
      WHERE coalesce(m->>k,'')!~'^sha256:[0-9a-f]{64}$')
    OR NOT coalesce((m->>'notBeforeMs')::bigint<=now_ms AND (m->>'expiresAtMs')::bigint>now_ms
      AND (m->>'expiresAtMs')::bigint-(m->>'notBeforeMs')::bigint BETWEEN 1 AND (m->>'maxAgeMs')::bigint,false) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_MATERIAL';
  END IF;
  PERFORM facts.assert_lifecycle_context(s->>'participantId',s->>'privacyDomainId');
  PERFORM facts.verify_ptv_capability('PUBLISH_INDEX',sha256(material||sha256(cose)),nonce,mac);
  SELECT sequence,signed_digest,coverage INTO head FROM facts.ptv_index_publication
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric
    ORDER BY sequence DESC LIMIT 1;
  IF (m->>'sequence')::bigint IS DISTINCT FROM coalesce(head.sequence,0)+1
    OR (head.sequence IS NULL AND m->'predecessorDigest' IS DISTINCT FROM 'null'::jsonb)
    OR (head.sequence IS NOT NULL AND m->>'predecessorDigest' IS DISTINCT FROM 'sha256:'||encode(head.signed_digest,'hex')) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_SEQUENCE';
  END IF;
  IF NOT (covered AND head.coverage IS NOT NULL
    AND head.coverage->'pages'=m->'coverage'->'pages'
    AND head.coverage->'entryCount'=m->'coverage'->'entryCount'
    AND head.coverage->'anchorHeight'=m->'coverage'->'anchorHeight'
    AND head.coverage->'anchorHash'=m->'coverage'->'anchorHash'
    AND NOT EXISTS (SELECT 1 FROM facts.ptv_current_occurrence
      WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
        AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric AND NOT published)) IS TRUE THEN
  SELECT count(*) INTO known_count FROM facts.ptv_current_occurrence
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric;
  IF known_count IS DISTINCT FROM (CASE WHEN covered THEN (m->'coverage'->>'entryCount')::bigint
      ELSE jsonb_array_length(m->'entries') END) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_INCOMPLETE';
  END IF;
  SELECT coalesce(jsonb_object_agg(digest,true),'{}'::jsonb) INTO old_pages
    FROM jsonb_array_elements_text(head.coverage->'pages') digest;
  SELECT array_agg(DISTINCT left(transaction_hash,5)) INTO dirty_prefixes FROM facts.ptv_current_occurrence
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric AND NOT published;
  FOR page_id IN SELECT jsonb_array_elements_text(CASE WHEN covered THEN m->'coverage'->'pages' ELSE '["legacy"]'::jsonb END) LOOP
    IF covered THEN
      -- Unmodified ranges were authenticated by the predecessor. Dirty
      -- ranges always go through the per-occurrence guard below.
      IF old_pages ? page_id THEN
        SELECT prefix,first_hash,last_hash,entry_count INTO STRICT bounds FROM facts.ptv_index_page
          WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
            AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric
            AND page_digest=decode(substr(page_id,8),'hex');
        IF NOT coalesce(bounds.prefix=ANY(dirty_prefixes),false) THEN
          IF previous_hash COLLATE "C">=bounds.first_hash COLLATE "C" THEN
            RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_ORDER';
          END IF;
          seen:=seen+bounds.entry_count;
          previous_hash:=bounds.last_hash;
          CONTINUE;
        END IF;
      END IF;
      SELECT convert_from(payload,'UTF8')::jsonb INTO STRICT page FROM facts.ptv_index_page
        WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
          AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric
          AND page_digest=decode(substr(page_id,8),'hex');
      IF jsonb_array_length(page) NOT BETWEEN 1 AND 512 THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_PAGE_SIZE';
      END IF;
    ELSE
      page:=m->'entries';
    END IF;
    FOR entry IN SELECT * FROM jsonb_array_elements(page) LOOP
      IF previous_hash COLLATE "C">=(entry->>'transactionHash') COLLATE "C" THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_ORDER';
      END IF;
      previous_hash:=entry->>'transactionHash';
      seen:=seen+1;
    SELECT l.runtime_binding_id,l.fact_digest,f.state,f.fresh_until_ms,a.fact_id,g.canonical_generation,
      r.state ready_state,r.shard_verified,r.shard_digest,r.shard_cose_sign1,
      EXISTS(SELECT 1 FROM facts.occurrence_conflict c JOIN facts.semantic_occurrence o
        ON o.participant_id=c.participant_id AND o.privacy_domain_id=c.privacy_domain_id AND o.occurrence_digest=c.occurrence_digest
        WHERE o.candidate_id=l.candidate_id) conflicting
      INTO matched FROM facts.ptv_current_occurrence h JOIN facts.ptv_transaction_lookup l USING(candidate_id,participant_id,privacy_domain_id)
      JOIN facts.canonical_fact f USING(candidate_id,participant_id,privacy_domain_id)
      JOIN facts.canonical_identity_allocation a USING(candidate_id,participant_id,privacy_domain_id,generation_id)
      JOIN facts.canonical_generation g USING(participant_id,privacy_domain_id,fact_profile_id,generation_id)
      LEFT JOIN facts.readiness_gate r USING(participant_id,privacy_domain_id,generation_id)
      WHERE h.participant_id=s->>'participantId' AND h.privacy_domain_id=s->>'privacyDomainId'
        AND h.runtime_target_id=s->>'runtimeTargetId' AND h.chain_id=(s->>'chainId')::numeric
        AND h.transaction_hash=entry->>'transactionHash'
      ORDER BY g.canonical_generation DESC,a.delta_sequence DESC LIMIT 1;
    IF NOT FOUND OR matched.state<>'FINALIZED' OR (NOT covered AND matched.fresh_until_ms<=now_ms)
      OR matched.ready_state IS DISTINCT FROM 'READY' OR matched.shard_verified IS DISTINCT FROM true
      OR matched.conflicting OR entry->>'runtimeBindingId' IS DISTINCT FROM matched.runtime_binding_id
      OR entry->>'factId' IS DISTINCT FROM 'urn:openpc:fact:'||matched.fact_id::text
      OR entry->>'factDigest' IS DISTINCT FROM 'sha256:'||encode(matched.fact_digest,'hex')
      OR entry->>'shardManifestDigest' IS DISTINCT FROM 'sha256:'||encode(sha256(matched.shard_cose_sign1),'hex')
      OR entry->>'shardContentDigest' IS DISTINCT FROM 'sha256:'||encode(matched.shard_digest,'hex')
      OR (entry->>'canonicalGeneration')::numeric IS DISTINCT FROM matched.canonical_generation THEN
      RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_FACT_CUSTODY';
    END IF;
    END LOOP;
  END LOOP;
  IF seen<>known_count THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_INCOMPLETE';
  END IF;
  END IF;
  INSERT INTO facts.ptv_index_publication(participant_id,privacy_domain_id,runtime_target_id,chain_id,sequence,
    publication_id,predecessor_digest,original_cose,signed_digest,source_digest,entries,not_before_ms,expires_at_ms,coverage)
    VALUES(s->>'participantId',s->>'privacyDomainId',s->>'runtimeTargetId',(s->>'chainId')::numeric,(m->>'sequence')::bigint,
      (m->>'publicationId')::uuid,decode(substr(m->>'predecessorDigest',8),'hex'),cose,sha256(cose),
      decode(substr(m->>'sourceDigest',8),'hex'),m->'entries',(m->>'notBeforeMs')::bigint,(m->>'expiresAtMs')::bigint,m->'coverage');
  UPDATE facts.ptv_current_occurrence SET published=true
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric AND NOT published;
END $$;
ALTER FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) OWNER TO openpc_facts_lifecycle_owner;
REVOKE ALL ON FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) TO openpc_fact_bridge_writer;
