-- SQLx-owned forward correction for the explicit-audience protocol.
-- Preserve all original signed records and the v1 tuple; active PTV writers use v2.
ALTER TABLE facts.canonical_fact
  DROP CONSTRAINT canonical_fact_schema_version_check,
  DROP CONSTRAINT canonical_fact_registered_schema,
  ADD CONSTRAINT canonical_fact_registered_schema CHECK (
    (schema_id=21006 AND schema_version='1.0.0' AND schema_digest=decode('b01a7c0d29f30b335aff75db0c26fea0287ea9fdd7e77b1c6f5d2de8b7ca0525','hex')) OR
    (schema_id=21103 AND schema_version='1.0.0' AND schema_digest=decode('b86eeaf46d4d23b047eab61e5e8e7a5dfd8e74525882005b316a93fb77125d38','hex')) OR
    (schema_id=21302 AND schema_version='1.0.0' AND schema_digest=decode('e161c1daddded265a1760c0d1cb53b0d02f54ba85e97da291d841ec824c744bb','hex')) OR
    (schema_id=21306 AND schema_version='2.0.0' AND schema_digest=decode('56489acf664c49cc19031b08e69566b785bfaaaa251fc5470e0a27144884fb00','hex'))
  );

-- A source verification instant is a decimal millisecond timestamp, not a digest.
CREATE OR REPLACE FUNCTION facts.bind_ptv_transaction(material bytea,cose bytea,nonce bytea,mac bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE m jsonb; original record; BEGIN
  IF material IS NULL OR octet_length(material)>8192 OR cose IS NULL OR octet_length(cose) NOT BETWEEN 65 AND 1048576 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_TRANSACTION_MATERIAL';
  END IF;
  m:=convert_from(material,'UTF8')::jsonb;
  IF jsonb_typeof(m) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(m))<>11
    OR m-ARRAY['participantId','privacyDomainId','runtimeTargetId','chainId','transactionHash','runtimeBindingId','candidateId','factDigest','admissionDigest','normalizedViewerDigest','sourceVerifiedAtMs']<>'{}'
    OR EXISTS(SELECT 1 FROM jsonb_each(m) field WHERE jsonb_typeof(field.value) IS DISTINCT FROM 'string')
    OR coalesce(m->>'transactionHash','')!~'^0x[0-9a-f]{64}$'
    OR coalesce(m->>'chainId','')!~'^[1-9][0-9]{0,19}$'
    OR coalesce(m->>'sourceVerifiedAtMs','')!~'^(0|[1-9][0-9]{0,18})$'
    OR (m->>'sourceVerifiedAtMs')::numeric>9223372036854775807
    OR EXISTS(SELECT 1 FROM unnest(ARRAY['factDigest','admissionDigest','normalizedViewerDigest']) k WHERE coalesce(m->>k,'')!~'^sha256:[0-9a-f]{64}$') THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_TRANSACTION_MATERIAL';
  END IF;
  PERFORM facts.assert_lifecycle_context(m->>'participantId',m->>'privacyDomainId');
  PERFORM facts.verify_ptv_capability('BIND_TRANSACTION',sha256(material||sha256(cose)),nonce,mac);
  SELECT f.* INTO STRICT original FROM facts.canonical_fact f
    WHERE f.candidate_id=m->>'candidateId' AND f.participant_id=m->>'participantId'
      AND f.privacy_domain_id=m->>'privacyDomainId';
  IF original.schema_id<>21306 OR original.state<>'ADMITTED'
    OR original.fact_digest<>decode(substr(m->>'factDigest',8),'hex')
    OR NOT coalesce((m->>'sourceVerifiedAtMs')::bigint BETWEEN 0 AND original.observed_at_ms,false)
    OR EXISTS(SELECT 1 FROM facts.ptv_transaction_lookup prior
      WHERE prior.participant_id=m->>'participantId' AND prior.privacy_domain_id=m->>'privacyDomainId'
        AND prior.chain_id=(m->>'chainId')::numeric
        AND prior.transaction_hash=m->>'transactionHash'
        AND (prior.admission_digest<>decode(substr(m->>'admissionDigest',8),'hex')
          OR prior.normalized_viewer_digest<>decode(substr(m->>'normalizedViewerDigest',8),'hex')
          OR prior.runtime_binding_id<>m->>'runtimeBindingId')) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_TRANSACTION_CONFLICT';
  END IF;
  INSERT INTO facts.ptv_transaction_lookup(candidate_id,participant_id,privacy_domain_id,runtime_target_id,
    chain_id,transaction_hash,runtime_binding_id,admission_digest,normalized_viewer_digest,fact_digest,source_cose,source_verified_at_ms)
    VALUES(m->>'candidateId',m->>'participantId',m->>'privacyDomainId',m->>'runtimeTargetId',
      (m->>'chainId')::numeric,m->>'transactionHash',m->>'runtimeBindingId',decode(substr(m->>'admissionDigest',8),'hex'),
      decode(substr(m->>'normalizedViewerDigest',8),'hex'),original.fact_digest,cose,(m->>'sourceVerifiedAtMs')::bigint);
END $$;
ALTER FUNCTION facts.bind_ptv_transaction(bytea,bytea,bytea,bytea) OWNER TO openpc_facts_lifecycle_owner;
REVOKE ALL ON FUNCTION facts.bind_ptv_transaction(bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.bind_ptv_transaction(bytea,bytea,bytea,bytea) TO openpc_fact_bridge_writer;

CREATE OR REPLACE FUNCTION facts.commit_ptv_index(material bytea,cose bytea,nonce bytea,mac bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE m jsonb; s jsonb; entry jsonb; head record; matched record;
  known_count bigint; now_ms bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
  IF material IS NULL OR octet_length(material)>1048576 OR cose IS NULL
    OR octet_length(cose) NOT BETWEEN 65 AND 1049600 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_MATERIAL';
  END IF;
  m:=convert_from(material,'UTF8')::jsonb; s:=m->'scope';
  IF jsonb_typeof(m) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(m))<>15
    OR m-ARRAY['schemaId','schemaVersion','schemaDigest','purpose','scope','publicationId','sequence',
      'predecessorDigest','sourceDigest','entries','entriesDigest','notBeforeMs','expiresAtMs','maxAgeMs','signerKeyId']<>'{}'
    OR jsonb_typeof(s) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(s))<>5
    OR s-ARRAY['participantId','privacyDomainId','runtimeTargetId','chainId','genesisHash']<>'{}'
    OR (m->>'schemaId') IS DISTINCT FROM '21308' OR m->>'schemaVersion' IS DISTINCT FROM '2.0.0'
    OR m->>'schemaDigest' IS DISTINCT FROM 'sha256:56489acf664c49cc19031b08e69566b785bfaaaa251fc5470e0a27144884fb00'
    OR m->>'purpose' IS DISTINCT FROM 'openpc:ptv-transaction-index:v2'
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
  SELECT sequence,signed_digest INTO head FROM facts.ptv_index_publication
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric
    ORDER BY sequence DESC LIMIT 1;
  IF (m->>'sequence')::bigint IS DISTINCT FROM coalesce(head.sequence,0)+1
    OR (head.sequence IS NULL AND m->'predecessorDigest' IS DISTINCT FROM 'null'::jsonb)
    OR (head.sequence IS NOT NULL AND m->>'predecessorDigest' IS DISTINCT FROM 'sha256:'||encode(head.signed_digest,'hex')) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_SEQUENCE';
  END IF;
  SELECT count(DISTINCT transaction_hash) INTO known_count FROM facts.ptv_transaction_lookup
    WHERE participant_id=s->>'participantId' AND privacy_domain_id=s->>'privacyDomainId'
      AND runtime_target_id=s->>'runtimeTargetId' AND chain_id=(s->>'chainId')::numeric;
  IF known_count<>jsonb_array_length(m->'entries')
    OR (SELECT count(DISTINCT e->>'transactionHash') FROM jsonb_array_elements(m->'entries') e)<>known_count THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_INDEX_INCOMPLETE';
  END IF;
  FOR entry IN SELECT * FROM jsonb_array_elements(m->'entries') LOOP
    SELECT l.runtime_binding_id,l.fact_digest,f.state,f.fresh_until_ms,a.fact_id,g.canonical_generation,
      r.state ready_state,r.shard_verified,r.shard_digest,r.shard_cose_sign1,
      EXISTS(SELECT 1 FROM facts.occurrence_conflict c JOIN facts.semantic_occurrence o
        ON o.participant_id=c.participant_id AND o.privacy_domain_id=c.privacy_domain_id AND o.occurrence_digest=c.occurrence_digest
        WHERE o.candidate_id=l.candidate_id) conflicting
      INTO matched FROM facts.ptv_transaction_lookup l
      JOIN facts.canonical_fact f USING(candidate_id,participant_id,privacy_domain_id)
      JOIN facts.canonical_identity_allocation a USING(candidate_id,participant_id,privacy_domain_id,generation_id)
      JOIN facts.canonical_generation g USING(participant_id,privacy_domain_id,fact_profile_id,generation_id)
      LEFT JOIN facts.readiness_gate r USING(participant_id,privacy_domain_id,generation_id)
      WHERE l.participant_id=s->>'participantId' AND l.privacy_domain_id=s->>'privacyDomainId'
        AND l.runtime_target_id=s->>'runtimeTargetId' AND l.chain_id=(s->>'chainId')::numeric
        AND l.transaction_hash=entry->>'transactionHash'
      ORDER BY g.canonical_generation DESC,a.delta_sequence DESC LIMIT 1;
    IF NOT FOUND OR matched.state<>'FINALIZED' OR matched.fresh_until_ms<=now_ms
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
  INSERT INTO facts.ptv_index_publication(participant_id,privacy_domain_id,runtime_target_id,chain_id,sequence,
    publication_id,predecessor_digest,original_cose,signed_digest,source_digest,entries,not_before_ms,expires_at_ms)
    VALUES(s->>'participantId',s->>'privacyDomainId',s->>'runtimeTargetId',(s->>'chainId')::numeric,(m->>'sequence')::bigint,
      (m->>'publicationId')::uuid,decode(substr(m->>'predecessorDigest',8),'hex'),cose,sha256(cose),
      decode(substr(m->>'sourceDigest',8),'hex'),m->'entries',(m->>'notBeforeMs')::bigint,(m->>'expiresAtMs')::bigint);
END $$;
ALTER FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) OWNER TO openpc_facts_lifecycle_owner;
REVOKE ALL ON FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.commit_ptv_index(bytea,bytea,bytea,bytea) TO openpc_fact_bridge_writer;
