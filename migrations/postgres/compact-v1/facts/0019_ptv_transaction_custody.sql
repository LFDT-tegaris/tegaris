-- SQLx-owned additive PTV custody. Existing signed schema tuples and rows are immutable.
ALTER TABLE facts.canonical_fact DROP CONSTRAINT canonical_fact_registered_schema,
  ADD CONSTRAINT canonical_fact_registered_schema CHECK (
    (schema_id=21006 AND schema_digest=decode('b01a7c0d29f30b335aff75db0c26fea0287ea9fdd7e77b1c6f5d2de8b7ca0525','hex')) OR
    (schema_id=21103 AND schema_digest=decode('b86eeaf46d4d23b047eab61e5e8e7a5dfd8e74525882005b316a93fb77125d38','hex')) OR
    (schema_id=21302 AND schema_digest=decode('e161c1daddded265a1760c0d1cb53b0d02f54ba85e97da291d841ec824c744bb','hex'))
  );

CREATE TABLE facts.ptv_transaction_lookup (
  candidate_id text PRIMARY KEY REFERENCES facts.canonical_fact(candidate_id) ON DELETE RESTRICT,
  participant_id text NOT NULL,
  privacy_domain_id text NOT NULL,
  runtime_target_id text NOT NULL CHECK(runtime_target_id::uuid::text=runtime_target_id),
  chain_id numeric(20,0) NOT NULL CHECK(chain_id BETWEEN 1 AND 18446744073709551615),
  transaction_hash text NOT NULL CHECK(transaction_hash~'^0x[0-9a-f]{64}$'),
  runtime_binding_id text NOT NULL CHECK(runtime_binding_id::uuid::text=runtime_binding_id),
  admission_digest bytea NOT NULL CHECK(octet_length(admission_digest)=32),
  normalized_viewer_digest bytea NOT NULL CHECK(octet_length(normalized_viewer_digest)=32),
  source_cose bytea NOT NULL CHECK(octet_length(source_cose) BETWEEN 65 AND 1048576),
  source_verified_at_ms bigint NOT NULL CHECK(source_verified_at_ms>=0),
  fact_digest bytea NOT NULL CHECK(octet_length(fact_digest)=32),
  recorded_at timestamptz(6) NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX ptv_transaction_lookup_scope ON facts.ptv_transaction_lookup
  (participant_id,privacy_domain_id,runtime_target_id,chain_id,transaction_hash);

CREATE TABLE facts.ptv_index_publication (
  participant_id text NOT NULL,
  privacy_domain_id text NOT NULL,
  runtime_target_id text NOT NULL,
  chain_id numeric(20,0) NOT NULL,
  sequence bigint NOT NULL CHECK(sequence>0),
  publication_id uuid NOT NULL UNIQUE CHECK(uuid_extract_version(publication_id)=7),
  predecessor_digest bytea CHECK(octet_length(predecessor_digest)=32),
  original_cose bytea NOT NULL CHECK(octet_length(original_cose) BETWEEN 65 AND 1049600),
  signed_digest bytea NOT NULL CHECK(octet_length(signed_digest)=32 AND signed_digest=sha256(original_cose)),
  source_digest bytea NOT NULL CHECK(octet_length(source_digest)=32),
  entries jsonb NOT NULL CHECK(jsonb_typeof(entries)='array' AND jsonb_array_length(entries)<=4096),
  not_before_ms bigint NOT NULL CHECK(not_before_ms>=0),
  expires_at_ms bigint NOT NULL CHECK(expires_at_ms>not_before_ms),
  recorded_at timestamptz(6) NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(participant_id,privacy_domain_id,runtime_target_id,chain_id,sequence),
  CHECK((sequence=1)=(predecessor_digest IS NULL))
);
CREATE TABLE facts.ptv_mutation_capability (
  nonce bytea PRIMARY KEY CHECK(octet_length(nonce)=32),
  operation text NOT NULL CHECK(operation IN ('BIND_TRANSACTION','PUBLISH_INDEX')),
  binding bytea NOT NULL CHECK(octet_length(binding)=32),
  mac bytea NOT NULL CHECK(octet_length(mac)=32)
);
REVOKE ALL ON facts.ptv_mutation_capability FROM PUBLIC;
GRANT SELECT,INSERT ON facts.ptv_mutation_capability TO openpc_facts_capability_owner;

DO $$ DECLARE name text; BEGIN
  FOREACH name IN ARRAY ARRAY['ptv_transaction_lookup','ptv_index_publication'] LOOP
    EXECUTE format('ALTER TABLE facts.%I ENABLE ROW LEVEL SECURITY',name);
    EXECUTE format('ALTER TABLE facts.%I FORCE ROW LEVEL SECURITY',name);
    EXECUTE format('CREATE POLICY lifecycle_context ON facts.%I TO openpc_facts_lifecycle_owner USING(facts.matches_context(participant_id,privacy_domain_id)) WITH CHECK(facts.matches_context(participant_id,privacy_domain_id))',name);
    EXECUTE format('CREATE POLICY read_context ON facts.%I FOR SELECT TO openpc_fact_bridge_writer,openpc_policy_fact_reader USING(facts.matches_context(participant_id,privacy_domain_id))',name);
    EXECUTE format('REVOKE ALL ON facts.%I FROM PUBLIC',name);
    EXECUTE format('GRANT SELECT,INSERT ON facts.%I TO openpc_facts_lifecycle_owner',name);
    EXECUTE format('GRANT SELECT ON facts.%I TO openpc_fact_bridge_writer',name);
    IF name='ptv_transaction_lookup' THEN
      GRANT SELECT(candidate_id,participant_id,privacy_domain_id,runtime_target_id,chain_id,transaction_hash,
        runtime_binding_id,admission_digest,normalized_viewer_digest,fact_digest,recorded_at)
        ON facts.ptv_transaction_lookup TO openpc_policy_fact_reader;
    ELSE
      EXECUTE format('GRANT SELECT ON facts.%I TO openpc_policy_fact_reader',name);
    END IF;
    EXECUTE format('CREATE TRIGGER ptv_immutable BEFORE UPDATE OR DELETE ON facts.%I FOR EACH ROW EXECUTE FUNCTION facts.reject_immutable_mutation()',name);
  END LOOP;
END $$;

CREATE FUNCTION facts.verify_ptv_capability(operation text,binding bytea,nonce bytea,mac bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE secret bytea; expected bytea; mismatch integer:=0; i integer; BEGIN
  IF operation IS NULL OR operation NOT IN ('BIND_TRANSACTION','PUBLISH_INDEX')
    OR NOT coalesce(octet_length(binding)=32 AND octet_length(nonce)=32 AND octet_length(mac)=32,false) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='OPENPC_PTV_CAPABILITY';
  END IF;
  SELECT verifier_secret INTO STRICT secret FROM facts.mutation_capability_secret WHERE secret_version=1;
  expected:=public.hmac(convert_to('OPENPC_FACTSTORE_PTV_'||operation||'_V1','UTF8')||binding||nonce,secret,'sha256');
  FOR i IN 0..31 LOOP mismatch:=mismatch | (get_byte(expected,i) # get_byte(mac,i)); END LOOP;
  IF mismatch<>0 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='OPENPC_PTV_CAPABILITY'; END IF;
  INSERT INTO facts.ptv_mutation_capability VALUES(nonce,operation,binding,mac);
END $$;
ALTER FUNCTION facts.verify_ptv_capability(text,bytea,bytea,bytea) OWNER TO openpc_facts_capability_owner;
REVOKE ALL ON FUNCTION facts.verify_ptv_capability(text,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.verify_ptv_capability(text,bytea,bytea,bytea) TO openpc_facts_lifecycle_owner;

CREATE FUNCTION facts.lock_ptv_publication_scope(participant text,privacy text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN
  PERFORM facts.assert_lifecycle_context(participant,privacy);
END $$;
ALTER FUNCTION facts.lock_ptv_publication_scope(text,text) OWNER TO openpc_facts_lifecycle_owner;
REVOKE ALL ON FUNCTION facts.lock_ptv_publication_scope(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.lock_ptv_publication_scope(text,text) TO openpc_fact_bridge_writer;

CREATE FUNCTION facts.bind_ptv_transaction(material bytea,cose bytea,nonce bytea,mac bytea)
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
    OR EXISTS(SELECT 1 FROM unnest(ARRAY['factDigest','admissionDigest','normalizedViewerDigest','sourceVerifiedAtMs']) k WHERE coalesce(m->>k,'')!~'^sha256:[0-9a-f]{64}$') THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_PTV_TRANSACTION_MATERIAL';
  END IF;
  PERFORM facts.assert_lifecycle_context(m->>'participantId',m->>'privacyDomainId');
  PERFORM facts.verify_ptv_capability('BIND_TRANSACTION',sha256(material||sha256(cose)),nonce,mac);
  SELECT f.* INTO STRICT original FROM facts.canonical_fact f
    WHERE f.candidate_id=m->>'candidateId' AND f.participant_id=m->>'participantId'
      AND f.privacy_domain_id=m->>'privacyDomainId';
  IF original.schema_id<>21302 OR original.state<>'ADMITTED'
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

CREATE FUNCTION facts.commit_ptv_index(material bytea,cose bytea,nonce bytea,mac bytea)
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
    OR (m->>'schemaId') IS DISTINCT FROM '21304' OR m->>'schemaVersion' IS DISTINCT FROM '1.0.0'
    OR m->>'purpose' IS DISTINCT FROM 'openpc:ptv-transaction-index:v1'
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

-- Extend existing ordered delivery without changing retained envelopes.
ALTER TABLE facts.admission_delivery_head DROP CONSTRAINT admission_delivery_head_fact_type_check,
  ADD CONSTRAINT admission_delivery_head_fact_type_check CHECK(fact_type IN ('CONTRACT_STATE_CALL','RELATIONSHIP','EXTERNAL_DECISION','TRANSACTION_VISIBILITY'));
CREATE OR REPLACE FUNCTION facts.materialize_admission_delivery(material bytea,data bytea,nonce bytea,mac bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE m jsonb; d jsonb; original record; prior facts.admission_delivery_event%ROWTYPE;
  next_sequence bigint; event jsonb; binding bytea; BEGIN
  IF NOT coalesce(octet_length(material) BETWEEN 1 AND 16384 AND octet_length(data) BETWEEN 1 AND 4096,false) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_FACT_DELIVERY_MATERIAL';
  END IF;
  m:=convert_from(material,'UTF8')::jsonb; d:=convert_from(data,'UTF8')::jsonb;
  IF jsonb_typeof(m) IS DISTINCT FROM 'object' OR jsonb_typeof(d) IS DISTINCT FROM 'object'
    OR m-ARRAY['participantId','privacyDomainId','candidateId','generationId','factType','eventId','signedFactDigest','sourceProfileDigest','sourcePayloadDigest','authorityGeneration','occurredAt','correlationId']<>'{}'
    OR (SELECT count(*) FROM jsonb_object_keys(m))<>12
    OR EXISTS(SELECT 1 FROM jsonb_each(m) field WHERE jsonb_typeof(field.value) IS DISTINCT FROM 'string')
    OR m->>'factType' NOT IN ('CONTRACT_STATE_CALL','RELATIONSHIP','EXTERNAL_DECISION','TRANSACTION_VISIBILITY') THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_FACT_DELIVERY_MATERIAL';
  END IF;
  PERFORM facts.assert_lifecycle_context(m->>'participantId',m->>'privacyDomainId');
  -- assert_lifecycle_context holds the existing exclusive policy/source fence.
  binding:=sha256(facts.capability_field(1,material)||facts.capability_field(2,data));
  PERFORM facts.verify_admission_delivery_capability(binding,nonce,mac);
  SELECT f.generation_id,a.fact_id,f.signed_fact_digest,
    to_char(f.admitted_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') occurred_at INTO STRICT original
    FROM facts.retained_fact_identity f JOIN facts.canonical_identity_allocation a
      USING(candidate_id,participant_id,privacy_domain_id,generation_id)
    JOIN facts.outbox o USING(candidate_id,participant_id,privacy_domain_id)
    WHERE f.participant_id=m->>'participantId' AND f.privacy_domain_id=m->>'privacyDomainId'
      AND f.candidate_id=m->>'candidateId' AND o.fact_digest=f.fact_digest;
  IF m->>'generationId' IS DISTINCT FROM original.generation_id
    OR m->>'eventId' IS DISTINCT FROM original.fact_id::text
    OR m->>'signedFactDigest' IS DISTINCT FROM 'sha256:'||encode(original.signed_fact_digest,'hex')
    OR m->>'correlationId' IS DISTINCT FROM m->>'candidateId'
    OR m->>'occurredAt' IS DISTINCT FROM original.occurred_at
    OR coalesce(m->>'sourceProfileDigest','')!~'^sha256:[0-9a-f]{64}$'
    OR coalesce(m->>'sourcePayloadDigest','')!~'^sha256:[0-9a-f]{64}$'
    OR coalesce(m->>'authorityGeneration','')!~'^sha256:[0-9a-f]{64}$'
    OR coalesce(m->>'occurredAt','')!~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
    OR d IS DISTINCT FROM jsonb_build_object('candidateId','urn:openpc:resource:'||(m->>'candidateId'),
      'factArtifactId','urn:openpc:resource:'||(m->>'candidateId'),'artifactDigest',m->>'sourcePayloadDigest',
      'sourceProfileDigest',m->>'sourceProfileDigest','sourceNeutral',true) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_FACT_DELIVERY_BINDING';
  END IF;
  SELECT * INTO prior FROM facts.admission_delivery_event WHERE candidate_id=m->>'candidateId';
  IF FOUND THEN
    IF prior.source_material<>material OR prior.data_bytes<>data THEN
      RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OPENPC_FACT_DELIVERY_REPLAY_CONFLICT';
    END IF;
    RETURN prior.envelope;
  END IF;
  INSERT INTO facts.admission_delivery_head VALUES(m->>'participantId',m->>'privacyDomainId',m->>'factType',1)
    ON CONFLICT(participant_id,privacy_domain_id,fact_type) DO UPDATE SET sequence=facts.admission_delivery_head.sequence+1
    RETURNING sequence INTO next_sequence;
  event:=jsonb_build_object('specversion','1.0','id',m->>'eventId','source','urn:openpc:service:LS-FACT-BRIDGE',
    'type','io.openpc.fact.candidate.admitted.v1','subject','urn:openpc:resource:'||(m->>'candidateId'),
    'time',m->>'occurredAt','datacontenttype','application/json',
    'dataschema','https://schemas.openpc.local/event-payloads.schema.json#/$defs/FactCandidateAdmitted',
    'participantid','urn:openpc:participant:'||(m->>'participantId'),
    'privacydomainid','urn:openpc:privacy-domain:'||(m->>'privacyDomainId'),
    'correlationid',m->>'correlationId','authoritygeneration',m->>'authorityGeneration',
    'sequence',next_sequence::text,'datadigest','sha256:'||encode(sha256(data),'hex'),'data',d);
  INSERT INTO facts.admission_delivery_event(candidate_id,participant_id,privacy_domain_id,fact_type,sequence,
    event_id,generation_id,source_material,source_material_digest,data_bytes,envelope)
    VALUES(m->>'candidateId',m->>'participantId',m->>'privacyDomainId',m->>'factType',next_sequence,
      (m->>'eventId')::uuid,m->>'generationId',material,sha256(material),data,event);
  RETURN event;
END $$;
