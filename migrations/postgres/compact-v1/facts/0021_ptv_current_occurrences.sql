-- Derived pointers only. Original signatures, eligibility and predecessor
-- checks remain on the Fact owner path. Never fall back on invalidation.
LOCK TABLE facts.ptv_transaction_lookup IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE facts.ptv_current_occurrence (
    participant_id text NOT NULL,
    privacy_domain_id text NOT NULL,
    runtime_target_id text NOT NULL,
    chain_id numeric(20,0) NOT NULL,
    transaction_hash text NOT NULL,
    candidate_id text NOT NULL UNIQUE REFERENCES facts.ptv_transaction_lookup(candidate_id),
    canonical_generation numeric(20,0) NOT NULL,
    delta_sequence numeric(20,0) NOT NULL,
    renew_at_ms bigint NOT NULL,
    published boolean NOT NULL DEFAULT false,
    PRIMARY KEY (participant_id,privacy_domain_id,runtime_target_id,chain_id,transaction_hash)
);
CREATE INDEX ptv_current_due ON facts.ptv_current_occurrence
    (participant_id,privacy_domain_id,runtime_target_id,chain_id,renew_at_ms,transaction_hash);

-- Abort rather than silently seed a partial projection under tenant RLS.
SET LOCAL row_security = off;
INSERT INTO facts.ptv_current_occurrence (participant_id,privacy_domain_id,runtime_target_id,chain_id,transaction_hash,candidate_id,canonical_generation,delta_sequence,renew_at_ms)
SELECT DISTINCT ON (l.participant_id,l.privacy_domain_id,l.runtime_target_id,l.chain_id,l.transaction_hash)
    l.participant_id,l.privacy_domain_id,l.runtime_target_id,l.chain_id,l.transaction_hash,
    l.candidate_id,g.canonical_generation,a.delta_sequence,
    f.observed_at_ms+(f.fresh_until_ms-f.observed_at_ms)/2
FROM facts.ptv_transaction_lookup l
JOIN facts.canonical_fact f USING(candidate_id,participant_id,privacy_domain_id)
JOIN facts.canonical_identity_allocation a USING(candidate_id,participant_id,privacy_domain_id,generation_id)
JOIN facts.canonical_generation g USING(participant_id,privacy_domain_id,fact_profile_id,generation_id)
ORDER BY l.participant_id,l.privacy_domain_id,l.runtime_target_id,l.chain_id,l.transaction_hash,
    g.canonical_generation DESC,a.delta_sequence DESC;
SET LOCAL row_security = on;

ALTER TABLE facts.ptv_current_occurrence ENABLE ROW LEVEL SECURITY;
ALTER TABLE facts.ptv_current_occurrence FORCE ROW LEVEL SECURITY;
REVOKE ALL ON facts.ptv_current_occurrence FROM PUBLIC;
CREATE POLICY lifecycle_context ON facts.ptv_current_occurrence TO openpc_facts_lifecycle_owner
    USING(facts.matches_context(participant_id,privacy_domain_id))
    WITH CHECK(facts.matches_context(participant_id,privacy_domain_id));
CREATE POLICY read_context ON facts.ptv_current_occurrence FOR SELECT TO openpc_fact_bridge_writer
    USING(facts.matches_context(participant_id,privacy_domain_id));
GRANT SELECT,INSERT,UPDATE ON facts.ptv_current_occurrence TO openpc_facts_lifecycle_owner;
GRANT SELECT ON facts.ptv_current_occurrence TO openpc_fact_bridge_writer;

-- Executed inside bind_ptv_transaction, before its transaction commits.
CREATE FUNCTION facts.advance_ptv_occurrence() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE item record;
BEGIN
    SELECT g.canonical_generation,a.delta_sequence,
        f.observed_at_ms+(f.fresh_until_ms-f.observed_at_ms)/2 renew_at_ms
    INTO STRICT item FROM facts.canonical_fact f
    JOIN facts.canonical_identity_allocation a USING(candidate_id,participant_id,privacy_domain_id,generation_id)
    JOIN facts.canonical_generation g USING(participant_id,privacy_domain_id,fact_profile_id,generation_id)
    WHERE f.candidate_id=NEW.candidate_id AND f.participant_id=NEW.participant_id
        AND f.privacy_domain_id=NEW.privacy_domain_id;
    INSERT INTO facts.ptv_current_occurrence AS prior VALUES(
        NEW.participant_id,NEW.privacy_domain_id,NEW.runtime_target_id,NEW.chain_id,
        NEW.transaction_hash,NEW.candidate_id,item.canonical_generation,item.delta_sequence,item.renew_at_ms,false)
    ON CONFLICT (participant_id,privacy_domain_id,runtime_target_id,chain_id,transaction_hash)
    DO UPDATE SET published=false,candidate_id=excluded.candidate_id, canonical_generation=excluded.canonical_generation,
        delta_sequence=excluded.delta_sequence, renew_at_ms=excluded.renew_at_ms
    WHERE (prior.canonical_generation,prior.delta_sequence) <
          (excluded.canonical_generation,excluded.delta_sequence);
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='OPENPC_PTV_OCCURRENCE_ORDER';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION facts.advance_ptv_occurrence() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION facts.advance_ptv_occurrence() TO openpc_facts_lifecycle_owner;
CREATE TRIGGER advance_ptv_occurrence AFTER INSERT ON facts.ptv_transaction_lookup
    FOR EACH ROW EXECUTE FUNCTION facts.advance_ptv_occurrence();
