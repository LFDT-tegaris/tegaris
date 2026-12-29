use super::*;

fn anchor(number: u64) -> ChainAnchor {
    ChainAnchor {
        chain_environment_id: "test".into(),
        chain_id: 42,
        block_number: number,
        block_hash: Digest::of(b"block"),
        state_root: Digest::of(b"state"),
        canonical_generation: 1,
        observed_at_ns: 1,
    }
}

#[test]
fn finite_range_is_exact_inclusive_and_does_not_pin_the_sample() {
    let scope = ReadBlockAuthority::CanonicalRange {
        minimum_block: "9007199254740993".into(),
        maximum_block: "9007199254740995".into(),
    };
    for block in 9_007_199_254_740_993..=9_007_199_254_740_995 {
        assert!(scope.require_anchor(42, &anchor(block)).is_ok());
    }
    for block in [9_007_199_254_740_992, 9_007_199_254_740_996] {
        assert!(matches!(
            scope.require_number(block),
            Err(RuntimeError::Denied)
        ));
    }
    assert!(
        scope
            .require_anchor(43, &anchor(9_007_199_254_740_994))
            .is_err()
    );
}

#[test]
fn pinned_scope_still_requires_original_number_hash_and_state_root() {
    let mut head = anchor(16);
    let scope = ReadBlockAuthority::Pinned {
        block_number: "16".into(),
        block_hash: head.block_hash.clone(),
        state_root: head.state_root.clone(),
    };
    assert!(scope.require_anchor(42, &head).is_ok());
    head.block_hash = Digest::of(b"reorg");
    assert!(scope.require_anchor(42, &head).is_err());
    head = anchor(16);
    head.state_root = Digest::of(b"wrong state");
    assert!(scope.require_anchor(42, &head).is_err());
    assert!(scope.require_anchor(42, &anchor(17)).is_err());
}

#[test]
fn malformed_unknown_unbounded_and_imprecise_bounds_fail_closed() {
    for text in [
        r#"{"mode":"LATEST"}"#,
        r#"{"mode":"CANONICAL_RANGE","minimum_block":"1"}"#,
        r#"{"mode":"CANONICAL_RANGE","minimum_block":1,"maximum_block":2}"#,
        r#"{"mode":"CANONICAL_RANGE","minimum_block":"1","maximum_block":"2","extra":true}"#,
        r#"{"mode":"CANONICAL_RANGE","minimum_block":"1","maximum_block":"2","maximum_block":"3"}"#,
    ] {
        assert!(serde_json::from_str::<ReadBlockAuthority>(text).is_err());
    }
    for (min, max) in [
        ("01", "2"),
        ("-1", "2"),
        ("3", "2"),
        ("1", "18446744073709551616"),
        ("1", "latest"),
    ] {
        assert!(
            ReadBlockAuthority::CanonicalRange {
                minimum_block: min.into(),
                maximum_block: max.into()
            }
            .validate()
            .is_err()
        );
    }
}
