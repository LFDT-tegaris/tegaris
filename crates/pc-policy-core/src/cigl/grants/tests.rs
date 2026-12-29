use super::*;

struct Subjects {
    authenticated: bool,
}
impl CurrentInteractionSubjects for Subjects {
    fn participant_id(&self) -> &str {
        "participant"
    }
    fn privacy_domain_id(&self) -> &str {
        "privacy"
    }
    fn require_current(&self, now_ns: u64) -> RuntimeResult<()> {
        if self.authenticated && (10..20).contains(&now_ns) {
            Ok(())
        } else {
            Err(RuntimeError::ExpiredAuthorization)
        }
    }
    fn matches(&self, subject: &GrantSubject) -> RuntimeResult<bool> {
        Ok(match subject {
            GrantSubject::Role { id } => matches!(id.as_str(), "role" | "other-role"),
            GrantSubject::User { id } => id == "user",
            GrantSubject::Group { id } => id == "group",
            GrantSubject::Workload { id } => id == "workload",
            GrantSubject::Participant { id } => id == self.participant_id(),
            GrantSubject::AnyAuthenticated {} => self.authenticated,
        })
    }
}
fn grant(
    id: &str,
    interaction: &str,
    subject: GrantSubject,
    effect: GrantEffect,
) -> InteractionGrant {
    InteractionGrant {
        grant_id: id.into(),
        runtime_binding_id: interaction.into(),
        selector: [1; 4],
        subject,
        effect,
        surface: InteractionSurface::RawSubmission,
        status: GrantStatus::Active,
    }
}
fn set(grants: Vec<InteractionGrant>) -> InteractionGrantSet {
    InteractionGrantSet {
        profile_id: "profile".into(),
        profile_revision: 1,
        profile_digest: Digest::of("profile"),
        participant_id: "participant".into(),
        privacy_domain_id: "privacy".into(),
        status: GrantStatus::Active,
        grants,
    }
}
fn evaluate(
    set: &InteractionGrantSet,
    required: &[&str],
) -> RuntimeResult<Vec<MatchedInteraction>> {
    let digest = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &digest,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::RawSubmission,
    };
    set.match_required(
        &required.iter().map(|id| require(id)).collect::<Vec<_>>(),
        &scope,
        &Subjects {
            authenticated: true,
        },
        15,
    )
}
#[test]
fn every_required_frame_needs_allow_and_deny_wins_in_every_order() {
    let mut rows = vec![
        grant(
            "a",
            "first",
            GrantSubject::Role { id: "role".into() },
            GrantEffect::Allow,
        ),
        grant(
            "b",
            "second",
            GrantSubject::Group { id: "group".into() },
            GrantEffect::Allow,
        ),
    ];
    assert_eq!(
        evaluate(&set(rows.clone()), &["first", "second", "first"])
            .unwrap()
            .len(),
        3
    );
    assert!(evaluate(&set(rows.clone()), &["first", "third"]).is_err());
    rows.push(grant(
        "deny",
        "second",
        GrantSubject::AnyAuthenticated {},
        GrantEffect::Deny,
    ));
    assert!(matches!(
        evaluate(&set(rows.clone()), &["first", "second"]),
        Err(RuntimeError::Denied)
    ));
    rows.reverse();
    assert!(matches!(
        evaluate(&set(rows), &["second", "first"]),
        Err(RuntimeError::Denied)
    ));
}
#[test]
fn human_read_keeps_one_role_across_frames_and_checks_denies_for_other_roles() {
    let digest = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &digest,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::EthCall,
    };
    let subjects = Subjects {
        authenticated: true,
    };
    let role_grant = |id, binding, role: &str, effect| InteractionGrant {
        surface: InteractionSurface::EthCall,
        ..grant(id, binding, GrantSubject::Role { id: role.into() }, effect)
    };
    let mut grants = set(vec![
        role_grant("first-allow", "first", "role", GrantEffect::Allow),
        role_grant("second-other", "second", "other-role", GrantEffect::Allow),
    ]);
    let mut common = BTreeSet::from(["role".into(), "other-role".into()]);
    grants
        .match_read_role(require("first"), &scope, &subjects, 15, &mut common)
        .unwrap();
    assert_eq!(common, BTreeSet::from(["role".into()]));
    assert!(matches!(
        grants.match_read_role(require("second"), &scope, &subjects, 15, &mut common),
        Err(RuntimeError::Denied)
    ));
    grants.grants.push(role_grant(
        "second-shared",
        "second",
        "role",
        GrantEffect::Allow,
    ));
    grants
        .match_read_role(require("second"), &scope, &subjects, 15, &mut common)
        .unwrap();
    grants.grants.push(role_grant(
        "second-deny",
        "second",
        "other-role",
        GrantEffect::Deny,
    ));
    assert!(matches!(
        grants.match_read_role(require("second"), &scope, &subjects, 15, &mut common),
        Err(RuntimeError::Denied)
    ));
}
#[test]
fn signed_read_restrictions_keep_independent_roles_and_frames() {
    let base = Digest::of("base");
    let profile = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &profile,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::EthCall,
    };
    let subjects = Subjects {
        authenticated: true,
    };
    let allow = |id, binding, role: &str| InteractionGrant {
        surface: InteractionSurface::EthCall,
        ..grant(
            id,
            binding,
            GrantSubject::Role { id: role.into() },
            GrantEffect::Allow,
        )
    };
    let grants = set(vec![
        allow("leaf-first", "leaf", "role"),
        allow("leaf-other", "leaf", "other-role"),
        allow("control-first", "control", "role"),
        allow("entry-first", "entry", "role"),
        allow("middle-first", "middle", "role"),
    ]);
    let mut current = grants.grants[1..].to_vec();
    let keys = restrict_stale_grants(&base, &grants.grants, &current, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        keys,
        BTreeSet::from([read_restriction_key(&base, "leaf", [1; 4], Some("leaf-first")).unwrap()])
    );
    let evaluate = |binding: &str,
                    roles: &mut BTreeSet<String>,
                    base_activation: &Digest,
                    deny_keys: &BTreeSet<String>| {
        grants.match_restricted_interactions(
            &[require(binding)],
            &scope,
            &subjects,
            15,
            Some(roles),
            Some(&GrantRestrictions {
                base_activation,
                deny_keys,
            }),
        )
    };
    let mut first = BTreeSet::from(["role".to_owned()]);
    assert!(matches!(
        evaluate("leaf", &mut first, &base, &keys),
        Err(RuntimeError::Denied)
    ));
    assert!(evaluate("control", &mut first, &base, &keys).is_ok());
    let mut other = BTreeSet::from(["other-role".to_owned()]);
    assert!(evaluate("leaf", &mut other, &base, &keys).is_ok());
    let retained_path = [require("entry"), require("middle")];
    let path_with_leaf = [require("entry"), require("middle"), require("leaf")];
    let restriction = GrantRestrictions {
        base_activation: &base,
        deny_keys: &keys,
    };
    assert!(
        grants
            .match_restricted_interactions(
                &retained_path,
                &scope,
                &subjects,
                15,
                Some(&mut first),
                Some(&restriction),
            )
            .is_ok()
    );
    assert!(matches!(
        grants.match_restricted_interactions(
            &path_with_leaf,
            &scope,
            &subjects,
            15,
            Some(&mut first),
            Some(&restriction),
        ),
        Err(RuntimeError::Denied)
    ));
    let successor = Digest::of("new approved base");
    assert!(evaluate("leaf", &mut first, &successor, &keys).is_ok());
    current.push(InteractionGrant {
        effect: GrantEffect::Deny,
        ..allow("leaf-deny", "leaf", "role")
    });
    let keys = restrict_stale_grants(&base, &grants.grants, &current, false)
        .unwrap()
        .unwrap();
    assert!(matches!(
        evaluate("leaf", &mut other, &base, &keys),
        Err(RuntimeError::Denied)
    ));
    assert!(evaluate("control", &mut first, &base, &keys).is_ok());
}

#[test]
fn disabled_wrong_surface_and_cross_principal_rows_cannot_authorize() {
    let allow = grant(
        "a",
        "first",
        GrantSubject::Role { id: "role".into() },
        GrantEffect::Allow,
    );
    let mut row = allow.clone();
    row.status = GrantStatus::Disabled;
    assert!(evaluate(&set(vec![row]), &["first"]).is_err());
    let mut row = allow.clone();
    row.surface = InteractionSurface::EthCall;
    assert!(evaluate(&set(vec![row]), &["first"]).is_err());
    for subject in [
        GrantSubject::User { id: "role".into() },
        GrantSubject::Workload { id: "role".into() },
        GrantSubject::Group { id: "role".into() },
        GrantSubject::Participant { id: "role".into() },
    ] {
        let mut row = allow.clone();
        row.subject = subject;
        assert!(evaluate(&set(vec![row]), &["first"]).is_err());
    }
    let mut disabled_deny = allow.clone();
    disabled_deny.grant_id = "deny".into();
    disabled_deny.effect = GrantEffect::Deny;
    disabled_deny.status = GrantStatus::Disabled;
    assert!(evaluate(&set(vec![allow, disabled_deny]), &["first"]).is_ok());
}
#[test]
fn any_authenticated_is_explicit_and_cannot_resurrect_absent_or_stale_identity() {
    let set = set(vec![grant(
        "a",
        "first",
        GrantSubject::AnyAuthenticated {},
        GrantEffect::Allow,
    )]);
    let digest = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &digest,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::RawSubmission,
    };
    assert!(
        set.match_required(
            &[require("first")],
            &scope,
            &Subjects {
                authenticated: false
            },
            15
        )
        .is_err()
    );
    for now in [9, 20, u64::MAX] {
        assert!(
            set.match_required(
                &[require("first")],
                &scope,
                &Subjects {
                    authenticated: true
                },
                now
            )
            .is_err()
        );
    }
    for invalid in [
        r#"{"kind":"ANY_AUTHENTICATED","id":""}"#,
        r#"{"kind":"ROLE","id":"role","any":true}"#,
        r#"{"kind":"UNDEFINED"}"#,
    ] {
        assert!(
            serde_json::from_str::<GrantSubject>(invalid).is_err(),
            "{invalid}"
        );
    }
    let mut set = set;
    set.grants[0].subject = GrantSubject::Role { id: String::new() };
    assert!(evaluate(&set, &["first"]).is_err());
}
#[test]
fn stale_profile_foreign_tenant_disabled_profile_and_duplicate_ids_fail_closed() {
    let valid = set(vec![grant(
        "a",
        "first",
        GrantSubject::AnyAuthenticated {},
        GrantEffect::Allow,
    )]);
    let mut mutations = Vec::new();
    let mut set = valid.clone();
    set.participant_id = "foreign".into();
    mutations.push(set);
    let mut set = valid.clone();
    set.privacy_domain_id = "foreign".into();
    mutations.push(set);
    let mut set = valid.clone();
    set.profile_revision = 2;
    mutations.push(set);
    let mut set = valid.clone();
    set.profile_digest = Digest::of("changed");
    mutations.push(set);
    let mut set = valid.clone();
    set.status = GrantStatus::Disabled;
    mutations.push(set);
    let mut set = valid.clone();
    set.grants.push(set.grants[0].clone());
    mutations.push(set);
    for set in mutations {
        assert!(evaluate(&set, &["first"]).is_err());
    }
}

#[test]
fn unresolved_subject_owner_cannot_be_ignored_after_another_allow() {
    struct Unavailable;
    impl CurrentInteractionSubjects for Unavailable {
        fn participant_id(&self) -> &str {
            "participant"
        }
        fn privacy_domain_id(&self) -> &str {
            "privacy"
        }
        fn require_current(&self, _: u64) -> RuntimeResult<()> {
            Ok(())
        }
        fn matches(&self, subject: &GrantSubject) -> RuntimeResult<bool> {
            if matches!(subject, GrantSubject::Group { .. }) {
                Err(RuntimeError::RuntimeUnavailable)
            } else {
                Ok(true)
            }
        }
    }
    let set = set(vec![
        grant(
            "allow",
            "first",
            GrantSubject::AnyAuthenticated {},
            GrantEffect::Allow,
        ),
        grant(
            "unresolved",
            "first",
            GrantSubject::Group { id: "group".into() },
            GrantEffect::Deny,
        ),
    ]);
    let digest = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &digest,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::RawSubmission,
    };
    assert!(matches!(
        set.match_required(&[require("first")], &scope, &Unavailable, 15),
        Err(RuntimeError::RuntimeUnavailable)
    ));
}

fn require(id: &str) -> RequiredMethodInteraction<'_> {
    RequiredMethodInteraction {
        interaction_id: id,
        runtime_binding_id: id,
        selector: [1; 4],
    }
}

#[test]
fn shared_target_grants_cover_multiple_profile_edges_and_a_shared_deny_defeats_them() {
    let digest = Digest::of("profile");
    let scope = GrantScope {
        profile_id: "profile",
        profile_revision: 1,
        profile_digest: &digest,
        participant_id: "participant",
        privacy_domain_id: "privacy",
        surface: InteractionSurface::RawSubmission,
    };
    let required = [
        RequiredMethodInteraction {
            interaction_id: "path-one",
            runtime_binding_id: "shared-target",
            selector: [1; 4],
        },
        RequiredMethodInteraction {
            interaction_id: "path-two",
            runtime_binding_id: "shared-target",
            selector: [1; 4],
        },
    ];
    let mut snapshot = set(vec![grant(
        "shared",
        "shared-target",
        GrantSubject::AnyAuthenticated {},
        GrantEffect::Allow,
    )]);
    let matched = snapshot
        .match_required(
            &required,
            &scope,
            &Subjects {
                authenticated: true,
            },
            15,
        )
        .unwrap();
    assert_eq!(matched.len(), 2);
    assert_eq!(matched[0].grant_ids, matched[1].grant_ids);
    let mut other_selector = grant(
        "other-selector-deny",
        "shared-target",
        GrantSubject::AnyAuthenticated {},
        GrantEffect::Deny,
    );
    other_selector.selector = [2; 4];
    snapshot.grants.push(other_selector);
    assert!(
        snapshot
            .match_required(
                &required,
                &scope,
                &Subjects {
                    authenticated: true
                },
                15
            )
            .is_ok()
    );
    snapshot.grants.push(grant(
        "global-deny",
        "shared-target",
        GrantSubject::Role { id: "role".into() },
        GrantEffect::Deny,
    ));
    assert!(matches!(
        snapshot.match_required(
            &required,
            &scope,
            &Subjects {
                authenticated: true
            },
            15
        ),
        Err(RuntimeError::Denied)
    ));
}
