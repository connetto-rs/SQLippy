//! Audit coverage of authority tables.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE memberships (user_id TEXT, doc_id INT);
CREATE TABLE docs (id INT);
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY readable ON docs USING (EXISTS (SELECT 1 FROM memberships m WHERE m.doc_id = docs.id AND m.user_id = current_setting('app.user_id', true)));
CREATE FUNCTION record_authority() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;";

/// Counts authority audit findings through the public API.
fn findings(suffix: &str) -> usize {
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA}{suffix}")).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example());
    constrainer.set_rule_level("unaudited_authority_table", Level::Warn);
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(_) => 1,
            other => panic!("unexpected diagnostic {other}"),
        })
        .sum()
}

#[test]
fn authority_without_audit_is_reported() {
    assert_eq!(findings(""), 1);
}
#[test]
fn row_and_statement_audit_triggers_cover_declared_events() {
    for orientation in ["ROW", "STATEMENT"] {
        assert_eq!(
            findings(&format!(
                "CREATE TRIGGER audit_grants AFTER INSERT OR UPDATE OR DELETE ON memberships FOR EACH {orientation} EXECUTE FUNCTION record_authority();"
            )),
            0
        );
    }
}
#[test]
fn incomplete_or_before_audit_is_reported() {
    for trigger in [
        "AFTER INSERT OR UPDATE ON memberships FOR EACH ROW",
        "BEFORE INSERT OR UPDATE OR DELETE ON memberships FOR EACH ROW",
        "AFTER INSERT OR UPDATE OR DELETE ON docs FOR EACH ROW",
        "AFTER INSERT OR UPDATE OF doc_id OR DELETE ON memberships FOR EACH ROW",
    ] {
        assert_eq!(
            findings(&format!(
                "CREATE TRIGGER audit_grants {trigger} EXECUTE FUNCTION record_authority();"
            )),
            1
        );
    }
}

#[test]
fn undeclared_audit_function_does_not_exempt() {
    assert_eq!(findings("CREATE FUNCTION other_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
CREATE TRIGGER audit_grants AFTER INSERT OR UPDATE OR DELETE ON memberships FOR EACH ROW EXECUTE FUNCTION other_audit();"), 1);
}

#[test]
fn function_names_follow_postgresql_folding() {
    let schema = SCHEMA.replace("record_authority()", "PUBLIC.RECORD_AUTHORITY()");
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{schema}
CREATE TRIGGER audit_grants AFTER INSERT OR UPDATE OR DELETE ON memberships FOR EACH ROW EXECUTE FUNCTION PUBLIC.RECORD_AUTHORITY();")).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example());
    constrainer.set_rule_level("unaudited_authority_table", Level::Deny);
    assert!(constrainer.validate_schema(&database).is_ok());
}

#[test]
fn authority_reached_through_sql_helper_is_reported() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE memberships (user_id TEXT, doc_id INT);
CREATE TABLE docs (id INT);
CREATE FUNCTION allowed_docs() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT doc_id FROM memberships WHERE user_id = current_setting('app.user_id', true) $$;
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY readable ON docs USING (id IN (SELECT allowed_docs()));").unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example());
    constrainer.set_rule_level("unaudited_authority_table", Level::Deny);
    assert!(constrainer.validate_schema(&database).is_err());
}

#[test]
fn separate_triggers_cover_declared_events() {
    assert_eq!(findings(
        "CREATE TRIGGER audit_insert AFTER INSERT ON memberships EXECUTE FUNCTION record_authority();
         CREATE TRIGGER audit_update AFTER UPDATE ON memberships EXECUTE FUNCTION record_authority();
         CREATE TRIGGER audit_delete AFTER DELETE ON memberships EXECUTE FUNCTION record_authority();"
    ), 0);
}

#[test]
fn audit_function_uses_creation_search_path() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
        "CREATE SCHEMA audit; SET search_path = audit; {SCHEMA}
         CREATE TRIGGER audit_grants AFTER INSERT OR UPDATE OR DELETE ON memberships EXECUTE FUNCTION record_authority();"
    )).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example().with_audit_function(
        "audit",
        "record_authority",
        [WriteEvent::Insert, WriteEvent::Update, WriteEvent::Delete],
    ));
    constrainer.set_rule_level("unaudited_authority_table", Level::Deny);
    assert!(constrainer.validate_schema(&database).is_ok());
}

#[test]
fn inline_trigger_does_not_execute_declared_audit_function() {
    let database = ParserDB::parse(&sqlparser::dialect::GenericDialect {}, &format!("{SCHEMA} CREATE TRIGGER audit_grants AFTER INSERT OR UPDATE OR DELETE ON memberships FOR EACH ROW BEGIN SELECT 1; END;")).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example());
    constrainer.set_rule_level("unaudited_authority_table", Level::Deny);
    assert!(matches!(
        constrainer.validate_schema(&database),
        Err(Error::Violation(_))
    ));
}

#[test]
fn missing_audit_declaration_identifies_inactive_rule() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_credential("current_setting('app.user_id', true)")
            .unwrap(),
    );
    let diagnostics = constrainer.diagnostics(&database);
    let [Error::Inactive(inactive)] = diagnostics.as_slice() else {
        panic!("expected inactive audit rule");
    };
    assert_eq!(inactive.rule().name, "unaudited_authority_table");
    assert_eq!(inactive.missing(), Declaration::AuditFunctions);
    assert!(diagnostics[0].to_string().contains("audit functions"));
}

const TRAIL: &str = "CREATE TABLE users (id TEXT PRIMARY KEY);
CREATE TABLE account_events (id BIGINT PRIMARY KEY, user_id TEXT, operation TEXT NOT NULL);
ALTER TABLE account_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON account_events FOR SELECT USING (user_id = current_setting('app.user_id', true));
REVOKE UPDATE, DELETE, TRUNCATE ON account_events FROM PUBLIC;";

/// The messages of the authority audit findings on the audit trail schema
/// followed by `suffix`, with `account_events` declared a trail when
/// `declared`.
fn trail_findings(suffix: &str, declared: bool) -> Vec<String> {
    trail_findings_with(&format!("{TRAIL}{suffix}"), declared, |_| {})
}

/// The messages of the authority audit findings on `schema`, with
/// `account_events` declared a trail when `declared` and the constrainer
/// adjusted by `configure`.
fn trail_findings_with(
    schema: &str,
    declared: bool,
    configure: impl FnOnce(&mut GenericConstrainer<ParserDB>),
) -> Vec<String> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    let deployment = Deployment::example();
    constrainer.set_deployment(if declared {
        deployment.with_audit_trail("public", "account_events")
    } else {
        deployment
    });
    constrainer.set_rule_level("unaudited_authority_table", Level::Warn);
    configure(&mut constrainer);
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected diagnostic {other}"),
        })
        .collect()
}

#[test]
fn trail_read_by_its_users_is_an_authority_table() {
    let findings = trail_findings("", false);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].contains("lacks audit coverage"), "{findings:?}");
}

#[test]
fn declared_trail_nobody_rewrites_needs_no_audit() {
    assert_eq!(trail_findings("", true), Vec::<String>::new());
    assert_eq!(
        trail_findings(
            "CREATE ROLE trail_owner; CREATE ROLE root SUPERUSER;
             ALTER TABLE account_events OWNER TO trail_owner;
             CREATE ROLE writer; REVOKE ALL ON account_events FROM writer;
             GRANT SELECT, INSERT ON account_events TO writer;",
            true
        ),
        Vec::<String>::new()
    );
}

#[test]
fn declared_trail_some_role_may_rewrite_is_reported() {
    for (suffix, rewriter) in [
        (
            "GRANT TRUNCATE ON account_events TO PUBLIC;",
            "PUBLIC (TRUNCATE)",
        ),
        ("CREATE ROLE writer;", "'writer' (UPDATE, DELETE, TRUNCATE)"),
        (
            "CREATE ROLE writer; REVOKE ALL ON account_events FROM writer; GRANT DELETE ON account_events TO writer;",
            "'writer' (DELETE)",
        ),
        (
            "CREATE ROLE writer; REVOKE ALL ON account_events FROM writer; GRANT UPDATE (operation) ON account_events TO writer;",
            "'writer' (UPDATE)",
        ),
    ] {
        let findings = trail_findings(suffix, true);
        assert_eq!(findings.len(), 1, "{suffix}: {findings:?}");
        assert!(findings[0].contains(rewriter), "{suffix}: {findings:?}");
        assert!(
            !findings[0].contains("lacks audit coverage"),
            "{findings:?}"
        );
    }
}

#[test]
fn declared_trail_without_revoke_from_public_is_reported() {
    let schema = TRAIL.replace(
        "REVOKE UPDATE, DELETE, TRUNCATE ON account_events FROM PUBLIC;",
        "",
    );
    let findings = trail_findings_with(&schema, true, |_| {});
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("PUBLIC (UPDATE, DELETE, TRUNCATE)"),
        "{findings:?}"
    );
}

#[test]
fn declared_trail_rewritten_by_referential_action_is_reported() {
    for (action, reported) in [
        ("ON DELETE CASCADE", Some("ON DELETE CASCADE")),
        ("ON DELETE SET NULL", Some("ON DELETE SET NULL")),
        ("ON UPDATE CASCADE", Some("ON UPDATE CASCADE")),
        ("ON UPDATE SET DEFAULT", Some("ON UPDATE SET DEFAULT")),
        ("ON DELETE RESTRICT ON UPDATE NO ACTION", None),
        ("ON DELETE CASCADE NOT ENFORCED", None),
        ("", None),
    ] {
        let schema = TRAIL.replace(
            "user_id TEXT,",
            &format!("user_id TEXT REFERENCES users (id) {action},"),
        );
        let findings = trail_findings_with(&schema, true, |_| {});
        match reported {
            Some(reported) => {
                assert_eq!(findings.len(), 1, "{action}: {findings:?}");
                assert!(findings[0].contains(reported), "{action}: {findings:?}");
                assert!(findings[0].contains("'users'"), "{action}: {findings:?}");
            }
            None => assert!(findings.is_empty(), "{action}: {findings:?}"),
        }
    }
}

#[test]
fn allowed_referential_action_of_declared_trail_is_excused() {
    let schema = TRAIL.replace(
        "user_id TEXT,",
        "user_id TEXT CONSTRAINT account_events_user_fkey REFERENCES users (id) ON DELETE CASCADE,",
    );
    let findings = trail_findings_with(&schema, true, |constrainer| {
        constrainer.allow_referential_action(
            "unaudited_authority_table",
            TargetName::new("account_events", false),
            "account_events_user_fkey",
            ReferentialEvent::Delete,
        );
    });
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn trail_declared_in_another_schema_is_still_audited() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, TRAIL).unwrap();
    let mut constrainer: GenericConstrainer<ParserDB> = UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(Deployment::example().with_audit_trail("audit", "account_events"));
    constrainer.set_rule_level("unaudited_authority_table", Level::Deny);
    assert!(constrainer.validate_schema(&database).is_err());
}

#[test]
fn live_postgres_reads_the_credential_postgresql_stores_with_an_alias() {
    let (_container, database) = crate::live_catalog::catalog(
        "public",
        "CREATE ROLE probe_client;
         CREATE TABLE uploads (uploader text);
         ALTER TABLE uploads ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON uploads TO probe_client;
         CREATE POLICY own ON uploads TO probe_client USING (uploader = (SELECT current_setting('app.user_id', true)));",
    );
    let mut constrainer: GenericConstrainer<pg_diesel::PgDieselDatabase> =
        UnauditedAuthorityTable::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_app_role("probe_client")
            .with_credential("current_setting('app.user_id', true)")
            .expect("credential parses")
            .with_audit_function("public", "record_audit", [WriteEvent::Insert]),
    );
    constrainer.set_rule_level("unaudited_authority_table", Level::Warn);
    let objects: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected diagnostic {other}"),
        })
        .collect();
    assert_eq!(objects, ["uploads"]);
}
