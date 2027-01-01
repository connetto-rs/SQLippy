//! `SECURITY DEFINER` function rules observed through the public constrainer
//! API. The search path shapes were measured on PostgreSQL 17 and 18 with a
//! caller holding a temporary `docs` table over a three-row `public.docs`.

use std::fmt::Write as _;

use crate::common::edited;
use sql_traits::errors::LookupError;
use sql_traits::structs::{Deployment as Requests, SessionSetting, SettingValue};
use sqlippy::prelude::*;
use sqlparser::{ast::DataType, dialect::PostgreSqlDialect};

/// Rule, level and function of every finding, failing on any error other than
/// a rule the deployment leaves inactive.
fn findings<C: Constrainer<Database = ParserDB>>(
    constrainer: &C,
    sql: &str,
) -> Vec<(String, Level, String)> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
    let mut found: Vec<_> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) => Some((
                violation.rule().name.to_owned(),
                violation.level(),
                violation.object().to_owned(),
            )),
            Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    found.sort();
    found
}

/// Functions the rule reports.
fn reported(rule: impl Into<GenericConstrainer<ParserDB>>, sql: &str) -> Vec<String> {
    findings(&rule.into(), sql)
        .into_iter()
        .map(|(_, _, function)| function)
        .collect()
}

const DOCS: &str = "CREATE TABLE docs (id INT);";

#[test]
fn a_definer_body_resolved_at_call_time_without_its_own_path_is_denied() {
    assert_eq!(
        reported(
            DefinerWithoutSearchPath::default(),
            &format!(
                "{DOCS}
                 CREATE FUNCTION string_body() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   AS 'SELECT count(*) FROM docs';
                 CREATE FUNCTION plpgsql_body() RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
                   AS $$ BEGIN RETURN (SELECT count(*) FROM docs); END $$;
                 CREATE FUNCTION reset_later(n INT) RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = '' AS 'SELECT count(*) FROM public.docs';
                 ALTER FUNCTION reset_later(INT) RESET search_path;"
            ),
        ),
        ["plpgsql_body()", "reset_later(INT)", "string_body()"]
    );
}

#[test]
fn bound_bodies_pinned_paths_and_invoker_functions_pass() {
    assert_eq!(
        reported(
            DefinerWithoutSearchPath::default(),
            &format!(
                "{DOCS}
                 CREATE FUNCTION returned() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   RETURN (SELECT count(*) FROM docs);
                 CREATE FUNCTION atomic() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   BEGIN ATOMIC SELECT count(*) FROM docs; END;
                 CREATE FUNCTION emptied() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = '' AS 'SELECT count(*) FROM public.docs';
                 CREATE FUNCTION captured() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path FROM CURRENT AS 'SELECT count(*) FROM docs';
                 CREATE FUNCTION pinned_later() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   AS 'SELECT count(*) FROM public.docs';
                 ALTER FUNCTION pinned_later() SET search_path = '';
                 CREATE FUNCTION invoker() RETURNS BIGINT LANGUAGE sql
                   AS 'SELECT count(*) FROM docs';"
            ),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_path_leaving_the_temporary_schema_implicit_or_early_is_reported() {
    assert_eq!(
        reported(
            DefinerTemporarySchemaNotLast::default(),
            &format!(
                "{DOCS}
                 CREATE FUNCTION implicit() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = public AS 'SELECT count(*) FROM docs';
                 CREATE FUNCTION early() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = pg_temp, public AS 'SELECT count(*) FROM docs';
                 CREATE FUNCTION last() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = public, pg_temp AS 'SELECT count(*) FROM docs';
                 CREATE FUNCTION emptied() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   SET search_path = '' AS 'SELECT count(*) FROM public.docs';
                 CREATE FUNCTION unpinned() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                   AS 'SELECT count(*) FROM docs';"
            ),
        ),
        ["early()", "emptied()", "implicit()"]
    );
}

#[test]
fn an_empty_definer_path_is_fixed_by_naming_pg_temp_after_pg_catalog() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION role_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
           SET search_path = '' AS 'SELECT count(*) FROM pg_roles';",
    )
    .expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> = DefinerTemporarySchemaNotLast::default().into();
    let diagnostics = constrainer.diagnostics(&database);
    let [Error::Violation(violation)] = diagnostics.as_slice() else {
        panic!("expected one violation");
    };
    assert_eq!(
        violation.message(),
        "`SECURITY DEFINER` function 'role_count()' sets `search_path = ''` and leaves `pg_temp` out, so it is searched first."
    );
    assert_eq!(
        violation.resolution(),
        "ALTER FUNCTION role_count() SET search_path = pg_catalog, pg_temp;"
    );
}

const PROTECTED: &str = "
    CREATE ROLE anon;
    CREATE TABLE docs (id INT, owner TEXT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    CREATE TABLE open_notes (id INT);";

fn exposed(deployment: Deployment, sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(deployment);
    findings(&constrainer, &format!("{PROTECTED}{sql}"))
        .into_iter()
        .map(|(_, _, function)| function)
        .collect()
}

#[test]
fn a_definer_over_a_protected_table_that_public_can_execute_is_reported() {
    assert_eq!(
        exposed(
            Deployment::default(),
            "CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';
             CREATE FUNCTION wipe_docs() RETURNS VOID LANGUAGE sql SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'DELETE FROM public.docs';
             CREATE FUNCTION note_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.open_notes';
             CREATE FUNCTION invoker_count() RETURNS BIGINT LANGUAGE sql
               SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';",
        ),
        ["doc_count()", "wipe_docs()"]
    );
}

#[test]
fn a_definer_is_named_by_the_arguments_a_revoke_takes() {
    let owner = "CREATE FUNCTION doc_owner(doc INT, OUT owner TEXT) RETURNS TEXT LANGUAGE sql
                   SECURITY DEFINER SET search_path = pg_catalog, pg_temp
                   AS 'SELECT owner FROM public.docs WHERE id = doc';";
    assert_eq!(exposed(Deployment::default(), owner), ["doc_owner(INT)"]);
    assert_eq!(
        exposed(
            Deployment::default(),
            &format!("{owner} REVOKE EXECUTE ON FUNCTION doc_owner(INT) FROM PUBLIC;")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn revoking_from_public_clears_it_unless_an_anonymous_role_still_executes() {
    let revoked = "CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
                     SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';
                   REVOKE EXECUTE ON FUNCTION doc_count() FROM PUBLIC;";
    assert_eq!(
        exposed(Deployment::default(), revoked),
        Vec::<String>::new()
    );
    let anon = || Deployment::default().with_anonymous_role("anon");
    assert_eq!(exposed(anon(), revoked), Vec::<String>::new());
    assert_eq!(
        exposed(
            anon(),
            &format!("{revoked} GRANT EXECUTE ON FUNCTION doc_count() TO anon;")
        ),
        ["doc_count()"]
    );
    assert_eq!(
        exposed(
            anon(),
            &format!("ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO anon; {revoked}")
        ),
        ["doc_count()"]
    );
}

#[test]
fn a_definer_over_a_protected_table_that_an_app_role_can_execute_is_reported() {
    let helpers = "
        CREATE ROLE app NOLOGIN;
        CREATE ROLE readers NOLOGIN;
        CREATE ROLE auditor NOLOGIN;
        GRANT readers TO app;
        GRANT SELECT ON docs TO app;
        CREATE FUNCTION doc_ids() RETURNS SETOF INT LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT id FROM public.docs';
        CREATE FUNCTION doc_owned(doc INT) RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp
          AS 'SELECT EXISTS (SELECT FROM public.docs WHERE id = doc AND owner IS NOT NULL)';
        CREATE FUNCTION audit_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';
        CREATE FUNCTION visible_doc_ids() RETURNS SETOF INT LANGUAGE sql SECURITY INVOKER
          SET search_path = pg_catalog, pg_temp AS 'SELECT id FROM public.docs';
        CREATE FUNCTION note_ids() RETURNS SETOF INT LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT id FROM public.open_notes';
        CREATE POLICY owned_docs ON docs FOR SELECT TO app USING (doc_owned(id));
        REVOKE ALL ON FUNCTION doc_ids() FROM PUBLIC;
        REVOKE ALL ON FUNCTION doc_owned(INT) FROM PUBLIC;
        REVOKE ALL ON FUNCTION audit_count() FROM PUBLIC;
        REVOKE ALL ON FUNCTION visible_doc_ids() FROM PUBLIC;
        REVOKE ALL ON FUNCTION note_ids() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION doc_ids() TO app;
        GRANT EXECUTE ON FUNCTION visible_doc_ids() TO app;
        GRANT EXECUTE ON FUNCTION note_ids() TO app;
        GRANT EXECUTE ON FUNCTION doc_owned(INT) TO readers;
        GRANT EXECUTE ON FUNCTION audit_count() TO auditor;";
    assert_eq!(
        exposed(Deployment::default(), helpers),
        Vec::<String>::new()
    );
    assert_eq!(
        exposed(Deployment::default().with_app_role("app"), helpers),
        ["doc_ids()", "doc_owned(INT)"]
    );

    let mut constrainer: GenericConstrainer<ParserDB> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{PROTECTED}{helpers}"))
        .expect("schema parses");
    let violations: Vec<(String, String)> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.object() == "doc_ids()" => Some((
                violation.message().to_owned(),
                violation.resolution().to_owned(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        violations,
        [(
            "`SECURITY DEFINER` function 'doc_ids()' reads or writes 'docs', which has row-level security, as its owner, and 'app' can execute it.".to_owned(),
            "REVOKE EXECUTE ON FUNCTION doc_ids() FROM app; and grant it only to the roles that need it, or have its body limit each caller to the rows that caller may see.".to_owned(),
        )]
    );
}

#[test]
fn a_plpgsql_definer_is_reported_only_when_its_body_touches_a_protected_table() {
    assert_eq!(
        exposed(
            Deployment::default(),
            "CREATE FUNCTION set_state(p_id INT) RETURNS INT LANGUAGE plpgsql SECURITY DEFINER
               SET search_path TO pg_catalog, pg_temp AS $$ BEGIN UPDATE public.docs SET owner = 'x' WHERE id = p_id; RETURN p_id; END; $$;
             CREATE FUNCTION count_notes() RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
               SET search_path TO pg_catalog, pg_temp AS $$ BEGIN RETURN (SELECT count(*) FROM public.open_notes); END; $$;",
        ),
        ["set_state(INT)"]
    );
}

#[test]
fn a_definer_body_whose_tables_cannot_be_read_is_reported() {
    assert_eq!(
        exposed(
            Deployment::default(),
            "CREATE FUNCTION wipe(t TEXT) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
               SET search_path TO pg_catalog, pg_temp AS $$ BEGIN EXECUTE 'DELETE FROM public.' || quote_ident(t); END; $$;
             CREATE FUNCTION native() RETURNS INT LANGUAGE c SECURITY DEFINER
               AS 'library', 'symbol';",
        ),
        ["native()", "wipe(TEXT)"]
    );
}

const HELPED: &str = "
    CREATE ROLE app NOLOGIN;
    GRANT SELECT ON docs TO app;
    CREATE POLICY own_docs ON docs FOR SELECT TO app
      USING (owner = current_setting('app.user_id', true));
    CREATE FUNCTION every_doc_id() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT doc.id FROM public.docs doc $$;
    CREATE FUNCTION every_doc_id_again() RETURNS SETOF INT
      LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.every_doc_id() $$;
    CREATE FUNCTION own_doc_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT doc.id FROM public.docs doc
        WHERE doc.owner = current_setting('app.user_id', true) $$;
    CREATE FUNCTION note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.open_notes note $$;
    CREATE FUNCTION native_ids() RETURNS SETOF INT LANGUAGE c STABLE SECURITY DEFINER
      AS 'library', 'symbol';
    CREATE FUNCTION granted_doc_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT doc.id FROM public.docs doc $$;
    CREATE FUNCTION ping() RETURNS INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT public.pong() $$;
    CREATE FUNCTION pong() RETURNS INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT public.ping() $$;
    CREATE FUNCTION direct() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT doc.id FROM public.docs doc $$;
    CREATE FUNCTION exposed_from() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT doc.id FROM public.every_doc_id() doc (id) $$;
    CREATE FUNCTION exposed_in() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT 1 WHERE 1 IN (SELECT * FROM public.every_doc_id()) $$;
    CREATE FUNCTION exposed_twice() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.every_doc_id_again() $$;
    CREATE FUNCTION exposed_native() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.native_ids() $$;
    CREATE FUNCTION confined() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.own_doc_ids() $$;
    CREATE FUNCTION unprotected() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.note_ids() $$;
    CREATE FUNCTION wraps_granted() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT * FROM public.granted_doc_ids() $$;
    REVOKE EXECUTE ON FUNCTION every_doc_id(), every_doc_id_again(), own_doc_ids(),
      note_ids(), native_ids(), granted_doc_ids(), ping(), pong(), direct(), exposed_from(),
      exposed_in(), exposed_twice(), exposed_native(), confined(), unprotected(),
      wraps_granted() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION granted_doc_ids(), ping(), direct(), exposed_from(), exposed_in(),
      exposed_twice(), exposed_native(), confined(), unprotected(), wraps_granted() TO app;";

#[test]
fn a_definer_reaching_a_protected_table_through_a_helper_is_reported() {
    assert_eq!(
        exposed(Deployment::default().with_app_role("app"), HELPED),
        [
            "direct()",
            "exposed_from()",
            "exposed_in()",
            "exposed_native()",
            "exposed_twice()",
            "granted_doc_ids()"
        ]
    );
}

#[test]
fn a_definer_reaching_a_protected_table_through_a_helper_names_the_helper() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
            "{PROTECTED}{HELPED}
         CREATE FUNCTION mixed() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT doc.id FROM public.docs doc UNION SELECT * FROM public.exposed_twice() $$;
         REVOKE EXECUTE ON FUNCTION mixed() FROM PUBLIC;
         GRANT EXECUTE ON FUNCTION mixed() TO app;"
        ),
    )
    .expect("schema parses");
    let messages: Vec<(String, String)> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation)
                if ["exposed_twice()", "mixed()"].contains(&violation.object()) =>
            {
                Some((
                    violation.object().to_owned(),
                    violation.message().to_owned(),
                ))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        messages,
        [
            (
                "exposed_twice()".to_owned(),
                "`SECURITY DEFINER` function 'exposed_twice()' reads or writes 'docs', which has row-level security, through 'every_doc_id_again()' as its owner, and 'app' can execute it.".to_owned()
            ),
            (
                "mixed()".to_owned(),
                "`SECURITY DEFINER` function 'mixed()' reads or writes 'docs', which has row-level security, itself and through 'exposed_twice()' as its owner, and 'app' can execute it.".to_owned()
            ),
        ]
    );
}

#[test]
fn a_definer_or_its_helper_naming_a_relation_in_another_database_fails_the_lookup() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(Deployment::default());
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
            "{PROTECTED}
         CREATE FUNCTION remote_doc_ids() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT doc.id FROM elsewhere.public.docs doc $$;
         CREATE FUNCTION remote_direct() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT doc.id FROM elsewhere.public.docs doc $$;
         CREATE FUNCTION through_remote() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT * FROM public.remote_doc_ids() $$;
         REVOKE EXECUTE ON FUNCTION remote_doc_ids() FROM PUBLIC;"
        ),
    )
    .expect("schema parses");
    let diagnostics = constrainer.diagnostics(&database);
    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert!(
        diagnostics.iter().all(|diagnostic| matches!(
            diagnostic,
            Error::Lookup(LookupError::InvalidObjectName { object_name, .. })
                if object_name == "elsewhere.public.docs"
        )),
        "{diagnostics:?}"
    );
}

const MEMBERSHIPS: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL);
    CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON memberships, resources TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION member_organizations() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT membership.organization_id FROM public.memberships membership
        WHERE membership.user_id = current_setting('app.user_id', true) $$;
    CREATE POLICY own_memberships ON memberships FOR SELECT TO app
      USING (user_id = current_setting('app.user_id', true));
    CREATE POLICY member_resources ON resources FOR SELECT TO app
      USING (organization_id IN (SELECT public.member_organizations()));";

fn exposed_to_app(sql: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!("{MEMBERSHIPS}{sql}"),
    )
}

#[test]
fn a_definer_returning_only_rows_the_callers_policies_show_is_not_reported() {
    assert_eq!(
        exposed_to_app(
            "CREATE FUNCTION member_resource_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 JOIN public.memberships membership
                   ON membership.organization_id = resource.organization_id
                   AND membership.user_id = current_setting('app.user_id', true)
                 WHERE resource.organization_id IN (SELECT public.member_organizations()) $$;
             CREATE FUNCTION resource_exists(resource_id INT) RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT EXISTS (SELECT 1 FROM public.resources resource WHERE resource.id = resource_id) $$;
             CREATE FUNCTION all_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource $$;
             CREATE FUNCTION member_or_all_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.organization_id IN (SELECT public.member_organizations())
                 UNION
                 SELECT resource.id FROM public.resources resource WHERE resource.id > 0 $$;",
        ),
        [
            "all_resources()",
            "member_or_all_resources()",
            "resource_exists(INT)"
        ]
    );
}

/// A `plpgsql` definer named `name`, returning `returns` through `body`.
fn plpgsql_definer(name: &str, returns: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION {name} RETURNS {returns} LANGUAGE plpgsql STABLE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp AS $$ {body} $$;"
    )
}

const MEMBER_RESOURCES: &str = "SELECT resource.id FROM public.resources resource
    WHERE resource.organization_id IN (SELECT public.member_organizations())";

/// The declaration of a variable holding the caller's user id.
const SIGNED_IN: &str = "uid TEXT := current_setting('app.user_id', true);";

#[test]
fn a_plpgsql_definer_returning_only_confined_queries_reads_as_those_queries() {
    assert_eq!(
        exposed_to_app(
            &[
                plpgsql_definer(
                    "returned()",
                    "SETOF INT",
                    &format!("BEGIN RETURN QUERY {MEMBER_RESOURCES}; END"),
                ),
                plpgsql_definer(
                    "returned_twice()",
                    "SETOF INT",
                    &format!(
                        "BEGIN RETURN QUERY {MEMBER_RESOURCES};
                         RETURN QUERY {MEMBER_RESOURCES} AND resource.id > 0; RETURN; END"
                    ),
                ),
                plpgsql_definer(
                    "counted()",
                    "BIGINT",
                    "BEGIN RETURN (SELECT count(*) FROM public.resources resource
                       WHERE resource.organization_id IN (SELECT public.member_organizations())); END",
                ),
                plpgsql_definer(
                    "selected_into()",
                    "INT",
                    "DECLARE owned_id INT; BEGIN SELECT resource.id INTO owned_id
                       FROM public.resources resource
                       WHERE resource.organization_id IN (SELECT public.member_organizations());
                       RETURN owned_id; END",
                ),
            ]
            .concat()
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_reads_its_variables_as_their_defaults_past_its_guards() {
    let raise =
        "IF uid IS NULL THEN RAISE EXCEPTION 'not signed in' USING ERRCODE = '28000'; END IF;";
    let definer = |name: &str, body: String| plpgsql_definer(name, "SETOF INT", &body);
    assert_eq!(
        exposed_to_app(
            &[
                definer(
                    "floored()",
                    format!("DECLARE floor INT := 0; BEGIN RETURN QUERY {MEMBER_RESOURCES} AND resource.id > floor; END"),
                ),
                definer(
                    "chained()",
                    format!(
                        "DECLARE floor INT := 0; ceiling INT := floor + 100;
                         BEGIN RETURN QUERY {MEMBER_RESOURCES} AND resource.id < ceiling; END"
                    ),
                ),
                definer(
                    "held()",
                    "DECLARE organizations INT[] := ARRAY(SELECT public.member_organizations());
                     BEGIN RETURN QUERY SELECT resource.id FROM public.resources resource
                       WHERE resource.organization_id = ANY (organizations); END"
                        .to_owned(),
                ),
                definer(
                    "raised()",
                    format!("DECLARE {SIGNED_IN} BEGIN {raise} RETURN QUERY {MEMBER_RESOURCES}; END"),
                ),
                definer(
                    "left_early()",
                    format!(
                        "BEGIN IF current_setting('app.user_id', true) IS NULL THEN RETURN; END IF;
                         RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                plpgsql_definer(
                    "selected_into()",
                    "INT",
                    &format!(
                        "DECLARE owned_id INT; {SIGNED_IN} BEGIN {raise}
                         SELECT resource.id INTO owned_id FROM public.resources resource
                         WHERE resource.organization_id IN (SELECT public.member_organizations());
                         RETURN owned_id; END"
                    ),
                ),
            ]
            .concat()
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_whose_variable_or_guard_may_read_otherwise_is_reported() {
    let definer = |name: &str, body: String| plpgsql_definer(name, "SETOF INT", &body);
    assert_eq!(
        exposed_to_app(
            &[
                definer(
                    "cursor_declared()",
                    format!("DECLARE resources CURSOR FOR SELECT * FROM public.resources; BEGIN RETURN QUERY {MEMBER_RESOURCES}; END"),
                ),
                definer(
                    "reassigned()",
                    format!("DECLARE floor INT := 0; BEGIN floor := 1; RETURN QUERY {MEMBER_RESOURCES}; END"),
                ),
                definer(
                    "probed()",
                    format!(
                        "BEGIN IF EXISTS (SELECT 1 FROM public.resources resource WHERE resource.id = 1)
                           THEN RAISE EXCEPTION 'found'; END IF;
                         RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                definer(
                    "told()",
                    format!(
                        "DECLARE {SIGNED_IN} BEGIN IF uid IS NULL THEN
                           RAISE EXCEPTION 'largest %', (SELECT max(resource.id) FROM public.resources resource);
                         END IF; RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                definer(
                    "noticed()",
                    format!(
                        "DECLARE {SIGNED_IN} BEGIN IF uid IS NULL THEN RAISE NOTICE 'anonymous'; END IF;
                         RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                definer(
                    "branched()",
                    format!(
                        "DECLARE {SIGNED_IN} BEGIN IF uid IS NULL THEN RETURN; ELSE RETURN; END IF;
                         RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                definer(
                    "unconfined()",
                    "DECLARE floor INT := 0; BEGIN RETURN QUERY SELECT resource.id
                       FROM public.resources resource WHERE resource.id > floor; END"
                        .to_owned(),
                ),
                definer(
                    "elsif_guarded()",
                    format!(
                        "DECLARE {SIGNED_IN} BEGIN IF uid IS NULL THEN RETURN;
                           ELSIF uid = '' THEN RETURN; END IF;
                         RETURN QUERY {MEMBER_RESOURCES}; END"
                    ),
                ),
                plpgsql_definer(
                    "two_targets()",
                    "INT",
                    "DECLARE owned_id INT; other_id INT; BEGIN
                     SELECT resource.id INTO owned_id FROM public.resources resource
                     WHERE resource.organization_id IN (SELECT public.member_organizations());
                     RETURN owned_id; END",
                ),
            ]
            .concat()
        ),
        [
            "branched()",
            "cursor_declared()",
            "elsif_guarded()",
            "noticed()",
            "probed()",
            "reassigned()",
            "told()",
            "two_targets()",
            "unconfined()"
        ]
    );
}

#[test]
fn a_plpgsql_definer_that_may_return_an_unconfined_row_is_reported() {
    let all = "SELECT resource.id FROM public.resources resource";
    assert_eq!(
        exposed_to_app(
            &[
                plpgsql_definer(
                    "one_arm_open()",
                    "SETOF INT",
                    &format!("BEGIN RETURN QUERY {MEMBER_RESOURCES}; RETURN QUERY {all}; END"),
                ),
                plpgsql_definer(
                    "handled()",
                    "SETOF INT",
                    &format!(
                        "BEGIN RETURN QUERY {MEMBER_RESOURCES};
                         EXCEPTION WHEN others THEN RETURN QUERY {all}; END"
                    ),
                ),
                plpgsql_definer(
                    "defaulted()",
                    "INT",
                    "DECLARE owned_id INT := 0; BEGIN SELECT resource.id INTO owned_id
                       FROM public.resources resource
                       WHERE resource.organization_id IN (SELECT public.member_organizations());
                       RETURN owned_id; END",
                ),
                plpgsql_definer(
                    "counted_after()",
                    "BIGINT",
                    "DECLARE owned_id INT; BEGIN SELECT resource.id INTO owned_id
                       FROM public.resources resource
                       WHERE resource.organization_id IN (SELECT public.member_organizations());
                       RETURN (SELECT count(*) FROM public.resources); END",
                ),
                plpgsql_definer(
                    "counted_plus()",
                    "BIGINT",
                    "BEGIN RETURN (SELECT count(*) FROM public.resources) + 0; END",
                ),
                plpgsql_definer(
                    "returned_update()",
                    "SETOF INT",
                    "BEGIN RETURN QUERY UPDATE public.resources
                       SET organization_id = organization_id RETURNING id; END",
                ),
                plpgsql_definer(
                    "updated_first()",
                    "INT",
                    "DECLARE owned_id INT; BEGIN UPDATE public.resources
                       SET organization_id = organization_id; RETURN owned_id; END",
                ),
                plpgsql_definer(
                    "colliding(organization_id INT)",
                    "SETOF INT",
                    "BEGIN RETURN QUERY SELECT resource.id FROM public.resources resource
                       WHERE organization_id IN (SELECT public.member_organizations()); END",
                ),
            ]
            .concat()
        ),
        [
            "colliding(INT)",
            "counted_after()",
            "counted_plus()",
            "defaulted()",
            "handled()",
            "one_arm_open()",
            "returned_update()",
            "updated_first()"
        ]
    );
}

/// The definers the rule reports among `definers` over a `resources` table
/// with row-level security, `grants` granted on it to the caller `app`
/// under `policies`.
fn written_exposed(grants: &str, policies: &str, definers: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE resources (id INT, owner TEXT, hidden BOOLEAN);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT {grants} ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             {policies}
             {definers}"
        ),
    )
}

/// A `LANGUAGE sql` definer `name` running `body` and returning nothing.
fn writing_definer(name: &str, body: &str) -> String {
    returning_definer(name, "VOID", body)
}

/// A `LANGUAGE sql` definer `name` running `body` and returning `returns`.
fn returning_definer(name: &str, returns: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION {name} RETURNS {returns} LANGUAGE sql VOLATILE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp AS $$ {body} $$;"
    )
}

/// A policy for every command showing the caller's own `resources` rows.
const OWN_ROWS: &str = "CREATE POLICY own ON resources FOR ALL TO app
    USING (owner = current_setting('app.user_id', true));";

/// A `DELETE` of the caller's own hidden rows.
const DELETE_OWN: &str = "DELETE FROM public.resources resource
    WHERE resource.hidden AND resource.owner = current_setting('app.user_id', true)";

#[test]
fn a_definer_deleting_only_rows_the_caller_may_delete_is_not_reported() {
    let definers = [
        writing_definer("purge()", DELETE_OWN),
        writing_definer(
            "purge_twins()",
            "DELETE FROM public.resources resource USING public.resources twin
             WHERE twin.id = resource.id AND twin.owner = current_setting('app.user_id', true)
               AND resource.owner = current_setting('app.user_id', true)",
        ),
        format!(
            "CREATE FUNCTION guarded_purge() RETURNS VOID LANGUAGE plpgsql VOLATILE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS $$
             DECLARE {SIGNED_IN} BEGIN
               IF uid IS NULL THEN RAISE EXCEPTION 'not signed in'; END IF;
               DELETE FROM public.resources resource WHERE resource.hidden AND resource.owner = uid;
             END $$;"
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
    assert_eq!(
        written_exposed(
            "SELECT, DELETE",
            "CREATE POLICY own_read ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY own_delete ON resources FOR DELETE TO app
               USING (owner = current_setting('app.user_id', true));",
            &definers,
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_deleting_rows_the_caller_may_not_delete_is_reported() {
    let purge = writing_definer("purge()", DELETE_OWN);
    assert_eq!(written_exposed("SELECT", OWN_ROWS, &purge), ["purge()"]);
    let own = |command: &str| {
        format!(
            "CREATE POLICY own ON resources FOR {command} TO app
               USING (owner = current_setting('app.user_id', true));"
        )
    };
    assert_eq!(
        written_exposed("SELECT, DELETE", &own("SELECT"), &purge),
        ["purge()"]
    );
    assert_eq!(
        written_exposed("SELECT, DELETE", &own("DELETE"), &purge),
        ["purge()"]
    );
    assert_eq!(
        written_exposed(
            "SELECT, DELETE, UPDATE",
            &format!(
                "{OWN_ROWS}
                 CREATE FUNCTION public.audit() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                   BEGIN RETURN OLD; END $$;
                 CREATE TRIGGER audited BEFORE DELETE ON resources
                   FOR EACH ROW EXECUTE FUNCTION public.audit();"
            ),
            &purge,
        ),
        ["purge()"]
    );
    assert_eq!(
        written_exposed(
            "SELECT, DELETE, UPDATE",
            OWN_ROWS,
            &[
                writing_definer(
                    "purge_joined()",
                    "DELETE FROM public.resources resource JOIN public.resources other ON other.id = resource.id
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "purge_any()",
                    "DELETE FROM public.resources resource WHERE resource.hidden",
                ),
                writing_definer(
                    "purge_beside()",
                    "DELETE FROM public.resources resource USING public.resources other
                     WHERE other.id = resource.id
                       AND resource.owner = current_setting('app.user_id', true)",
                ),
            ]
            .concat(),
        ),
        ["purge_any()", "purge_beside()", "purge_joined()"]
    );
}

/// An `UPDATE` hiding the caller's own rows.
const HIDE_OWN: &str = "UPDATE public.resources resource SET hidden = true
    WHERE resource.owner = current_setting('app.user_id', true)";

#[test]
fn a_definer_updating_only_rows_the_caller_may_update_alike_is_not_reported() {
    let definers = [
        writing_definer("hide()", HIDE_OWN),
        writing_definer(
            "toggle()",
            "UPDATE public.resources resource SET hidden = NOT resource.hidden
             WHERE resource.owner = current_setting('app.user_id', true)",
        ),
        writing_definer(
            "keep_owner()",
            "UPDATE public.resources resource SET owner = resource.owner, hidden = true
             WHERE resource.owner = current_setting('app.user_id', true)",
        ),
        writing_definer(
            "hide_twins()",
            "UPDATE public.resources resource SET hidden = true FROM public.resources twin
             WHERE twin.id = resource.id AND twin.owner = current_setting('app.user_id', true)
               AND resource.owner = current_setting('app.user_id', true)",
        ),
        format!(
            "CREATE FUNCTION guarded_hide() RETURNS VOID LANGUAGE plpgsql VOLATILE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS $$
             DECLARE {SIGNED_IN} BEGIN
               IF uid IS NULL THEN RAISE EXCEPTION 'not signed in'; END IF;
               UPDATE public.resources resource SET hidden = true WHERE resource.owner = uid;
             END $$;"
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE (owner, hidden)",
            "CREATE POLICY own_read ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY own_update ON resources FOR UPDATE TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true));",
            &definers,
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_updating_rows_the_caller_may_not_update_alike_is_reported() {
    let hide = writing_definer("hide()", HIDE_OWN);
    let own = |command: &str| {
        format!(
            "CREATE POLICY own ON resources FOR {command} TO app
               USING (owner = current_setting('app.user_id', true));"
        )
    };
    for (grants, policies) in [
        ("SELECT", OWN_ROWS.to_owned()),
        ("SELECT, UPDATE (owner)", OWN_ROWS.to_owned()),
        ("SELECT, UPDATE", own("SELECT")),
        ("SELECT, UPDATE", own("UPDATE")),
        (
            "SELECT, UPDATE",
            format!(
                "{OWN_ROWS}
                 CREATE FUNCTION public.audit() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                   BEGIN RAISE NOTICE 'updating'; RETURN NEW; END $$;
                 CREATE TRIGGER audited BEFORE UPDATE ON resources
                   FOR EACH ROW EXECUTE FUNCTION public.audit();"
            ),
        ),
    ] {
        assert_eq!(
            written_exposed(grants, &policies, &hide),
            ["hide()"],
            "{grants} {policies}"
        );
    }
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE",
            OWN_ROWS,
            &[
                writing_definer(
                    "absent_column()",
                    "UPDATE public.resources resource SET missing = true
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "joined_target()",
                    "UPDATE public.resources resource JOIN public.resources twin ON twin.id = resource.id
                     SET hidden = true WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "qualified_target()",
                    "UPDATE public.resources resource SET resource.hidden = true
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "from_before_set()",
                    "UPDATE public.resources resource FROM public.resources twin
                     SET hidden = true WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "give_away()",
                    "UPDATE public.resources resource SET owner = 'admin'
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "stamp()",
                    "UPDATE public.resources resource SET hidden = (current_user = 'app')
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "hide_any()",
                    "UPDATE public.resources resource SET hidden = true",
                ),
                writing_definer(
                    "hide_beside()",
                    "UPDATE public.resources resource SET hidden = true FROM public.resources other
                     WHERE other.id = resource.id
                       AND resource.owner = current_setting('app.user_id', true)",
                ),
            ]
            .concat(),
        ),
        [
            "absent_column()",
            "from_before_set()",
            "give_away()",
            "hide_any()",
            "hide_beside()",
            "joined_target()",
            "qualified_target()",
            "stamp()"
        ]
    );
}

/// The definer updates under a restrictive check whose subquery reads rows.
fn checked_by_subquery(check: &str) -> Vec<String> {
    written_exposed(
        "SELECT, UPDATE",
        &format!(
            "{OWN_ROWS}
             CREATE FUNCTION public.visible_flag() RETURNS BOOLEAN LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$ SELECT true $$;
             CREATE POLICY checked ON resources AS RESTRICTIVE FOR UPDATE TO app
               WITH CHECK ({check});"
        ),
        &[
            writing_definer(
                "helper_value()",
                "UPDATE public.resources resource SET hidden = public.visible_flag()
                 WHERE resource.owner = current_setting('app.user_id', true)",
            ),
            writing_definer(
                "nested_value()",
                "UPDATE public.resources resource SET hidden = EXISTS (SELECT 1 FROM public.resources twin
                   WHERE twin.owner = current_setting('app.user_id', true))
                 WHERE resource.owner = current_setting('app.user_id', true)",
            ),
        ]
        .concat(),
    )
}

#[test]
fn a_definer_update_with_an_unproved_subquery_check_is_reported() {
    assert_eq!(
        checked_by_subquery("EXISTS (SELECT 1 FROM public.resources twin WHERE twin.hidden)"),
        ["helper_value()", "nested_value()"]
    );
}

#[test]
fn a_definer_update_with_an_always_true_subquery_check_is_not_reported() {
    assert_eq!(
        checked_by_subquery("EXISTS (SELECT 1)"),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_update_whose_written_row_is_not_followed_is_reported() {
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE",
            "CREATE POLICY own ON resources FOR ALL TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true)
                 AND EXISTS (SELECT 1 WHERE hidden IS NOT NULL));",
            &writing_definer("hide()", HIDE_OWN),
        ),
        ["hide()"]
    );
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE",
            OWN_ROWS,
            &[
                writing_definer(
                    "paired()",
                    "UPDATE public.resources resource SET (hidden, owner) = (true, resource.owner)
                     WHERE resource.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "copied()",
                    "UPDATE public.resources resource SET hidden = twin.hidden
                     FROM public.resources twin
                     WHERE twin.id = resource.id AND twin.owner = current_setting('app.user_id', true)
                       AND resource.owner = current_setting('app.user_id', true)",
                ),
                returning_definer(
                    "echoed()",
                    "SETOF BOOLEAN",
                    &format!("{HIDE_OWN} RETURNING (SELECT resource.hidden)"),
                ),
                writing_definer(
                    "nested_target()",
                    "UPDATE (SELECT * FROM public.resources) resource SET hidden = true
                     WHERE owner = current_setting('app.user_id', true)",
                ),
            ]
            .concat(),
        ),
        ["copied()", "echoed()", "nested_target()", "paired()"]
    );
}

#[test]
fn a_definer_returning_rows_the_caller_may_write_and_read_back_is_not_reported() {
    let definers = [
        returning_definer(
            "purge_returning()",
            "SETOF INT",
            &format!("{DELETE_OWN} RETURNING resource.id"),
        ),
        returning_definer(
            "purge_rows()",
            "SETOF public.resources",
            &format!("{DELETE_OWN} RETURNING *"),
        ),
        returning_definer(
            "hide_returning()",
            "SETOF INT",
            &format!("{HIDE_OWN} RETURNING resource.id"),
        ),
        returning_definer(
            "toggle_returning()",
            "SETOF BOOLEAN",
            "UPDATE public.resources resource SET hidden = NOT resource.hidden
             WHERE resource.owner = current_setting('app.user_id', true) RETURNING hidden",
        ),
        returning_definer(
            "hide_twins_returning()",
            "SETOF BOOLEAN",
            "UPDATE public.resources resource SET hidden = true FROM public.resources twin
             WHERE twin.id = resource.id AND twin.owner = current_setting('app.user_id', true)
               AND resource.owner = current_setting('app.user_id', true)
             RETURNING twin.hidden",
        ),
        returning_definer(
            "hide_rows()",
            "SETOF public.resources",
            &format!("{HIDE_OWN} RETURNING *"),
        ),
        returning_definer(
            "hide_unaliased()",
            "SETOF BOOLEAN",
            "UPDATE public.resources SET hidden = true
             WHERE owner = current_setting('app.user_id', true)
             RETURNING resources.hidden AS hidden_now",
        ),
        format!(
            "CREATE FUNCTION guarded_hide_returning() RETURNS SETOF INT LANGUAGE plpgsql VOLATILE
               SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             DECLARE {SIGNED_IN} BEGIN
               IF uid IS NULL THEN RAISE EXCEPTION 'not signed in'; END IF;
               RETURN QUERY UPDATE public.resources resource SET hidden = true
                 WHERE resource.owner = uid RETURNING resource.id;
             END $$;"
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE (hidden), DELETE",
            "CREATE POLICY own_read ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY own_update ON resources FOR UPDATE TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true));
             CREATE POLICY own_delete ON resources FOR DELETE TO app
               USING (owner = current_setting('app.user_id', true));",
            &definers,
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_returning_rows_the_caller_may_not_read_back_is_reported() {
    let definers = [
        returning_definer(
            "purge_returning()",
            "SETOF INT",
            &format!("{DELETE_OWN} RETURNING resource.id"),
        ),
        returning_definer(
            "hide_returning()",
            "SETOF INT",
            &format!("{HIDE_OWN} RETURNING resource.id"),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE, DELETE",
            "CREATE POLICY shown ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true) AND NOT hidden);
             CREATE POLICY own_update ON resources FOR UPDATE TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY own_delete ON resources FOR DELETE TO app
               USING (owner = current_setting('app.user_id', true));",
            &definers,
        ),
        ["hide_returning()", "purge_returning()"]
    );
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE, DELETE",
            OWN_ROWS,
            &[
                returning_definer(
                    "peek_returning()",
                    "SETOF INT",
                    &format!(
                        "{HIDE_OWN} RETURNING (SELECT max(other.id) FROM public.resources other)"
                    ),
                ),
                returning_definer(
                    "purge_peeking()",
                    "SETOF INT",
                    &format!(
                        "{DELETE_OWN} RETURNING (SELECT max(other.id) FROM public.resources other)"
                    ),
                ),
            ]
            .concat(),
        ),
        ["peek_returning()", "purge_peeking()"]
    );
}

/// A trigger `name` on `resources` firing `firing`, running a PL/pgSQL
/// function of the same name declared `security`, whose body is `body`.
fn trigger(name: &str, firing: &str, security: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION public.{name}() RETURNS TRIGGER LANGUAGE plpgsql {security}
           AS $$ BEGIN {body} END $$;
         CREATE TRIGGER {name} {firing} ON resources
           FOR EACH ROW EXECUTE FUNCTION public.{name}();"
    )
}

/// [`OWN_ROWS`] over `resources` with an `edited_at` column and `triggers`.
fn own_rows_triggered(triggers: &[String]) -> String {
    format!(
        "ALTER TABLE resources ADD COLUMN edited_at TIMESTAMP;
         {OWN_ROWS}
         {}",
        triggers.concat()
    )
}

/// A `BEFORE UPDATE` row trigger `name` on `resources` stamping `edited_at`
/// when `condition` holds.
fn stamping_when(name: &str, condition: &str) -> String {
    format!(
        "CREATE FUNCTION public.{name}() RETURNS TRIGGER LANGUAGE plpgsql
           AS $$ BEGIN NEW.edited_at = now(); RETURN NEW; END $$;
         CREATE TRIGGER {name} BEFORE UPDATE ON resources FOR EACH ROW
           WHEN ({condition}) EXECUTE FUNCTION public.{name}();"
    )
}

#[test]
fn a_definer_writing_a_table_whose_triggers_run_alike_is_not_reported() {
    let definers = [
        writing_definer("hide()", HIDE_OWN),
        writing_definer("purge()", DELETE_OWN),
        returning_definer(
            "hide_returning()",
            "SETOF TIMESTAMP",
            &format!("{HIDE_OWN} RETURNING resource.edited_at"),
        ),
    ]
    .concat();
    let policies = own_rows_triggered(&[
        trigger(
            "stamp",
            "BEFORE UPDATE",
            "",
            "NEW.edited_at = now(); RETURN NEW;",
        ),
        trigger(
            "stamp_change",
            "BEFORE UPDATE",
            "",
            "IF NEW.hidden IS DISTINCT FROM OLD.hidden THEN NEW.edited_at = now(); END IF;
             RETURN NEW;",
        ),
        trigger(
            "audit",
            "AFTER UPDATE OR DELETE",
            "SECURITY DEFINER",
            "RAISE NOTICE 'written'; RETURN NULL;",
        ),
        trigger(
            "on_insert",
            "BEFORE INSERT",
            "",
            "RAISE NOTICE 'inserting'; RETURN NEW;",
        ),
        trigger(
            "on_owner",
            "BEFORE UPDATE OF owner",
            "",
            "RAISE NOTICE 'moving'; RETURN NEW;",
        ),
        trigger(
            "switched_off",
            "BEFORE UPDATE OR DELETE",
            "",
            "RAISE NOTICE 'off'; RETURN NEW;",
        ),
        stamping_when("stamp_when", "OLD.hidden IS DISTINCT FROM NEW.hidden"),
        "ALTER TABLE resources DISABLE TRIGGER switched_off;".to_owned(),
    ]);
    assert_eq!(
        written_exposed("SELECT, UPDATE (hidden), DELETE", &policies, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_writing_a_table_whose_triggers_may_run_otherwise_is_reported() {
    let definers = [
        writing_definer("hide()", HIDE_OWN),
        writing_definer("purge()", DELETE_OWN),
    ]
    .concat();
    for (triggers, reported) in [
        (
            trigger(
                "notify",
                "BEFORE UPDATE",
                "",
                "RAISE NOTICE 'updating'; RETURN NEW;",
            ),
            &["hide()"][..],
        ),
        (
            trigger(
                "give_away",
                "BEFORE UPDATE",
                "",
                "NEW.owner = 'admin'; RETURN NEW;",
            ),
            &["hide()"],
        ),
        (
            stamping_when("stamp_for_caller", "current_user = 'app'"),
            &["hide()"],
        ),
        (
            trigger(
                "stamp_qualified",
                "BEFORE UPDATE",
                "",
                "NEW.edited_at = public.resources.edited_at; RETURN NEW;",
            ),
            &["hide()"],
        ),
        (
            trigger(
                "stamp_caller",
                "BEFORE UPDATE",
                "",
                "IF current_user = 'app' THEN NEW.edited_at = now(); END IF; RETURN NEW;",
            ),
            &["hide()"],
        ),
        (
            trigger(
                "stamp_ahead",
                "BEFORE UPDATE",
                "",
                "NEW.edited_at = (SELECT max(other.edited_at) FROM public.resources other
                   WHERE other.hidden = NEW.hidden); RETURN NEW;",
            ),
            &["hide()"],
        ),
        (
            trigger(
                "audit",
                "AFTER UPDATE OR DELETE",
                "",
                "RAISE NOTICE 'written'; RETURN NULL;",
            ),
            &["hide()", "purge()"],
        ),
        (
            trigger(
                "on_hidden",
                "AFTER UPDATE OF hidden",
                "",
                "RAISE NOTICE 'hiding'; RETURN NULL;",
            ),
            &["hide()"],
        ),
        (
            trigger(
                "guard",
                "BEFORE DELETE",
                "SECURITY DEFINER",
                "RAISE NOTICE 'deleting'; RETURN OLD;",
            ),
            &["purge()"],
        ),
    ] {
        assert_eq!(
            written_exposed(
                "SELECT, UPDATE, DELETE",
                &own_rows_triggered(std::slice::from_ref(&triggers)),
                &definers
            ),
            reported,
            "{triggers}"
        );
    }
}

/// The definers the rule reports among `definers` over a `resources` table
/// with row-level security whose `id` is an identity, whose `owner` is
/// `NOT NULL` and whose `hidden` defaults to `FALSE`, `grants` granted on it
/// to the caller `app` under `policies`.
fn inserted_exposed(grants: &str, policies: &str, definers: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE resources (id INT GENERATED ALWAYS AS IDENTITY, owner TEXT NOT NULL,
               hidden BOOLEAN NOT NULL DEFAULT FALSE, note TEXT);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT {grants} ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             {policies}
             {definers}"
        ),
    )
}

/// An `INSERT` of a row the caller owns.
const INSERT_OWN: &str =
    "INSERT INTO public.resources (owner) VALUES (current_setting('app.user_id', true))";

#[test]
fn a_definer_inserting_rows_the_caller_may_insert_alike_is_not_reported() {
    let definers = [
        writing_definer("insert_own()", INSERT_OWN),
        writing_definer(
            "insert_note(p_note TEXT)",
            "INSERT INTO public.resources AS resource (owner, hidden, note)
             VALUES (current_setting('app.user_id', true), TRUE, p_note)",
        ),
        returning_definer(
            "insert_returning()",
            "SETOF INT",
            &format!("{INSERT_OWN} RETURNING id"),
        ),
        returning_definer(
            "insert_rows()",
            "SETOF public.resources",
            &format!("{INSERT_OWN} RETURNING *"),
        ),
        returning_definer(
            "insert_aliased()",
            "SETOF public.resources",
            "INSERT INTO public.resources AS resource (owner)
             VALUES (current_setting('app.user_id', true)) RETURNING resource.*",
        ),
        returning_definer(
            "insert_named()",
            "SETOF BOOLEAN",
            &format!("{INSERT_OWN} RETURNING hidden AS shown"),
        ),
        writing_definer(
            "insert_pair()",
            "INSERT INTO public.resources (owner)
             VALUES (current_setting('app.user_id', true)), (current_setting('app.user_id', true))",
        ),
        writing_definer(
            "copy_own()",
            "INSERT INTO public.resources (owner, hidden, note)
             SELECT resource.owner, resource.hidden, resource.note FROM public.resources resource
             WHERE resource.owner = current_setting('app.user_id', true)",
        ),
        format!(
            "CREATE FUNCTION guarded_insert() RETURNS VOID LANGUAGE plpgsql VOLATILE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS $$
             DECLARE {SIGNED_IN} BEGIN
               IF uid IS NULL THEN RAISE EXCEPTION 'not signed in'; END IF;
               INSERT INTO public.resources (owner) VALUES (uid);
             END $$;"
        ),
    ]
    .concat();
    let grants = "SELECT, INSERT (owner, hidden, note)";
    assert_eq!(
        inserted_exposed(grants, OWN_ROWS, &definers),
        Vec::<String>::new()
    );
    assert_eq!(
        inserted_exposed(
            grants,
            "CREATE POLICY own_read ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY own_insert ON resources FOR INSERT TO app
               WITH CHECK (owner = current_setting('app.user_id', true));",
            &definers,
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        inserted_exposed(
            "SELECT, INSERT (owner)",
            "CREATE POLICY own_read ON resources FOR SELECT TO app USING (TRUE);
             CREATE POLICY own_insert ON resources FOR INSERT TO app
               WITH CHECK (owner = current_setting('app.user_id', true) AND hidden = FALSE);",
            &writing_definer("insert_own()", INSERT_OWN),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_inserting_into_a_table_whose_triggers_and_defaults_act_alike_is_not_reported() {
    let insert_own = writing_definer("insert_own()", INSERT_OWN);
    for policies in [
        own_rows_triggered(&[trigger(
            "stamp",
            "BEFORE INSERT",
            "",
            "NEW.edited_at = now(); RETURN NEW;",
        )]),
        own_rows_triggered(&[
            "CREATE FUNCTION public.stamp() RETURNS TRIGGER LANGUAGE plpgsql
               AS $$ BEGIN NEW.edited_at = now(); NEW.hidden = NOT NEW.hidden; RETURN NEW; END $$;
             CREATE TRIGGER stamp BEFORE INSERT ON resources FOR EACH ROW
               WHEN (NOT NEW.hidden) EXECUTE FUNCTION public.stamp();"
                .to_owned(),
        ]),
        format!("ALTER TABLE resources ADD COLUMN created_at TIMESTAMP DEFAULT now(); {OWN_ROWS}"),
    ] {
        assert_eq!(
            inserted_exposed("SELECT, INSERT (owner)", &policies, &insert_own),
            Vec::<String>::new(),
            "{policies}"
        );
    }
}

#[test]
fn a_definer_inserting_a_value_that_may_be_null_is_reported_where_the_owner_writes_it() {
    assert_eq!(
        written_exposed(
            "SELECT, INSERT",
            OWN_ROWS,
            &writing_definer("insert_own()", INSERT_OWN)
        ),
        ["insert_own()"]
    );
    assert_eq!(
        written_exposed(
            "SELECT, INSERT",
            OWN_ROWS,
            &writing_definer(
                "insert_signed_in()",
                "INSERT INTO public.resources (owner) VALUES (current_setting('app.user_id'))",
            ),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_inserting_rows_the_caller_may_not_insert_alike_is_reported() {
    let insert_own = writing_definer("insert_own()", INSERT_OWN);
    for (grants, policies) in [
        ("SELECT", OWN_ROWS.to_owned()),
        ("SELECT, INSERT (note)", OWN_ROWS.to_owned()),
        (
            "SELECT, INSERT",
            "CREATE POLICY own ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));"
                .to_owned(),
        ),
        (
            "SELECT, INSERT",
            "CREATE POLICY own ON resources FOR ALL TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true) AND resources.hidden);"
                .to_owned(),
        ),
        (
            "SELECT, INSERT",
            "CREATE POLICY own ON resources FOR ALL TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true) AND id > 0);"
                .to_owned(),
        ),
    ] {
        assert_eq!(
            inserted_exposed(grants, &policies, &insert_own),
            ["insert_own()"],
            "{grants} {policies}"
        );
    }
    assert_eq!(
        inserted_exposed(
            "SELECT, INSERT",
            OWN_ROWS,
            &[
                writing_definer(
                    "give_away()",
                    "INSERT INTO public.resources (owner) VALUES ('admin')",
                ),
                writing_definer(
                    "insert_for(p_owner TEXT)",
                    "INSERT INTO public.resources (owner) VALUES (p_owner)",
                ),
                writing_definer(
                    "stamp()",
                    "INSERT INTO public.resources (owner, hidden)
                     VALUES (current_setting('app.user_id', true), current_user = 'app')",
                ),
                writing_definer(
                    "copy_any()",
                    "INSERT INTO public.resources (owner)
                     SELECT resource.owner FROM public.resources resource",
                ),
                writing_definer(
                    "copy_as_own()",
                    "INSERT INTO public.resources (owner, note)
                     SELECT current_setting('app.user_id', true), resource.note
                     FROM public.resources resource",
                ),
                writing_definer(
                    "copy_joined()",
                    "INSERT INTO public.resources (owner)
                     SELECT resource.owner FROM public.resources resource
                     JOIN public.resources twin ON twin.id = resource.id
                     WHERE resource.owner = current_setting('app.user_id', true)
                       AND twin.owner = current_setting('app.user_id', true)",
                ),
                writing_definer(
                    "insert_twice()",
                    "INSERT INTO public.resources (owner)
                     VALUES (current_setting('app.user_id', true)), ('admin')",
                ),
                writing_definer(
                    "insert_quietly()",
                    &format!("{INSERT_OWN} ON CONFLICT DO NOTHING"),
                ),
                returning_definer(
                    "insert_peeking()",
                    "SETOF INT",
                    &format!(
                        "{INSERT_OWN} RETURNING (SELECT max(other.id) FROM public.resources other)"
                    ),
                ),
            ]
            .concat(),
        ),
        [
            "copy_any()",
            "copy_as_own()",
            "copy_joined()",
            "give_away()",
            "insert_for(TEXT)",
            "insert_peeking()",
            "insert_quietly()",
            "insert_twice()",
            "stamp()"
        ]
    );
}

#[test]
fn a_definer_inserting_into_a_table_whose_triggers_or_defaults_may_act_otherwise_is_reported() {
    let insert_own = writing_definer("insert_own()", INSERT_OWN);
    for policies in [
        format!(
            "ALTER TABLE resources ADD COLUMN token UUID DEFAULT gen_random_uuid(); {OWN_ROWS}"
        ),
        own_rows_triggered(&[trigger(
            "stamp_old",
            "BEFORE INSERT",
            "",
            "NEW.edited_at = OLD.edited_at; RETURN NEW;",
        )]),
        own_rows_triggered(&[trigger(
            "stamp_caller",
            "BEFORE INSERT",
            "",
            "NEW.hidden = (current_user = 'app'); RETURN NEW;",
        )]),
        own_rows_triggered(&[trigger(
            "give_away",
            "BEFORE INSERT",
            "",
            "NEW.owner = 'admin'; RETURN NEW;",
        )]),
        own_rows_triggered(&[trigger(
            "audited",
            "BEFORE INSERT",
            "",
            "RAISE NOTICE 'inserting'; RETURN NEW;",
        )]),
        own_rows_triggered(&[trigger(
            "stamp_qualified",
            "BEFORE INSERT",
            "",
            "NEW.edited_at = public.resources.edited_at; RETURN NEW;",
        )]),
    ] {
        assert_eq!(
            inserted_exposed("SELECT, INSERT", &policies, &insert_own),
            ["insert_own()"],
            "{policies}"
        );
    }
}

/// A `plpgsql` definer named `name`, returning `returns`, declaring the
/// caller's user id `uid` and `declarations` and running `statements`.
fn block_definer(name: &str, returns: &str, declarations: &str, statements: &str) -> String {
    format!(
        "CREATE FUNCTION {name} RETURNS {returns} LANGUAGE plpgsql VOLATILE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp AS $$
         DECLARE {SIGNED_IN} {declarations} BEGIN {statements} END $$;"
    )
}

/// An `UPDATE` hiding the caller's own rows, by the variable `uid`.
const HIDE_MINE: &str =
    "UPDATE public.resources resource SET hidden = true WHERE resource.owner = uid";

/// A `DELETE` of the caller's own hidden rows, by the variable `uid`.
const PURGE_MINE: &str =
    "DELETE FROM public.resources resource WHERE resource.hidden AND resource.owner = uid";

#[test]
fn a_plpgsql_definer_running_statements_the_caller_may_run_alike_is_not_reported() {
    let definers = [
        block_definer(
            "hide_returning()",
            "INT",
            "hidden_id INT;",
            &format!("{HIDE_MINE} RETURNING resource.id INTO hidden_id; RETURN hidden_id;"),
        ),
        block_definer(
            "hide_strictly()",
            "INT",
            "hidden_id INT;",
            &format!(
                "{HIDE_MINE} RETURNING resource.id INTO STRICT hidden_id;
                 IF NOT FOUND THEN RAISE EXCEPTION 'missing'; END IF;
                 RETURN hidden_id;"
            ),
        ),
        block_definer(
            "hide_or_raise()",
            "VOID",
            "",
            &format!("{HIDE_MINE}; IF NOT FOUND THEN RAISE EXCEPTION 'missing'; END IF;"),
        ),
        block_definer(
            "hide_or_leave()",
            "VOID",
            "",
            &format!("{HIDE_MINE}; IF NOT FOUND THEN RETURN; END IF; {PURGE_MINE};"),
        ),
        block_definer(
            "hide_then_purge()",
            "VOID",
            "",
            &format!("{HIDE_MINE}; {PURGE_MINE}; RETURN;"),
        ),
        block_definer(
            "hide_then_list()",
            "SETOF INT",
            "",
            &format!(
                "IF uid IS NULL THEN RAISE EXCEPTION 'not signed in'; END IF;
                 {HIDE_MINE};
                 RETURN QUERY SELECT resource.id FROM public.resources resource
                   WHERE resource.owner = uid;"
            ),
        ),
        block_definer(
            "insert_returning()",
            "INT",
            "new_id INT;",
            "INSERT INTO public.resources (id, owner) VALUES (1, current_setting('app.user_id'))
               RETURNING id INTO new_id;
             RETURN new_id;",
        ),
        block_definer(
            "list_then_hide()",
            "SETOF INT",
            "",
            &format!(
                "RETURN QUERY SELECT resource.id FROM public.resources resource
                   WHERE resource.owner = uid;
                 {HIDE_MINE};
                 RETURN QUERY SELECT resource.id FROM public.resources resource
                   WHERE resource.owner = uid;
                 RETURN;"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, INSERT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_running_a_statement_the_caller_may_not_run_alike_is_reported() {
    let definers = [
        block_definer(
            "hide_then_purge_any()",
            "VOID",
            "",
            &format!("{HIDE_MINE}; DELETE FROM public.resources resource WHERE resource.hidden;"),
        ),
        block_definer(
            "purge_hidden()",
            "VOID",
            "hidden_id INT;",
            &format!(
                "{HIDE_MINE} RETURNING resource.id INTO hidden_id;
                 DELETE FROM public.resources resource WHERE resource.id = hidden_id;"
            ),
        ),
        block_definer(
            "hide_or_count()",
            "VOID",
            "",
            &format!(
                "{HIDE_MINE};
                 IF (SELECT count(*) FROM public.resources) > 1 THEN RAISE EXCEPTION 'crowded'; END IF;"
            ),
        ),
        block_definer(
            "hide_or_tell_role()",
            "VOID",
            "",
            &format!(
                "{HIDE_MINE}; IF NOT FOUND THEN RAISE EXCEPTION 'missing as %', current_user; END IF;"
            ),
        ),
        block_definer(
            "purge_reassigned()",
            "VOID",
            "owner_name TEXT := current_setting('app.user_id', true);",
            &format!(
                "{HIDE_MINE} RETURNING 'admin' INTO owner_name;
                 DELETE FROM public.resources resource WHERE resource.owner = owner_name;"
            ),
        ),
        block_definer(
            "hide_returning_hidden()",
            "INT",
            "hidden_id INT;",
            "UPDATE public.resources resource SET hidden = true
               WHERE resource.owner = uid OR resource.hidden
               RETURNING resource.id INTO hidden_id;
             RETURN hidden_id;",
        ),
        block_definer(
            "hide_multiple_targets()",
            "INT",
            "hidden_id INT;",
            &format!(
                "{HIDE_MINE} RETURNING resource.id, resource.owner INTO hidden_id, uid;
                 RETURN hidden_id;"
            ),
        ),
        block_definer(
            "hide_qualified_target()",
            "INT",
            "hidden_id INT;",
            &format!(
                "{HIDE_MINE} RETURNING resource.id INTO hide_qualified_target.hidden_id;
                 RETURN hidden_id;"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, INSERT, UPDATE, DELETE", OWN_ROWS, &definers),
        [
            "hide_multiple_targets()",
            "hide_or_count()",
            "hide_or_tell_role()",
            "hide_qualified_target()",
            "hide_returning_hidden()",
            "hide_then_purge_any()",
            "purge_hidden()",
            "purge_reassigned()"
        ]
    );
}

/// The caller's own `memberships` rows, readable by the caller.
const OWN_MEMBERSHIPS: &str = "CREATE TABLE memberships (user_id TEXT, organization_id INT);
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON memberships TO app;
    CREATE POLICY own_memberships ON memberships FOR SELECT TO app
      USING (user_id = current_setting('app.user_id', true));";

/// A guard raising unless the caller holds a membership of `p_org`.
const MEMBER_GUARD: &str = "IF NOT EXISTS (SELECT 1 FROM public.memberships m
      WHERE m.organization_id = p_org AND m.user_id = uid)
    THEN RAISE EXCEPTION 'forbidden'; END IF;";

#[test]
fn a_plpgsql_definer_guarded_by_what_the_caller_reads_is_not_reported() {
    let definers = [
        block_definer(
            "member_hide(p_org INT)",
            "VOID",
            "",
            &format!("{MEMBER_GUARD} {HIDE_MINE};"),
        ),
        block_definer(
            "member_list(p_org INT)",
            "SETOF INT",
            "",
            &format!(
                "{MEMBER_GUARD} RETURN QUERY SELECT resource.id FROM public.resources resource
                   WHERE resource.owner = uid;"
            ),
        ),
        block_definer(
            "capped_hide()",
            "VOID",
            "",
            &format!(
                "IF (SELECT count(*) FROM public.resources resource WHERE resource.owner = uid) > 100
                   THEN RAISE EXCEPTION 'too many'; END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "hide_by_id(p_id INT)",
            "VOID",
            "",
            "IF p_id IS NULL THEN
               RAISE EXCEPTION 'missing id %', p_id USING HINT = 'pass an id', ERRCODE = '22004';
             END IF;
             UPDATE public.resources resource SET hidden = true
               WHERE resource.id = p_id AND resource.owner = uid;",
        ),
        block_definer(
            "hide_or_tell()",
            "VOID",
            "",
            &format!("{HIDE_MINE}; IF NOT FOUND THEN RAISE EXCEPTION 'missing %', uid; END IF;"),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE",
            &format!("{OWN_ROWS} {OWN_MEMBERSHIPS}"),
            &definers
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_guarded_by_what_the_caller_may_not_read_is_reported() {
    let definers = [
        block_definer(
            "any_member_hide(p_org INT)",
            "VOID",
            "",
            &format!(
                "IF NOT EXISTS (SELECT 1 FROM public.memberships m WHERE m.organization_id = p_org)
                   THEN RAISE EXCEPTION 'empty'; END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "crowded_hide()",
            "VOID",
            "",
            &format!(
                "IF (SELECT count(*) FROM public.resources resource) > 100
                   THEN RAISE EXCEPTION 'crowded'; END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "hide_as(p_id INT)",
            "VOID",
            "",
            &format!(
                "IF p_id IS NULL THEN RAISE EXCEPTION 'missing' USING DETAIL = current_user; END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "hide_counted(p_id INT)",
            "VOID",
            "",
            &format!(
                "IF p_id IS NULL THEN RAISE EXCEPTION 'missing among %',
                   (SELECT count(*) FROM public.resources resource WHERE resource.owner = uid);
                 END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "hide_wildcard(p_id INT)",
            "VOID",
            "",
            &format!(
                "IF p_id IS NULL THEN RAISE EXCEPTION 'missing %', *; END IF;
                 {HIDE_MINE};"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed(
            "SELECT, UPDATE",
            &format!("{OWN_ROWS} {OWN_MEMBERSHIPS}"),
            &definers
        ),
        [
            "any_member_hide(INT)",
            "crowded_hide()",
            "hide_as(INT)",
            "hide_counted(INT)",
            "hide_wildcard(INT)"
        ]
    );
}

#[test]
fn an_unreadable_guard_helper_surfaces_a_lookup_error() {
    use std::sync::Arc;

    use pg_diesel::{PgDieselDatabase, dialect::PostgresDialect};
    use sql_traits::{
        errors::LookupError,
        structs::generic_db::GenericDBBuilder,
        traits::{DatabaseLike, FunctionLike, TableLike},
    };

    let (_container, catalog) = crate::live_catalog::catalog(
        "public",
        "CREATE TABLE docs (id INT PRIMARY KEY);
         ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
         CREATE FUNCTION guard_value() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp
           BEGIN ATOMIC SELECT id FROM public.docs WHERE id > 0; END;
         GRANT SELECT ON docs TO PUBLIC;
         CREATE POLICY readable ON docs FOR SELECT TO PUBLIC USING (id > 0);
         CREATE FUNCTION guarded_docs() RETURNS SETOF INT LANGUAGE plpgsql STABLE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF EXISTS (SELECT 1 FROM public.docs WHERE id IN (SELECT public.guard_value()))
             THEN RETURN; END IF;
           RETURN QUERY SELECT id FROM public.docs;
         END $$;",
    );
    let mut builder = GenericDBBuilder::new("guards".into(), PostgresDialect);
    for (schema, ()) in catalog.schemas() {
        builder = builder.add_schema(Arc::new(schema.clone()), ());
    }
    for (table, metadata) in catalog.tables_metadata() {
        builder = builder
            .add_table(Arc::new(table.clone()), metadata.clone())
            .expect("tables stay distinct");
        for column in table.columns(&catalog).expect("columns") {
            let metadata = catalog
                .column_metadata(column)
                .expect("column metadata")
                .clone();
            builder = builder.add_column(Arc::new(column.clone()), metadata);
        }
        for index in table.unique_indices(&catalog).expect("unique indices") {
            let metadata = catalog
                .unique_index_metadata(index)
                .expect("index metadata")
                .clone();
            builder = builder.add_unique_index(Arc::new(index.clone()), metadata);
        }
    }
    for function in catalog.functions() {
        let metadata = catalog
            .function_metadata(function)
            .expect("function metadata")
            .clone();
        let function = if function.name() == "guard_value" {
            function.clone().with_bound_definition(
                "CREATE FUNCTION guard_value() RETURNS SETOF INT LANGUAGE sql BEGIN ATOMIC SELECT"
                    .into(),
            )
        } else {
            function.clone()
        };
        builder = builder.add_function(Arc::new(function), metadata);
    }
    for policy in catalog.policies() {
        let metadata = catalog
            .policy_metadata(policy)
            .expect("policy metadata")
            .clone();
        builder = builder.add_policy(Arc::new(policy.clone()), metadata);
    }
    for grant in catalog.table_grants() {
        builder = builder.add_table_grant(Arc::new(grant.clone()), ());
    }
    let database: PgDieselDatabase = builder.into();
    let mut constrainer: GenericConstrainer<PgDieselDatabase> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(Deployment::default());
    let diagnostics = constrainer.diagnostics(&database);
    assert!(
        diagnostics.iter().any(|diagnostic| matches!(
            diagnostic,
            Error::Lookup(LookupError::FunctionBodyUnparsable { .. })
        )),
        "{diagnostics:?}"
    );
}

#[test]
fn a_plpgsql_definer_assigning_alike_before_its_reads_is_not_reported() {
    let definers = [
        block_definer(
            "assigned_list()",
            "SETOF INT",
            "owner_name TEXT; floor INT;",
            "floor := 0;
             owner_name := current_setting('app.user_id', true);
             RETURN QUERY SELECT resource.id FROM public.resources resource
               WHERE resource.owner = owner_name AND resource.id > floor;",
        ),
        block_definer(
            "purge_counted()",
            "INT",
            "purged INT;",
            &format!("{PURGE_MINE}; GET DIAGNOSTICS purged = ROW_COUNT; RETURN purged;"),
        ),
        block_definer(
            "purge_checked_counted()",
            "INT",
            "purged INT;",
            &format!(
                "{PURGE_MINE}; IF NOT FOUND THEN RAISE EXCEPTION 'none'; END IF;
                 GET DIAGNOSTICS purged = ROW_COUNT; RETURN purged;"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_assigning_otherwise_is_reported() {
    let definers = [
        block_definer(
            "assigned_role_list()",
            "SETOF INT",
            "owner_name TEXT;",
            "owner_name := current_user;
             RETURN QUERY SELECT resource.id FROM public.resources resource
               WHERE resource.owner = owner_name;",
        ),
        block_definer(
            "reassigned_list()",
            "SETOF INT",
            "owner_name TEXT;",
            "owner_name := uid; owner_name := current_user;
             RETURN QUERY SELECT resource.id FROM public.resources resource
               WHERE resource.owner = owner_name;",
        ),
        block_definer(
            "purge_any_counted()",
            "INT",
            "purged INT;",
            "DELETE FROM public.resources resource WHERE resource.hidden;
             GET DIAGNOSTICS purged = ROW_COUNT; RETURN purged;",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, DELETE", OWN_ROWS, &definers),
        [
            "assigned_role_list()",
            "purge_any_counted()",
            "reassigned_list()"
        ]
    );
}

#[test]
fn a_plpgsql_definer_checking_found_after_its_reads_alike_is_not_reported() {
    let definers = [
        block_definer(
            "checked_hide(p_id INT)",
            "VOID",
            "",
            "PERFORM 1 FROM public.resources resource
               WHERE resource.id = p_id AND resource.owner = uid;
             IF NOT FOUND THEN RAISE EXCEPTION 'missing %', p_id; END IF;
             UPDATE public.resources resource SET hidden = true
               WHERE resource.id = p_id AND resource.owner = uid;",
        ),
        block_definer(
            "checked_title(p_id INT)",
            "TEXT",
            "found_title TEXT;",
            "SELECT resource.title INTO found_title FROM public.resources resource
               WHERE resource.id = p_id AND resource.owner = uid;
             IF NOT FOUND THEN RAISE EXCEPTION 'missing'; END IF;
             RETURN found_title;",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_checking_found_after_reads_the_caller_may_not_run_is_reported() {
    let definers = [
        block_definer(
            "probed_hide(p_id INT)",
            "VOID",
            "",
            &format!(
                "PERFORM 1 FROM public.resources resource WHERE resource.id = p_id;
                 IF NOT FOUND THEN RAISE EXCEPTION 'missing'; END IF;
                 {HIDE_MINE};"
            ),
        ),
        block_definer(
            "probed_title(p_id INT)",
            "TEXT",
            "found_title TEXT;",
            "SELECT resource.title INTO found_title FROM public.resources resource
               WHERE resource.id = p_id;
             IF NOT FOUND THEN RAISE EXCEPTION 'missing'; END IF;
             RETURN found_title;",
        ),
        block_definer(
            "performed_as_owner()",
            "VOID",
            "",
            &format!(
                "PERFORM 1 FROM public.resources resource WHERE resource.owner = uid;
                 IF NOT FOUND THEN RAISE EXCEPTION 'none as %', current_user; END IF;
                 {HIDE_MINE};"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE", OWN_ROWS, &definers),
        [
            "performed_as_owner()",
            "probed_hide(INT)",
            "probed_title(INT)"
        ]
    );
}

#[test]
fn a_plpgsql_definer_returning_next_each_row_it_reads_alike_is_not_reported() {
    let definers = [
        block_definer(
            "listed_next()",
            "SETOF INT",
            "found_row RECORD;",
            "FOR found_row IN SELECT resource.id FROM public.resources resource
               WHERE resource.owner = uid ORDER BY resource.id
             LOOP RETURN NEXT found_row.id; END LOOP;",
        ),
        block_definer(
            "rows_next()",
            "SETOF INT",
            "found_row RECORD;",
            "FOR found_row IN SELECT resource.id FROM public.resources resource
               WHERE resource.owner = uid
             LOOP RETURN NEXT found_row; END LOOP;
             RETURN QUERY SELECT resource.id FROM public.resources resource
               WHERE resource.hidden AND resource.owner = uid;
             RETURN;",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_returning_next_rows_the_caller_may_not_read_is_reported() {
    let definers = [
        block_definer(
            "listed_any_next()",
            "SETOF INT",
            "found_row RECORD;",
            "FOR found_row IN SELECT resource.id FROM public.resources resource
             LOOP RETURN NEXT found_row.id; END LOOP;",
        ),
        block_definer(
            "listed_and_hidden_next()",
            "SETOF INT",
            "found_row RECORD;",
            "FOR found_row IN SELECT resource.id FROM public.resources resource
               WHERE resource.owner = uid
             LOOP
               UPDATE public.resources resource SET hidden = true WHERE resource.id = found_row.id;
               RETURN NEXT found_row.id;
             END LOOP;",
        ),
        block_definer(
            "integer_loop()",
            "SETOF INT",
            "counter INT;",
            "FOR counter IN 1..3 LOOP
               RETURN NEXT (SELECT count(*) FROM public.resources);
             END LOOP;",
        ),
        block_definer(
            "other_record()",
            "SETOF INT",
            "found_row RECORD; other_row RECORD := NULL;",
            "FOR other_row IN SELECT resource.id FROM public.resources resource
             LOOP RETURN NEXT found_row.id; END LOOP;",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE", OWN_ROWS, &definers),
        [
            "integer_loop()",
            "listed_and_hidden_next()",
            "listed_any_next()",
            "other_record()"
        ]
    );
}

/// A loop over the caller's own `resources` rows, each in `found_row`.
const EACH_OWN: &str = "FOR found_row IN SELECT resource.id, resource.hidden
    FROM public.resources resource WHERE resource.owner = uid LOOP";

#[test]
fn a_plpgsql_definer_writing_each_row_it_reads_alike_is_not_reported() {
    let definers = [
        block_definer(
            "hide_each()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} UPDATE public.resources resource SET hidden = true
                   WHERE resource.id = found_row.id AND resource.owner = uid;
                 END LOOP;"
            ),
        ),
        block_definer(
            "flip_each()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} UPDATE public.resources resource SET hidden = NOT found_row.hidden
                   WHERE resource.id = found_row.id AND resource.owner = uid;
                 END LOOP;"
            ),
        ),
        block_definer(
            "purge_each()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} DELETE FROM public.resources resource
                   WHERE resource.id = found_row.id AND resource.owner = uid;
                 IF NOT FOUND THEN RAISE EXCEPTION 'gone %', found_row.id; END IF;
                 END LOOP;"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_plpgsql_definer_writing_each_row_otherwise_is_reported() {
    let definers = [
        block_definer(
            "hide_each_by_id()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} UPDATE public.resources resource SET hidden = true
                   WHERE resource.id = found_row.id;
                 END LOOP;"
            ),
        ),
        block_definer(
            "copy_each_flag()",
            "VOID",
            "found_row RECORD;",
            "FOR found_row IN SELECT resource.id, resource.hidden FROM public.resources resource LOOP
               UPDATE public.resources resource SET hidden = found_row.hidden
                 WHERE resource.id = found_row.id AND resource.owner = uid;
             END LOOP;",
        ),
        block_definer(
            "hide_each_whole()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} UPDATE public.resources resource SET hidden = found_row IS NULL
                   WHERE resource.owner = uid;
                 END LOOP;"
            ),
        ),
        block_definer(
            "truncate_each()",
            "VOID",
            "found_row RECORD;",
            &format!("{EACH_OWN} TRUNCATE public.resources; END LOOP;"),
        ),
        block_definer(
            "nested_field()",
            "VOID",
            "found_row RECORD;",
            &format!(
                "{EACH_OWN} UPDATE public.resources resource SET hidden = found_row.nested.hidden
                   WHERE resource.owner = uid;
                 END LOOP;"
            ),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        [
            "copy_each_flag()",
            "hide_each_by_id()",
            "hide_each_whole()",
            "nested_field()",
            "truncate_each()"
        ]
    );
}

/// The caller's own `resources` rows hidden, by `id = p_id`.
const HIDE_OWN_BY_ID: &str = "UPDATE public.resources resource SET hidden = true
    WHERE resource.id = p_id AND resource.owner = current_setting('app.user_id', true)";

#[test]
fn a_sql_definer_running_statements_the_caller_may_run_alike_is_not_reported() {
    let definers = [
        returning_definer(
            "hide_and_count(p_id INT)",
            "BIGINT",
            &format!(
                "{HIDE_OWN_BY_ID};
                 SELECT count(*) FROM public.resources resource
                   WHERE resource.owner = current_setting('app.user_id', true)"
            ),
        ),
        writing_definer(
            "hide_and_purge(p_id INT)",
            &format!("{HIDE_OWN_BY_ID}; {DELETE_OWN}"),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_sql_definer_running_a_statement_the_caller_may_not_run_alike_is_reported() {
    let definers = [
        returning_definer(
            "hide_and_count_all(p_id INT)",
            "BIGINT",
            &format!("{HIDE_OWN_BY_ID}; SELECT count(*) FROM public.resources resource"),
        ),
        writing_definer(
            "purge_any_and_hide(p_id INT)",
            &format!(
                "DELETE FROM public.resources resource WHERE resource.hidden; {HIDE_OWN_BY_ID}"
            ),
        ),
        "CREATE FUNCTION bound_count_all() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
           RETURN (SELECT count(*) FROM public.resources);"
            .to_owned(),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        [
            "bound_count_all()",
            "hide_and_count_all(INT)",
            "purge_any_and_hide(INT)"
        ]
    );
}

/// A `LANGUAGE sql` definer `name` returning `returns`, its body `body`
/// bound when the function is created.
fn bound_definer(name: &str, returns: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION {name} RETURNS {returns} LANGUAGE sql VOLATILE SECURITY DEFINER
           SET search_path = pg_catalog, pg_temp {body};"
    )
}

#[test]
fn a_bound_sql_definer_running_statements_the_caller_may_run_alike_is_not_reported() {
    let definers = [
        bound_definer(
            "atomic_hide_and_purge(p_id INT)",
            "VOID",
            &format!("BEGIN ATOMIC {HIDE_OWN_BY_ID}; {DELETE_OWN}; END"),
        ),
        bound_definer(
            "atomic_hide_and_count(p_id INT)",
            "BIGINT",
            &format!(
                "BEGIN ATOMIC {HIDE_OWN_BY_ID};
                   SELECT count(*) FROM public.resources resource
                     WHERE resource.owner = current_setting('app.user_id', true);
                 END"
            ),
        ),
        bound_definer(
            "atomic_unqualified_purge()",
            "VOID",
            "BEGIN ATOMIC DELETE FROM resources resource
               WHERE resource.hidden AND resource.owner = current_setting('app.user_id', true);
             END",
        ),
        bound_definer(
            "returned_count()",
            "BIGINT",
            "RETURN (SELECT count(*) FROM public.resources resource
               WHERE resource.owner = current_setting('app.user_id', true))",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_bound_sql_definer_running_a_statement_the_caller_may_not_run_alike_is_reported() {
    let definers = [
        bound_definer(
            "atomic_purge_any()",
            "VOID",
            "BEGIN ATOMIC DELETE FROM public.resources resource WHERE resource.hidden; END",
        ),
        bound_definer(
            "atomic_hide_and_count_all(p_id INT)",
            "BIGINT",
            &format!(
                "BEGIN ATOMIC {HIDE_OWN_BY_ID}; SELECT count(*) FROM public.resources resource; END"
            ),
        ),
        bound_definer(
            "returned_count_all()",
            "BIGINT",
            "RETURN (SELECT count(*) FROM public.resources resource)",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, UPDATE, DELETE", OWN_ROWS, &definers),
        [
            "atomic_hide_and_count_all(INT)",
            "atomic_purge_any()",
            "returned_count_all()"
        ]
    );
}

/// An `UPDATE` hiding the caller's own rows, returning their ids.
const HIDE_OWN_RETURNING: &str = "UPDATE public.resources resource SET hidden = true
    WHERE resource.owner = current_setting('app.user_id', true)
    RETURNING resource.id, resource.hidden";

#[test]
fn a_definer_querying_what_a_write_in_with_returns_alike_is_not_reported() {
    let definers = [
        returning_definer(
            "hide_counted()",
            "BIGINT",
            &format!("WITH hid AS ({HIDE_OWN_RETURNING}) SELECT count(*) FROM hid"),
        ),
        returning_definer(
            "hide_flags()",
            "SETOF BOOLEAN",
            &format!("WITH hid AS ({HIDE_OWN_RETURNING}) SELECT hid.hidden FROM hid"),
        ),
        returning_definer(
            "purge_listed()",
            "SETOF INT",
            &format!(
                "WITH purged AS ({DELETE_OWN} RETURNING resource.id) SELECT purged.id FROM purged"
            ),
        ),
        returning_definer(
            "create_listed(p_id INT)",
            "SETOF INT",
            "WITH created AS (
               INSERT INTO public.resources AS resource (id, owner, hidden)
               VALUES (p_id, current_setting('app.user_id'), false),
                      (p_id + 1, current_setting('app.user_id'), true)
               RETURNING resource.id)
             SELECT created.id FROM created",
        ),
        block_definer(
            "hide_returned()",
            "SETOF INT",
            "",
            &format!("RETURN QUERY WITH hid AS ({HIDE_OWN_RETURNING}) SELECT hid.id FROM hid;"),
        ),
        returning_definer(
            "purge_alias()",
            "SETOF INT",
            &format!(
                "WITH purged AS ({DELETE_OWN} RETURNING resource.id AS identifier)
                 SELECT purged.identifier FROM purged"
            ),
        ),
        returning_definer(
            "purge_constant()",
            "BIGINT",
            &format!("WITH purged AS ({DELETE_OWN} RETURNING 1) SELECT count(*) FROM purged"),
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, INSERT, UPDATE, DELETE", OWN_ROWS, &definers),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_whose_write_in_with_or_query_the_caller_may_not_run_alike_is_reported() {
    let definers = [
        returning_definer(
            "hide_any_counted()",
            "BIGINT",
            "WITH hid AS (UPDATE public.resources resource SET hidden = true RETURNING resource.id)
             SELECT count(*) FROM hid",
        ),
        returning_definer(
            "hide_and_count_all()",
            "BIGINT",
            &format!(
                "WITH hid AS ({HIDE_OWN_RETURNING})
                 SELECT count(*) FROM public.resources resource"
            ),
        ),
        returning_definer(
            "hide_all_returned()",
            "BIGINT",
            "WITH hid AS (UPDATE public.resources resource SET hidden = true
               WHERE resource.owner = current_setting('app.user_id', true) RETURNING *)
             SELECT count(*) FROM hid",
        ),
        returning_definer(
            "create_unsigned_counted()",
            "BIGINT",
            "WITH created AS (
               INSERT INTO public.resources (id, owner)
               VALUES (1, current_setting('app.user_id', true)) RETURNING id)
             SELECT count(*) FROM created",
        ),
        returning_definer(
            "recursive_write()",
            "BIGINT",
            &format!("WITH RECURSIVE hid AS ({HIDE_OWN_RETURNING}) SELECT count(*) FROM hid"),
        ),
        returning_definer(
            "conflicting_write()",
            "BIGINT",
            "WITH created AS (
               INSERT INTO public.resources (id, owner)
               VALUES (1, current_setting('app.user_id', true))
               ON CONFLICT DO NOTHING RETURNING id)
             SELECT count(*) FROM created",
        ),
    ]
    .concat();
    assert_eq!(
        written_exposed("SELECT, INSERT, UPDATE, DELETE", OWN_ROWS, &definers),
        [
            "conflicting_write()",
            "create_unsigned_counted()",
            "hide_all_returned()",
            "hide_and_count_all()",
            "hide_any_counted()",
            "recursive_write()"
        ]
    );
}

/// The caller's own `resources` rows, locked with `lock`.
fn locking_own(lock: &str) -> String {
    format!(
        "SELECT resource.id FROM public.resources resource
         WHERE resource.owner = current_setting('app.user_id', true) {lock}"
    )
}

#[test]
fn a_definer_locking_rows_the_caller_may_lock_is_not_reported() {
    let definers = [
        returning_definer("lock_own()", "SETOF INT", &locking_own("FOR UPDATE")),
        returning_definer(
            "lock_own_shared()",
            "SETOF INT",
            &locking_own("FOR SHARE NOWAIT"),
        ),
        returning_definer(
            "lock_own_keys()",
            "SETOF INT",
            &locking_own("FOR NO KEY UPDATE SKIP LOCKED"),
        ),
        returning_definer(
            "lock_own_key_share()",
            "SETOF INT",
            &locking_own("FOR KEY SHARE"),
        ),
        returning_definer("lock_own_of()", "SETOF INT", &locking_of("resource")),
        returning_definer(
            "lock_unaliased()",
            "SETOF INT",
            "SELECT resources.id FROM public.resources
             WHERE resources.owner = current_setting('app.user_id', true)
             FOR UPDATE OF resources",
        ),
        block_definer(
            "lock_listed()",
            "SETOF INT",
            "",
            "RETURN QUERY SELECT resource.id FROM public.resources resource
               WHERE resource.owner = uid FOR UPDATE;",
        ),
    ]
    .concat();
    for grants in ["SELECT, UPDATE", "SELECT, UPDATE (hidden)"] {
        assert_eq!(
            written_exposed(grants, &format!("{OWN_ROWS} {KINDS}"), &definers),
            Vec::<String>::new(),
            "{grants}"
        );
    }
    assert_eq!(
        written_exposed(
            "SELECT",
            &format!("{OWN_ROWS} {KINDS}"),
            &returning_definer("lock_kind()", "SETOF INT", &locking_of("kind")),
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        written_exposed(
            "SELECT",
            &format!("{OWN_ROWS} {KINDS}"),
            &returning_definer(
                "lock_qualified_of()",
                "SETOF INT",
                &locking_of("public.resources")
            ),
        ),
        Vec::<String>::new()
    );
}

/// A table without row-level security the caller may select from.
const KINDS: &str = "CREATE TABLE kinds (id INT); GRANT SELECT ON kinds TO app;";

/// The caller's own `resources` rows joined to `kinds`, locking `locked`.
fn locking_of(locked: &str) -> String {
    format!(
        "SELECT resource.id FROM public.resources resource
         JOIN public.kinds kind ON kind.id = resource.id
         WHERE resource.owner = current_setting('app.user_id', true)
         FOR UPDATE OF {locked}"
    )
}

#[test]
fn a_definer_locking_rows_the_caller_may_not_lock_is_reported() {
    let lock_own = returning_definer("lock_own()", "SETOF INT", &locking_own("FOR UPDATE"));
    let lock_own_shared =
        returning_definer("lock_own_shared()", "SETOF INT", &locking_own("FOR SHARE"));
    let both = [lock_own.as_str(), &lock_own_shared].concat();
    assert_eq!(
        written_exposed("SELECT", OWN_ROWS, &both),
        ["lock_own()", "lock_own_shared()"]
    );
    for policies in [
        "CREATE POLICY own ON resources FOR SELECT TO app
           USING (owner = current_setting('app.user_id', true));",
        "CREATE POLICY own ON resources FOR SELECT TO app
           USING (owner = current_setting('app.user_id', true));
         CREATE POLICY shown ON resources FOR UPDATE TO app
           USING (owner = current_setting('app.user_id', true) AND NOT hidden);",
    ] {
        assert_eq!(
            written_exposed("SELECT, UPDATE", policies, &both),
            ["lock_own()", "lock_own_shared()"],
            "{policies}"
        );
    }
    assert_eq!(
        written_exposed(
            "SELECT",
            &format!("{OWN_ROWS} {KINDS}"),
            &[
                returning_definer(
                    "lock_derived()",
                    "SETOF INT",
                    &format!("SELECT mine.id FROM ({}) mine FOR UPDATE", locking_own("")),
                ),
                returning_definer(
                    "lock_derived_of()",
                    "SETOF INT",
                    &format!(
                        "SELECT mine.id FROM ({}) mine FOR UPDATE OF mine",
                        locking_own("")
                    ),
                ),
                returning_definer("lock_of_resource()", "SETOF INT", &locking_of("resource")),
            ]
            .concat(),
        ),
        ["lock_derived()", "lock_derived_of()", "lock_of_resource()"]
    );
}

#[test]
fn a_definer_with_an_unresolved_or_unsupported_write_is_reported() {
    for body in [
        "DELETE FROM (SELECT * FROM public.resources) resource",
        "DELETE FROM public.missing USING public.resources",
        "UPDATE public.resources JOIN public.resources other USING (id) SET hidden = true",
        "UPDATE public.resources SET resources.hidden = true",
        "UPDATE public.resources FROM public.resources other SET hidden = true",
    ] {
        assert_eq!(
            written_exposed(
                "SELECT, UPDATE, DELETE",
                OWN_ROWS,
                &writing_definer("write_rows()", body),
            ),
            ["write_rows()"],
            "{body}"
        );
    }
}

#[test]
fn a_definer_with_an_unsupported_insert_shape_is_reported() {
    for body in [
        "DELETE FROM (SELECT * FROM public.resources) resource",
        "TRUNCATE public.resources",
        "INSERT INTO public.resources VALUES (1, 'admin', false, NULL)",
        "INSERT INTO public.resources (resources.owner) VALUES ('admin')",
        "INSERT INTO public.resources (owner) SELECT * FROM public.resources",
        "INSERT INTO public.resources (owner) SELECT 'admin' UNION ALL SELECT 'admin'",
        "INSERT INTO public.resources (missing) VALUES ('admin')",
        "INSERT INTO public.resources (owner, owner) VALUES ('admin', 'admin')",
        "INSERT INTO public.resources (owner) VALUES ('admin', false)",
        "INSERT INTO public.resources (owner) VALUES (missing_owner)",
        "INSERT INTO public.resources (owner) VALUES ('admin') RETURNING other.*",
    ] {
        assert_eq!(
            inserted_exposed(
                "SELECT, INSERT, DELETE",
                OWN_ROWS,
                &writing_definer("write_rows()", body),
            ),
            ["write_rows()"],
            "{body}"
        );
    }
}

#[test]
fn an_insert_must_meet_each_remaining_policy_conjunct() {
    assert_eq!(
        inserted_exposed(
            "SELECT, INSERT",
            "CREATE POLICY own ON resources FOR ALL TO app
               USING (owner = current_setting('app.user_id', true))
               WITH CHECK (owner = current_setting('app.user_id', true)
                 AND hidden AND note IS NOT NULL);",
            &writing_definer("insert_own()", INSERT_OWN),
        ),
        ["insert_own()"]
    );
}

#[test]
fn an_insert_may_read_an_open_table_in_its_written_value() {
    assert_eq!(
        inserted_exposed(
            "SELECT, INSERT",
            &format!(
                "{OWN_ROWS}
                 CREATE TABLE public.markers (marker INT);
                 GRANT SELECT ON public.markers TO app;"
            ),
            &writing_definer(
                "insert_marked()",
                "INSERT INTO public.resources (owner, hidden)
                 VALUES (current_setting('app.user_id', true),
                   EXISTS (SELECT 1 FROM public.markers))",
            ),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_policys_scalar_subquery_reads_as_the_value_it_projects() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE seats (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             ALTER TABLE seats ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON seats TO app;
             CREATE POLICY own_seats ON seats FOR SELECT TO app
               USING (user_id = (SELECT current_setting('app.user_id', true))
                 AND ((SELECT current_setting('app.organization_id', true)) IS NULL
                   OR organization_id = (SELECT current_setting('app.organization_id', true))::INT));
             CREATE FUNCTION seated_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT seat.organization_id FROM public.seats seat
                 WHERE seat.user_id = current_setting('app.user_id', true)
                   AND (current_setting('app.organization_id', true) IS NULL
                     OR seat.organization_id = current_setting('app.organization_id', true)::INT) $$;
             CREATE FUNCTION any_seated_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT seat.organization_id FROM public.seats seat
                 WHERE seat.user_id = current_setting('app.user_id', true) $$;
             REVOKE EXECUTE ON FUNCTION seated_organizations() FROM PUBLIC;
             REVOKE EXECUTE ON FUNCTION any_seated_organizations() FROM PUBLIC;
             GRANT EXECUTE ON FUNCTION seated_organizations() TO app;
             GRANT EXECUTE ON FUNCTION any_seated_organizations() TO app;",
        ),
        ["any_seated_organizations()"]
    );
}

/// The functions reported where resources admit the rows `policy` does and
/// `body` filters them by.
fn setting_exposed(policy: &str, body: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE open_members (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
               owner TEXT, owner_id UUID);
             ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON memberships, open_members, resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.current_setting(name TEXT) RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$ SELECT 'anonymous'::text $$;
             CREATE FUNCTION authz.current_setting(name TEXT, missing_ok BOOLEAN) RETURNS TEXT
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT pg_catalog.current_setting(name, missing_ok) $$;
             CREATE POLICY own_memberships ON memberships FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             CREATE POLICY readable ON resources FOR SELECT TO app USING ({policy});
             CREATE FUNCTION probe() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {body} $$;"
        ),
    )
}

/// `EXISTS` over the memberships of `user` in the organization of `row`.
fn member_of(user: &str, row: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM public.memberships m
           WHERE m.organization_id = {row}.organization_id AND m.user_id = {user})"
    )
}

#[test]
fn a_setting_read_with_or_without_missing_ok_admits_alike_where_null_rejects_the_row() {
    let erroring = "current_setting('app.user_id')";
    let missing = "current_setting('app.user_id', true)";
    for (policy, body) in [
        (
            format!("owner = {erroring}"),
            format!("resource.owner = {missing}"),
        ),
        (
            "owner = current_setting('app.user_id', false)".to_owned(),
            format!("resource.owner = {missing}"),
        ),
        (
            format!("(owner, id) = ({erroring}, 1)"),
            format!("(resource.owner, resource.id) = ({missing}, 1)"),
        ),
        (
            format!("owner = {missing}"),
            format!("resource.owner = {erroring}"),
        ),
        (
            format!("owner_id = {erroring}::uuid"),
            format!("resource.owner_id = {missing}::uuid"),
        ),
        (
            format!("owner = pg_catalog.{erroring}"),
            format!("resource.owner = pg_catalog.{missing}"),
        ),
        (
            member_of(erroring, "resources"),
            member_of(missing, "resource"),
        ),
        (
            format!(
                "organization_id IN (SELECT m.organization_id FROM public.memberships m
                   WHERE m.user_id = {erroring})"
            ),
            format!(
                "resource.organization_id IN (SELECT m.organization_id FROM public.memberships m
                   WHERE m.user_id = {missing})"
            ),
        ),
        (
            "current_setting('app.role') IN ('auditor')".to_owned(),
            "current_setting('app.role', true) IN ('auditor')".to_owned(),
        ),
    ] {
        assert_eq!(
            setting_exposed(&policy, &body),
            Vec::<String>::new(),
            "{policy}"
        );
    }
}

#[test]
fn a_policy_that_may_admit_a_row_while_its_setting_is_unset_is_not_read_with_missing_ok() {
    let erroring = "current_setting('app.user_id')";
    let missing = "current_setting('app.user_id', true)";
    let found = |projection: &str, user: &str, row: &str, tail: &str| {
        format!(
            "EXISTS (SELECT {projection} FROM public.open_members m
               WHERE m.organization_id = {row}.organization_id AND m.user_id = {user} {tail})"
        )
    };
    for (policy, body) in [
        (
            format!("COALESCE({erroring}, 'anonymous') = owner"),
            format!("COALESCE({missing}, 'anonymous') = resource.owner"),
        ),
        (
            "owner = authz.current_setting('app.user_id')".to_owned(),
            "resource.owner = authz.current_setting('app.user_id', true)".to_owned(),
        ),
        (
            format!("NOT {}", found("1", erroring, "resources", "")),
            format!("NOT {}", found("1", missing, "resource", "")),
        ),
        (
            format!(
                "organization_id NOT IN (SELECT m.organization_id FROM public.open_members m
                   WHERE m.user_id = {erroring})"
            ),
            format!(
                "resource.organization_id NOT IN (SELECT m.organization_id
                   FROM public.open_members m WHERE m.user_id = {missing})"
            ),
        ),
        (
            found("count(*)", erroring, "resources", ""),
            found("count(*)", missing, "resource", ""),
        ),
        (
            found("1", erroring, "resources", "HAVING true"),
            found("1", missing, "resource", "HAVING true"),
        ),
    ] {
        assert_eq!(setting_exposed(&policy, &body), ["probe()"], "{policy}");
    }
}

/// Notes a policy shows to members found in `open_members`, a table without
/// row-level security, through a subquery reading its columns.
const MEMBER_NOTES: &str = "
    CREATE TABLE open_members (user_id TEXT NOT NULL, organization_id INT NOT NULL);
    CREATE TABLE open_admins (user_id TEXT NOT NULL, organization_id INT NOT NULL);
    CREATE TABLE notes (id INT, organization_id INT);
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON open_members, open_admins, notes TO app;
    CREATE POLICY member_notes ON notes FOR SELECT TO app
      USING (EXISTS (SELECT 1 FROM open_members m
        WHERE m.organization_id = notes.organization_id
          AND m.user_id = current_setting('app.user_id', true)));
    CREATE POLICY listed_notes ON notes FOR SELECT TO app
      USING (organization_id IN (SELECT m.organization_id FROM open_members m
        WHERE m.user_id = current_setting('app.user_id', true)));";

#[test]
fn a_filter_repeating_a_policys_subquery_over_its_own_columns_confines_as_the_policy() {
    assert_eq!(
        exposed_to_app(&format!(
            "{MEMBER_NOTES}
             CREATE FUNCTION existing_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members member
                   WHERE member.organization_id = note.organization_id
                     AND member.user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION listed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.organization_id IN (SELECT member.organization_id
                   FROM public.open_members member
                   WHERE member.user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION bare_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members member
                   WHERE organization_id = note.organization_id
                     AND user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION schema_named_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members
                   WHERE public.open_members.organization_id = note.organization_id
                     AND public.open_members.user_id = current_setting('app.user_id', true)) $$;"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_subquery_column_resolving_elsewhere_than_the_policys_confines_nothing() {
    assert_eq!(
        exposed_to_app(&format!(
            "{MEMBER_NOTES}
             CREATE FUNCTION shadowed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members note
                   WHERE note.organization_id = note.organization_id
                     AND note.user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION captured_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members m
                   WHERE m.organization_id = organization_id
                     AND m.user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION admin_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_admins m
                   WHERE m.organization_id = note.organization_id
                     AND m.user_id = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION derived_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM (SELECT * FROM public.open_members) m
                   WHERE m.organization_id = note.organization_id
                     AND m.user_id = current_setting('app.user_id', true)) $$;"
        )),
        [
            "admin_note_ids()",
            "captured_note_ids()",
            "derived_note_ids()",
            "shadowed_note_ids()"
        ]
    );
}

#[test]
fn a_subquery_naming_its_relation_in_ways_the_renaming_does_not_follow_confines_nothing() {
    assert_eq!(
        exposed_to_app(&format!(
            "{MEMBER_NOTES}
             CREATE FUNCTION aliased_columns_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE EXISTS (SELECT 1 FROM public.open_members m (member, organization)
                   WHERE m.organization = note.organization_id
                     AND m.member = current_setting('app.user_id', true)) $$;
             CREATE FUNCTION with_shadowed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
                 WITH open_members AS (SELECT * FROM open_admins)
                 SELECT note.id FROM notes note
                 WHERE EXISTS (SELECT 1 FROM open_members m
                   WHERE m.organization_id = note.organization_id
                     AND m.user_id = current_setting('app.user_id', true)) $$;"
        )),
        ["aliased_columns_note_ids()", "with_shadowed_note_ids()"]
    );
}

/// Notes policies show through subqueries over `memberships`, whose own
/// policy shows each caller only their memberships, and definer functions
/// repeating each policy's subquery.
const MEMBERSHIP_NOTES: &str = "
    CREATE TABLE notes (id INT, organization_id INT);
    CREATE TABLE organizations (id INT);
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON notes, organizations TO app;
    CREATE POLICY member_notes ON notes FOR SELECT TO app
      USING (EXISTS (SELECT 1 FROM memberships m
        WHERE m.organization_id = notes.organization_id
          AND m.user_id = current_setting('app.user_id', true)));
    CREATE POLICY listed_notes ON notes FOR SELECT TO app
      USING (organization_id IN (SELECT m.organization_id FROM memberships m
        WHERE m.user_id = current_setting('app.user_id', true)));
    CREATE POLICY outsider_notes ON notes FOR SELECT TO app
      USING (NOT EXISTS (SELECT 1 FROM memberships m
        WHERE m.organization_id = notes.organization_id
          AND m.user_id = current_setting('app.user_id', true)));
    CREATE POLICY first_notes ON notes FOR SELECT TO app
      USING (organization_id IN (SELECT m.organization_id FROM memberships m
        WHERE m.user_id = current_setting('app.user_id', true) LIMIT 1));
    CREATE POLICY single_notes ON notes FOR SELECT TO app
      USING (organization_id = (SELECT m.organization_id FROM memberships m
        WHERE m.user_id = current_setting('app.user_id', true)));
    CREATE POLICY unjoined_notes ON notes FOR SELECT TO app
      USING (EXISTS (SELECT 1 FROM organizations o LEFT JOIN memberships m
        ON m.organization_id = o.id
          AND m.user_id = current_setting('app.user_id', true)
        WHERE o.id = notes.organization_id AND m.user_id IS NULL));
    CREATE FUNCTION member_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE EXISTS (SELECT 1 FROM public.memberships membership
          WHERE membership.organization_id = note.organization_id
            AND membership.user_id = current_setting('app.user_id', true)) $$;
    CREATE FUNCTION listed_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE note.organization_id IN (SELECT membership.organization_id
          FROM public.memberships membership
          WHERE membership.user_id = current_setting('app.user_id', true)) $$;
    CREATE FUNCTION outsider_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE NOT EXISTS (SELECT 1 FROM public.memberships membership
          WHERE membership.organization_id = note.organization_id
            AND membership.user_id = current_setting('app.user_id', true)) $$;
    CREATE FUNCTION first_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE note.organization_id IN (SELECT membership.organization_id
          FROM public.memberships membership
          WHERE membership.user_id = current_setting('app.user_id', true) LIMIT 1) $$;
    CREATE FUNCTION single_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE note.organization_id = (SELECT membership.organization_id
          FROM public.memberships membership
          WHERE membership.user_id = current_setting('app.user_id', true)) $$;
    CREATE FUNCTION unjoined_note_ids() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT note.id FROM public.notes note
        WHERE EXISTS (SELECT 1 FROM public.organizations organization
          LEFT JOIN public.memberships membership
          ON membership.organization_id = organization.id
            AND membership.user_id = current_setting('app.user_id', true)
          WHERE organization.id = note.organization_id AND membership.user_id IS NULL) $$;";

#[test]
fn a_subquery_over_a_protected_table_confines_only_where_finding_more_rows_admits_more() {
    let protected = format!("{MEMBERSHIPS}{MEMBERSHIP_NOTES}");
    let open = protected.replace("ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;", "");
    let deployment = || Deployment::default().with_app_role("app");
    assert_eq!(exposed(deployment(), &open), Vec::<String>::new());
    assert_eq!(
        exposed(deployment(), &protected),
        [
            "outsider_note_ids()",
            "single_note_ids()",
            "unjoined_note_ids()"
        ]
    );
}

/// The functions reported where resources admit the rows `policy` does and
/// `body` reads them, with helpers returning the caller's setting.
fn helper_exposed(policy: &str, body: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
               owner TEXT, owner_id UUID);
             ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON memberships, resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.uid() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.definer_uid() RETURNS TEXT LANGUAGE sql STABLE
               SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.uuid_uid() RETURNS UUID LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
             CREATE FUNCTION authz.path_setting() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('search_path') $$;
             CREATE FUNCTION authz.resolved() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT pg_catalog.to_regclass('resources')::text $$;
             CREATE FUNCTION authz.visible() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT pg_catalog.pg_table_is_visible(16384)::text $$;
             CREATE FUNCTION authz.table_name() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$ SELECT 'resources'::regclass::text $$;
             CREATE DOMAIN public.label AS TEXT;
             CREATE FUNCTION authz.labelled() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true)::label::text $$;
             CREATE FUNCTION authz.volatile_uid() RETURNS TEXT LANGUAGE sql VOLATILE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.varchar_uid() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true)::varchar $$;
             CREATE FUNCTION public.setting_of() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$ SELECT 'admin'::text $$;
             CREATE FUNCTION authz.setting_of() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.indirect() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = authz, pg_catalog, pg_temp AS $$ SELECT setting_of() $$;
             CREATE FUNCTION authz.overloaded() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.overloaded(fallback TEXT DEFAULT NULL) RETURNS TEXT
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$ SELECT 'admin'::text $$;
             CREATE FUNCTION authz.selected_uid() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT (SELECT current_setting('app.user_id', true))::text $$;
             CREATE FUNCTION authz.present_uid() RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT coalesce(current_setting('app.user_id', true), '') $$;
             CREATE POLICY own_memberships ON memberships FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             CREATE POLICY readable ON resources FOR SELECT TO app USING ({policy});
             CREATE FUNCTION authz.probe() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {body} $$;"
        ),
    )
}

#[test]
fn a_helper_reading_alike_stands_for_the_value_it_casts_or_calls_to_its_type() {
    let setting = "current_setting('app.user_id', true)";
    let member = |user: &str, organization: &str| {
        format!(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = {organization}.organization_id AND m.user_id = {user})"
        )
    };
    for (policy, body) in [
        (
            format!("owner = {setting}"),
            "resource.owner = authz.uid()".to_owned(),
        ),
        (
            "owner = authz.uid()".to_owned(),
            format!("resource.owner = {setting}"),
        ),
        (
            format!("owner = {setting}"),
            "resource.owner = authz.definer_uid()".to_owned(),
        ),
        (
            member("authz.uid()", "resources"),
            member("authz.uid()", "resource"),
        ),
        (
            member("(SELECT authz.uid())", "resources"),
            member("(SELECT authz.uid())", "resource"),
        ),
        (
            format!("owner_id = NULLIF({setting}, '')::uuid"),
            "resource.owner_id = authz.uuid_uid()".to_owned(),
        ),
        (
            format!("owner = coalesce({setting}, '')"),
            "resource.owner = authz.present_uid()".to_owned(),
        ),
    ] {
        assert_eq!(
            helper_exposed(&policy, &body),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_helper_whose_value_may_differ_where_it_is_inlined_confines_nothing() {
    let setting = "current_setting('app.user_id', true)";
    for (policy, body) in [
        (
            "owner = current_setting('search_path')".to_owned(),
            "resource.owner = authz.path_setting()",
        ),
        (
            "owner = pg_catalog.to_regclass('resources')::text".to_owned(),
            "resource.owner = authz.resolved()",
        ),
        (
            "owner = pg_catalog.pg_table_is_visible(16384)::text".to_owned(),
            "resource.owner = authz.visible()",
        ),
        (
            "owner = 'resources'::regclass::text".to_owned(),
            "resource.owner = authz.table_name()",
        ),
        (
            format!("owner = {setting}::label::text"),
            "resource.owner = authz.labelled()",
        ),
        (
            format!("owner = {setting}"),
            "resource.owner = authz.volatile_uid()",
        ),
        (
            format!("owner = {setting}::varchar"),
            "resource.owner = authz.varchar_uid()",
        ),
        (
            "owner = setting_of()".to_owned(),
            "resource.owner = authz.indirect()",
        ),
        (
            format!("owner = {setting}"),
            "resource.owner = authz.overloaded()",
        ),
        (
            format!("owner = (SELECT {setting})::text"),
            "resource.owner = authz.selected_uid()",
        ),
    ] {
        assert_eq!(helper_exposed(&policy, body), ["probe()"], "{body}");
    }
}

#[test]
fn a_value_list_confines_when_each_value_meets_a_policy_arm() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE seats (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             ALTER TABLE seats ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON seats TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY own_seats ON seats FOR SELECT TO app
               USING (user_id = (SELECT current_setting('app.user_id', true))
                 OR user_id = (SELECT current_setting('app.acting_id', true)));
             CREATE FUNCTION held_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT seat.organization_id FROM public.seats seat
                 WHERE seat.user_id IN (current_setting('app.acting_id', true),
                   current_setting('app.user_id', true)) $$;
             CREATE FUNCTION named_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT seat.organization_id FROM public.seats seat
                 WHERE seat.user_id IN (current_setting('app.user_id', true), 'root') $$;
             CREATE FUNCTION other_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT seat.organization_id FROM public.seats seat
                 WHERE seat.user_id NOT IN (current_setting('app.acting_id', true),
                   current_setting('app.user_id', true)) $$;",
        ),
        ["named_organizations()", "other_organizations()"]
    );
}

#[test]
fn a_filter_confines_when_each_arm_meets_a_different_permissive_policy() {
    let reported = |filter: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE TABLE posts (id INT PRIMARY KEY, author TEXT, published BOOLEAN NOT NULL);
                 ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON posts TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY own_posts ON posts FOR SELECT TO app
                   USING (author = current_setting('app.user_id', true));
                 CREATE POLICY published_posts ON posts FOR SELECT TO app USING (published);
                 CREATE FUNCTION visible_post_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT post.id FROM public.posts post WHERE {filter} $$;"
            ),
        )
    };
    for filter in [
        "post.author = current_setting('app.user_id', true) OR post.published",
        "post.published OR post.author = current_setting('app.user_id', true)",
        "post.id > 0 AND (post.published OR post.author = current_setting('app.user_id', true))",
    ] {
        assert_eq!(reported(filter), Vec::<String>::new(), "{filter}");
    }
    for filter in [
        "post.author = current_setting('app.user_id', true) OR post.id > 0",
        "post.published OR post.author IS NULL",
    ] {
        assert_eq!(reported(filter), ["visible_post_ids()"], "{filter}");
    }
}

#[test]
fn a_set_declared_within_the_policys_set_confines_a_read() {
    let helper = "
        CREATE FUNCTION admin_organizations() RETURNS SETOF INT
          LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT membership.organization_id FROM public.memberships membership
            WHERE membership.user_id = current_setting('app.user_id', true)
              AND membership.organization_id > 100 $$;
        CREATE FUNCTION administered_resource_ids() RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.organization_id IN (SELECT public.admin_organizations()) $$;";
    let schema = format!("{PROTECTED}{MEMBERSHIPS}{helper}");
    let reported = |deployment: Deployment| -> Vec<String> {
        let mut constrainer: GenericConstrainer<ParserDB> =
            ExposedDefinerOverProtectedTable::default().into();
        constrainer.set_deployment(deployment.with_app_role("app"));
        findings(&constrainer, &schema)
            .into_iter()
            .map(|(_, _, function)| function)
            .collect()
    };
    assert_eq!(
        reported(Deployment::default()),
        ["administered_resource_ids()"]
    );
    assert_eq!(
        reported(
            Deployment::default()
                .with_set_within(
                    "public.admin_organizations()",
                    "public.member_organizations()"
                )
                .expect("both sets parse")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_row_an_exists_or_in_finds_lies_in_the_policy_helpers_set() {
    const OWN: &str = "membership.user_id = current_setting('app.user_id', true)";
    let reported = |filter: &str| {
        exposed_to_app(&format!(
            "CREATE FUNCTION member_resource_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {filter} $$;"
        ))
    };
    for (filter, expected) in [
        (
            format!(
                "resource.organization_id IN (SELECT membership.organization_id
                   FROM public.memberships membership WHERE {OWN})"
            ),
            &[][..],
        ),
        (
            format!(
                "EXISTS (SELECT 1 FROM public.memberships membership
                   WHERE membership.organization_id = resource.organization_id AND {OWN})"
            ),
            &[],
        ),
        (
            format!(
                "resource.organization_id NOT IN (SELECT membership.organization_id
                   FROM public.memberships membership WHERE {OWN})"
            ),
            &["member_resource_ids()"],
        ),
        (
            format!(
                "EXISTS (SELECT 1 FROM public.memberships membership
                   WHERE membership.organization_id > resource.organization_id AND {OWN})"
            ),
            &["member_resource_ids()"],
        ),
        (
            "EXISTS (SELECT 1 FROM public.memberships membership
               WHERE membership.organization_id = resource.organization_id
               AND membership.user_id = current_setting('app.user_id', true) || 'x')"
                .to_owned(),
            &["member_resource_ids()"],
        ),
    ] {
        assert_eq!(reported(&filter), expected, "{filter}");
    }
}

#[test]
fn a_subquery_confines_when_every_row_it_finds_is_one_the_policys_finds() {
    const OWN: &str = "m.user_id = current_setting('app.user_id', true)";
    let reported = |filter: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL,
                   role TEXT NOT NULL);
                 CREATE TABLE guests (user_id TEXT NOT NULL, organization_id INT NOT NULL);
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 CREATE TABLE notes (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON memberships, guests, resources, notes TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY own_memberships ON memberships FOR SELECT TO app
                   USING (user_id = current_setting('app.user_id', true));
                 CREATE POLICY member_resources ON resources FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM memberships m
                     WHERE m.organization_id = resources.organization_id AND {OWN}));
                 CREATE POLICY member_notes ON notes FOR SELECT TO app
                   USING (organization_id IN (SELECT m.organization_id FROM memberships m
                     WHERE {OWN}));
                 CREATE FUNCTION member_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {filter} $$;"
            ),
        )
    };
    let resources = |condition: &str| {
        format!("SELECT resource.id FROM public.resources resource WHERE {condition}")
    };
    let notes =
        |condition: &str| format!("SELECT note.id FROM public.notes note WHERE {condition}");
    for filter in [
        resources(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE current_setting('app.user_id', true) = m.user_id
                 AND resource.organization_id = m.organization_id)",
        ),
        resources(&format!(
            "EXISTS (SELECT m.user_id FROM public.memberships m
               WHERE m.organization_id = resource.organization_id AND {OWN}
                 AND m.role = 'admin' LIMIT 1)"
        )),
        resources(&format!(
            "resource.organization_id IN (SELECT m.organization_id FROM public.memberships m
               WHERE {OWN})"
        )),
        notes(&format!(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = note.organization_id AND {OWN})"
        )),
        resources(&format!(
            "EXISTS (SELECT 1 FROM public.memberships m JOIN public.guests g
               ON g.organization_id = m.organization_id
               WHERE m.organization_id = resource.organization_id AND {OWN})"
        )),
        resources(&format!(
            "EXISTS (SELECT 1 FROM public.memberships m CROSS JOIN public.guests g
               WHERE m.organization_id = resource.organization_id AND {OWN})"
        )),
    ] {
        assert_eq!(reported(&filter), Vec::<String>::new(), "{filter}");
    }
    for filter in [
        resources(&format!(
            "NOT EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = resource.organization_id AND {OWN})"
        )),
        resources(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = resource.organization_id)",
        ),
        resources(
            "EXISTS (SELECT 1 FROM public.guests m
               WHERE m.organization_id = resource.organization_id
                 AND m.user_id = current_setting('app.user_id', true))",
        ),
        resources(&format!(
            "EXISTS (SELECT count(*) FROM public.memberships m
               WHERE m.organization_id = resource.organization_id AND {OWN})"
        )),
        resources(&format!(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = resource.id AND {OWN})"
        )),
        notes(&format!(
            "EXISTS (SELECT 1 FROM public.guests g LEFT JOIN public.memberships m
               ON m.organization_id = g.organization_id AND {OWN}
               WHERE g.organization_id = note.organization_id)"
        )),
    ] {
        assert_eq!(reported(&filter), ["member_ids()"], "{filter}");
    }
}

/// The condition holding a membership to the caller.
const OWN_MEMBERSHIP: &str = "m.user_id = current_setting('app.user_id', true)";

/// A `WITH` item of the caller's memberships.
const MINE: &str = "WITH mine AS (SELECT m.organization_id, m.user_id FROM public.memberships m
    WHERE m.user_id = current_setting('app.user_id', true))";

/// A `WITH` item of every membership.
const ALL: &str = "WITH mine AS (SELECT m.organization_id, m.user_id FROM public.memberships m)";

/// A `WITH` item named as the memberships table that reads guests.
const FAKE: &str = "WITH memberships AS (SELECT organization_id, user_id FROM guests)";

/// The functions reported where `body` reads resources and notes, whose
/// policies admit the rows of organizations the caller is a member of,
/// under `path`.
fn joined_exposed(path: &str, body: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE guests (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
             CREATE TABLE notes (id INT PRIMARY KEY, organization_id INT NOT NULL);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON memberships, guests, resources, notes TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY member_resources ON resources FOR SELECT TO app
               USING (EXISTS (SELECT 1 FROM memberships m
                 WHERE m.organization_id = resources.organization_id AND {OWN_MEMBERSHIP}));
             CREATE POLICY member_notes ON notes FOR SELECT TO app
               USING (organization_id IN (SELECT m.organization_id FROM memberships m
                 WHERE {OWN_MEMBERSHIP}));
             CREATE FUNCTION member_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {path} AS $$
                 {body} $$;"
        ),
    )
}

/// A read of `table` under the alias `item` joined by `operator` to the
/// memberships `m` of its organization, `on` ending the `ON` condition.
fn joined_memberships(operator: &str, table: &str, on: &str) -> String {
    format!(
        "SELECT item.id FROM public.{table} item {operator} public.memberships m
           ON m.organization_id = item.organization_id{on}"
    )
}

#[test]
fn a_row_joined_to_the_policys_rows_confines_as_its_subquery_does() {
    let safe = "pg_catalog, pg_temp";
    for (path, body) in [
        (
            safe,
            format!(
                "{} WHERE {OWN_MEMBERSHIP}",
                joined_memberships("JOIN", "resources", "")
            ),
        ),
        (
            safe,
            format!(
                "SELECT item.id FROM public.memberships m, public.resources item
                 WHERE item.organization_id = m.organization_id AND {OWN_MEMBERSHIP}"
            ),
        ),
        (
            safe,
            joined_memberships("INNER JOIN", "notes", &format!(" AND {OWN_MEMBERSHIP}")),
        ),
        (
            safe,
            format!(
                "SELECT item.id FROM public.guests g RIGHT JOIN public.resources item
                   ON g.organization_id = item.organization_id
                 JOIN public.memberships m ON m.organization_id = item.organization_id
                 WHERE {OWN_MEMBERSHIP}"
            ),
        ),
        (
            safe,
            format!(
                "{MINE} SELECT item.id FROM public.resources item
                 JOIN mine ON mine.organization_id = item.organization_id"
            ),
        ),
        (
            safe,
            format!(
                "{MINE} SELECT item.id FROM public.resources item
                 WHERE item.organization_id IN (SELECT mine.organization_id FROM mine)"
            ),
        ),
        (
            safe,
            format!(
                "{MINE} SELECT item.id FROM public.resources item
                 WHERE EXISTS (SELECT 1 FROM mine
                   WHERE mine.organization_id = item.organization_id)"
            ),
        ),
        (
            safe,
            format!(
                "SELECT item.id FROM public.resources item
                 JOIN (SELECT m.organization_id FROM public.memberships m
                   WHERE {OWN_MEMBERSHIP}) mine
                 ON mine.organization_id = item.organization_id"
            ),
        ),
        (
            "public, pg_temp",
            format!(
                "SELECT item.id FROM resources item
                 JOIN memberships m ON m.organization_id = item.organization_id
                 WHERE {OWN_MEMBERSHIP}"
            ),
        ),
    ] {
        assert_eq!(joined_exposed(path, &body), Vec::<String>::new(), "{body}");
    }
}

#[test]
fn a_row_joined_where_it_may_lack_the_policys_rows_is_reported() {
    let safe = "pg_catalog, pg_temp";
    for (path, body) in [
        (
            safe,
            joined_memberships("LEFT JOIN", "resources", &format!(" AND {OWN_MEMBERSHIP}")),
        ),
        (
            safe,
            format!(
                "{} WHERE {OWN_MEMBERSHIP}",
                joined_memberships("FULL JOIN", "resources", "")
            ),
        ),
        (safe, joined_memberships("JOIN", "resources", "")),
        (
            safe,
            format!(
                "SELECT item.id FROM public.resources item
                 JOIN public.memberships m ON m.organization_id = item.id
                 WHERE {OWN_MEMBERSHIP}"
            ),
        ),
        (
            safe,
            format!(
                "SELECT item.id FROM public.resources item JOIN public.guests m
                   ON m.organization_id = item.organization_id
                 WHERE {OWN_MEMBERSHIP}"
            ),
        ),
        (
            safe,
            format!(
                "{MINE} SELECT item.id FROM public.resources item
                 LEFT JOIN mine ON mine.organization_id = item.organization_id"
            ),
        ),
        (
            safe,
            format!(
                "{ALL} SELECT item.id FROM public.resources item
                 JOIN mine ON mine.organization_id = item.organization_id"
            ),
        ),
        (
            safe,
            format!(
                "{ALL} SELECT item.id FROM public.resources item
                 JOIN mine joined ON joined.organization_id = item.organization_id
                 WHERE EXISTS (SELECT 1 FROM mine other
                   WHERE other.user_id = current_setting('app.user_id', true))"
            ),
        ),
        (
            safe,
            format!(
                "{MINE} SELECT item.id FROM public.resources item
                 WHERE EXISTS ({ALL} SELECT 1 FROM mine
                   WHERE mine.organization_id = item.organization_id)"
            ),
        ),
        (
            "public, pg_temp",
            format!(
                "SELECT item.id FROM resources item WHERE EXISTS ({FAKE}
                   SELECT 1 FROM memberships m
                   WHERE m.organization_id = item.organization_id AND {OWN_MEMBERSHIP})"
            ),
        ),
        (
            "public, pg_temp",
            format!(
                "SELECT item.id FROM resources item
                 JOIN ({FAKE} SELECT m.organization_id FROM memberships m
                   WHERE {OWN_MEMBERSHIP}) own
                 ON own.organization_id = item.organization_id"
            ),
        ),
    ] {
        assert_eq!(joined_exposed(path, &body), ["member_ids()"], "{body}");
    }
}

#[test]
fn a_policy_subquery_reading_a_table_twice_is_met_by_one_read_of_it() {
    let reading = |name: &str, filter: &str| {
        format!(
            "CREATE FUNCTION {name}() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {filter} $$;"
        )
    };
    let seated = reading(
        "seated_ids",
        "EXISTS (SELECT 1 FROM public.seats seat
           WHERE seat.organization_id = resource.organization_id
             AND seat.user_id = current_setting('app.user_id', true))",
    );
    let paired = reading(
        "paired_ids",
        "EXISTS (SELECT 1 FROM public.seats other, public.seats seat
           WHERE seat.organization_id = resource.organization_id
             AND seat.user_id = current_setting('app.user_id', true))",
    );
    let unseated = reading(
        "unseated_ids",
        "EXISTS (SELECT 1 FROM public.seats seat
           WHERE seat.organization_id = resource.organization_id)",
    );
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE TABLE seats (user_id TEXT NOT NULL, organization_id INT NOT NULL);
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON seats, resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY seated_resources ON resources FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM seats held, seats any_seat
                     WHERE held.organization_id = resources.organization_id
                       AND held.user_id = current_setting('app.user_id', true)
                       AND any_seat.user_id = current_setting('app.user_id', true)));
                 {seated}{paired}{unseated}"
            ),
        ),
        ["unseated_ids()"]
    );
}

#[test]
fn a_subquery_nested_in_a_policy_subquery_is_met_by_one_finding_fewer_rows() {
    let reported = |nested: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE TABLE seats (user_id TEXT NOT NULL, organization_id INT NOT NULL);
                 CREATE TABLE organizations (id INT PRIMARY KEY, active BOOLEAN NOT NULL);
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON seats, organizations, resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY active_seated_resources ON resources FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM seats s
                     WHERE s.organization_id = resources.organization_id
                       AND s.user_id = current_setting('app.user_id', true)
                       AND EXISTS (SELECT 1 FROM organizations o
                         WHERE o.id = s.organization_id AND o.active)));
                 CREATE FUNCTION active_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE EXISTS (SELECT 1 FROM public.seats seat
                       WHERE seat.user_id = current_setting('app.user_id', true)
                         AND seat.organization_id = resource.organization_id
                         AND {nested}) $$;"
            ),
        )
    };
    assert_eq!(
        reported(
            "seat.organization_id IN (SELECT organization.id FROM public.organizations organization
               WHERE organization.active)"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        reported(
            "EXISTS (SELECT 1 FROM public.organizations organization
               WHERE organization.id = seat.organization_id)"
        ),
        ["active_ids()"]
    );
}

#[test]
fn a_join_or_with_item_finding_the_policys_rows_confines_like_its_subquery() {
    const OWN: &str = "m.user_id = current_setting('app.user_id', true)";
    let reported = |body: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE TABLE memberships (user_id TEXT NOT NULL, organization_id INT NOT NULL);
                 CREATE TABLE guests (user_id TEXT NOT NULL, organization_id INT NOT NULL);
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON memberships, guests, resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY own_memberships ON memberships FOR SELECT TO app
                   USING (user_id = current_setting('app.user_id', true));
                 CREATE POLICY member_resources ON resources FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM memberships m
                     WHERE m.organization_id = resources.organization_id AND {OWN}));
                 CREATE FUNCTION member_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {body} $$;"
            ),
        )
    };
    for body in [
        format!(
            "SELECT resource.id FROM public.resources resource
               JOIN public.memberships m ON m.organization_id = resource.organization_id
             WHERE {OWN}"
        ),
        format!(
            "SELECT resource.id FROM public.memberships m, public.resources resource
             WHERE m.organization_id = resource.organization_id AND {OWN}"
        ),
        format!(
            "WITH mine AS (SELECT m.organization_id FROM public.memberships m WHERE {OWN})
             SELECT resource.id FROM public.resources resource
             WHERE resource.organization_id IN (SELECT mine.organization_id FROM mine)"
        ),
    ] {
        assert_eq!(reported(&body), Vec::<String>::new(), "{body}");
    }
    for body in [
        format!(
            "SELECT resource.id FROM public.resources resource
               LEFT JOIN public.memberships m
               ON m.organization_id = resource.organization_id AND {OWN}"
        ),
        format!(
            "SELECT resource.id FROM public.resources resource
               JOIN public.guests m ON m.organization_id = resource.organization_id
             WHERE {OWN}"
        ),
        format!(
            "WITH mine AS (SELECT m.organization_id FROM public.guests m WHERE {OWN})
             SELECT resource.id FROM public.resources resource
             WHERE resource.organization_id IN (SELECT mine.organization_id FROM mine)"
        ),
    ] {
        assert_eq!(reported(&body), ["member_ids()"], "{body}");
    }
}

#[test]
fn a_definer_returning_rows_a_restrictive_policy_hides_is_reported_until_it_repeats_it() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE blocks (user_id TEXT NOT NULL, organization_id INT NOT NULL);
             ALTER TABLE blocks ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON blocks TO app;
             CREATE FUNCTION blocking_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT block.organization_id FROM public.blocks block
                 WHERE block.user_id = current_setting('app.user_id', true) $$;
             CREATE POLICY unblocked_memberships ON memberships AS RESTRICTIVE FOR ALL TO app
               USING (NOT (organization_id = ANY (ARRAY(SELECT public.blocking_organizations()))));
             CREATE FUNCTION unblocked_member_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT membership.organization_id FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true)
                   AND NOT (membership.organization_id = ANY (ARRAY(SELECT public.blocking_organizations()))) $$;",
        ),
        ["blocking_organizations()", "member_organizations()"]
    );
}

#[test]
fn a_called_function_counts_unless_each_caller_may_execute_it_directly() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE grants (user_id TEXT NOT NULL, resource_id INT NOT NULL);
             ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
             CREATE FUNCTION granted_resource_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION granted_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT public.granted_resource_ids()) $$;
             CREATE FUNCTION resource_total() RETURNS BIGINT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT count(*) FROM public.resources $$;
             REVOKE EXECUTE ON FUNCTION resource_total() FROM app;
             CREATE FUNCTION open_resource_total() RETURNS BIGINT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT count(*) FROM public.resources $$;
             CREATE FUNCTION resources_with_total() RETURNS TABLE (id INT, total BIGINT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id, public.resource_total() FROM public.resources resource
                 WHERE resource.organization_id IN (SELECT public.member_organizations()) $$;
             CREATE FUNCTION resources_with_open_total() RETURNS TABLE (id INT, total BIGINT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id, public.open_resource_total() FROM public.resources resource
                 WHERE resource.organization_id IN (SELECT public.member_organizations()) $$;",
        ),
        [
            "granted_resource_ids()",
            "granted_resources()",
            "open_resource_total()",
            "resources_with_total()"
        ]
    );
}

#[test]
fn a_filter_term_reading_otherwise_as_the_owner_confines_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE organization_roles (role_name TEXT, organization_id INT);
             CREATE FUNCTION role_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT granted.organization_id FROM public.organization_roles granted
                 WHERE granted.role_name = current_user $$;
             CREATE TABLE notes (id INT, author TEXT, organization_id INT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY own_notes ON notes FOR SELECT TO app USING (author = current_user);
             CREATE POLICY organization_notes ON notes FOR SELECT TO app
               USING (organization_id IN (SELECT public.role_organizations()));
             CREATE FUNCTION own_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.author = current_user $$;
             CREATE FUNCTION organization_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.organization_id IN (SELECT public.role_organizations()) $$;",
        ),
        ["organization_note_ids()", "own_note_ids()"]
    );
}

#[test]
fn a_filter_term_reading_the_role_or_path_as_the_owner_confines_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE notes (id INT, author TEXT, schema_name TEXT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY own_notes ON notes FOR SELECT TO app USING (author = user);
             CREATE POLICY schema_notes ON notes FOR SELECT TO app
               USING (schema_name = current_schema());
             CREATE FUNCTION own_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.author = user $$;
             CREATE FUNCTION schema_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.schema_name = current_schema() $$;",
        ),
        ["own_note_ids()", "schema_note_ids()"]
    );
}

#[test]
fn a_filter_term_calling_a_volatile_builtin_confines_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE notes (id INT, author TEXT, weight DOUBLE PRECISION, seen TIMESTAMPTZ);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY sampled_notes ON notes FOR SELECT TO app USING (weight > random());
             CREATE POLICY current_notes ON notes FOR SELECT TO app USING (seen > now());
             CREATE FUNCTION sampled_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.weight > random() $$;
             CREATE FUNCTION current_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.seen > now() $$;",
        ),
        ["sampled_note_ids()"]
    );
}

#[test]
fn a_table_alias_renaming_its_columns_confines_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE notes (author TEXT, reviewer TEXT, id INT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY own_notes ON notes FOR SELECT TO app
               USING (author = current_setting('app.user_id', true));
             CREATE FUNCTION reviewed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes AS note(reviewer, author)
                 WHERE note.author = current_setting('app.user_id', true) $$;",
        ),
        ["reviewed_note_ids()"]
    );
}

#[test]
fn a_condition_comparing_two_columns_confines_as_written() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE notes (author TEXT, reviewer TEXT, id INT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY self_reviewed ON notes FOR SELECT TO app USING (reviewer = author);
             CREATE FUNCTION self_reviewed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.reviewer = note.author $$;
             CREATE FUNCTION reviewed_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note WHERE note.reviewer IS NOT NULL $$;",
        ),
        ["reviewed_note_ids()"]
    );
}

#[test]
fn a_read_through_a_view_a_lock_a_parenthesized_join_a_write_or_table_is_reported() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "CREATE VIEW resource_view AS SELECT * FROM resources;
             CREATE FUNCTION through_view() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {confined}
                 UNION SELECT seen.id FROM public.resource_view seen $$;
             CREATE FUNCTION locked() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {confined} FOR SHARE $$;
             CREATE FUNCTION parenthesized() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id
                 FROM (public.resources resource JOIN public.memberships membership
                   ON membership.organization_id = resource.organization_id)
                 WHERE {confined} AND membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION whole_table() RETURNS SETOF resources
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 TABLE public.resources $$;
             CREATE FUNCTION leaving() RETURNS SETOF INT
               LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH gone AS (DELETE FROM public.memberships membership
                   WHERE membership.user_id = current_setting('app.user_id', true)
                   RETURNING membership.organization_id)
                 SELECT gone.organization_id FROM gone $$;"
        )),
        [
            "leaving()",
            "locked()",
            "parenthesized()",
            "through_view()",
            "whole_table()"
        ]
    );
}

/// What [`exposed_to_app`] finds in a schema the role `schema_owner` creates.
fn exposed_to_app_when_owned(sql: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!("CREATE ROLE schema_owner; SET ROLE schema_owner; {MEMBERSHIPS}{sql}"),
    )
}

/// Notes whose policy reads the rows of the view `member_resources`, which
/// `view` declares, with `note_ids` returning those the same filter admits
/// and `direct` the rows of the view.
fn through_member_resources(view: &str) -> String {
    format!(
        "CREATE TABLE notes (id INT, resource_id INT);
         ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON notes TO app;
         {view}
         CREATE POLICY through_view ON notes FOR SELECT TO app
           USING (EXISTS (SELECT 1 FROM public.member_resources reached WHERE reached.id = notes.resource_id));
         CREATE FUNCTION note_ids() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT note.id FROM public.notes note
             WHERE EXISTS (SELECT 1 FROM public.member_resources reached WHERE reached.id = note.resource_id) $$;
         CREATE FUNCTION direct() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT reached.id FROM public.member_resources reached $$;"
    )
}

/// `member_resources` over `query`, selected by `app`.
fn granted_view(query: &str) -> String {
    format!(
        "CREATE VIEW member_resources WITH (security_barrier = true) AS {query};
         GRANT SELECT ON member_resources TO app;"
    )
}

#[test]
fn a_definer_reading_the_owner_rights_view_the_policy_reads_is_not_reported() {
    for view in [
        granted_view(MEMBER_RESOURCES),
        // The caller may select each column, if not the view.
        format!(
            "CREATE VIEW member_resources AS {MEMBER_RESOURCES};
             GRANT SELECT (id) ON member_resources TO app;"
        ),
        // A view inside another is read as the owner of the outer one.
        format!(
            "CREATE VIEW invoked WITH (security_invoker = true) AS {MEMBER_RESOURCES};
             CREATE VIEW owned AS SELECT invoked.id FROM public.invoked;
             {}",
            granted_view("SELECT owned.id FROM public.owned")
        ),
        // The owner bypasses the policy reading the caller.
        format!(
            "CREATE TABLE logins (login TEXT, resource_id INT);
             ALTER TABLE logins ENABLE ROW LEVEL SECURITY;
             CREATE POLICY own ON logins USING (login = current_user);
             {}",
            granted_view("SELECT login.resource_id AS id FROM public.logins login")
        ),
        // So does one holding `BYPASSRLS` on a table it does not own.
        format!(
            "CREATE ROLE reader NOLOGIN BYPASSRLS;
             CREATE TABLE logins (login TEXT, resource_id INT);
             ALTER TABLE logins ENABLE ROW LEVEL SECURITY;
             CREATE POLICY own ON logins USING (login = current_user);
             GRANT SELECT ON logins TO reader;
             {} ALTER VIEW member_resources OWNER TO reader;",
            granted_view("SELECT login.resource_id AS id FROM public.logins login")
        ),
        // The owner reads what the alike policies show it.
        format!(
            "CREATE ROLE viewer; GRANT SELECT ON resources TO viewer;
             CREATE POLICY viewed ON resources FOR SELECT TO viewer USING (id > 0);
             {} ALTER VIEW member_resources OWNER TO viewer;",
            granted_view("SELECT resource.id FROM public.resources resource")
        ),
    ] {
        assert_eq!(
            exposed_to_app_when_owned(&through_member_resources(&view)),
            [""; 0],
            "{view}"
        );
    }
}

#[test]
fn a_definer_reading_a_view_that_may_read_otherwise_for_the_caller_is_reported() {
    for view in [
        format!("CREATE VIEW member_resources AS {MEMBER_RESOURCES};"),
        format!(
            "CREATE VIEW member_resources WITH (security_invoker = true) AS {MEMBER_RESOURCES};
             GRANT SELECT ON member_resources TO app;"
        ),
        "CREATE VIEW member_resources AS SELECT resource.id, resource.organization_id
               FROM public.resources resource;
             GRANT SELECT (id) ON member_resources TO app;"
            .to_owned(),
        granted_view(
            "SELECT resource.id FROM public.resources resource WHERE current_user = 'app'",
        ),
        granted_view(
            "SELECT resource.id FROM public.resources resource WHERE current_schema() = 'public'",
        ),
        format!(
            "CREATE VIEW named AS SELECT resource.id FROM public.resources resource
               WHERE current_user = 'app';
             {}",
            granted_view("SELECT named.id FROM public.named")
        ),
        // The caller may not execute what the view calls.
        format!(
            "{} REVOKE EXECUTE ON FUNCTION member_organizations() FROM app;
             DROP POLICY member_resources ON resources;",
            granted_view(MEMBER_RESOURCES)
        ),
        // Nor what a function the view calls calls in turn.
        format!(
            "CREATE FUNCTION hidden() RETURNS INT LANGUAGE sql STABLE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'SELECT 1';
             REVOKE EXECUTE ON FUNCTION hidden() FROM app;
             CREATE FUNCTION wrapping() RETURNS INT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS 'SELECT public.hidden()';
             {}",
            granted_view(
                "SELECT resource.id FROM public.resources resource WHERE id = public.wrapping()"
            )
        ),
        // What a recursive function yields is not told.
        format!(
            "CREATE FUNCTION countdown(steps INT) RETURNS INT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS 'SELECT 0';
             CREATE OR REPLACE FUNCTION countdown(steps INT) RETURNS INT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS
               'SELECT CASE WHEN steps > 0 THEN public.countdown(steps - 1) ELSE 0 END';
             {}",
            granted_view(
                "SELECT resource.id FROM public.resources resource WHERE id = public.countdown(1)"
            )
        ),
        // The policy the view's owner is held to reads its own table.
        format!(
            "CREATE ROLE viewer; GRANT SELECT ON resources TO viewer;
             CREATE POLICY viewed ON resources FOR SELECT TO viewer USING (EXISTS (
               SELECT 1 FROM public.resources other WHERE other.id = resources.organization_id));
             {} ALTER VIEW member_resources OWNER TO viewer;",
            granted_view("SELECT resource.id FROM public.resources resource")
        ),
        // The policy the view's owner is held to reads the caller.
        format!(
            "CREATE ROLE viewer; GRANT SELECT ON resources TO viewer;
             CREATE POLICY viewed ON resources FOR SELECT TO viewer USING (current_user = 'app');
             {} ALTER VIEW member_resources OWNER TO viewer;",
            granted_view("SELECT resource.id FROM public.resources resource")
        ),
    ] {
        assert_eq!(
            exposed_to_app_when_owned(&through_member_resources(&view)),
            ["direct()", "note_ids()"],
            "{view}"
        );
    }
}

#[test]
fn a_definer_filtering_by_a_view_over_no_protected_table_is_reported() {
    for view in [
        format!(
            "CREATE MATERIALIZED VIEW member_resources AS {MEMBER_RESOURCES};
             GRANT SELECT ON member_resources TO app;"
        ),
        format!(
            "CREATE MATERIALIZED VIEW stored AS {MEMBER_RESOURCES}; {}",
            granted_view("SELECT stored.id FROM public.stored")
        ),
        // The caller may select one of columns the schema does not tell.
        "CREATE VIEW member_resources AS
           SELECT * FROM json_populate_recordset(NULL::public.resources, '[]');
         GRANT SELECT (id) ON member_resources TO app;"
            .to_owned(),
    ] {
        assert_eq!(
            exposed_to_app_when_owned(&through_member_resources(&view)),
            ["note_ids()"],
            "{view}"
        );
    }
}

#[test]
fn a_definer_reading_a_view_whose_owner_the_schema_does_not_name_is_reported() {
    assert_eq!(
        exposed_to_app(&through_member_resources(&granted_view(MEMBER_RESOURCES))),
        ["direct()", "note_ids()"]
    );
}

#[test]
fn a_definer_reading_a_view_otherwise_than_the_policy_is_reported() {
    let definer = |name: &str, query: &str| {
        format!(
            "CREATE FUNCTION {name}() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS $$ {query} $$;"
        )
    };
    let view = format!(
        "{} CREATE VIEW all_resources AS
              SELECT resource.id, resource.organization_id AS home FROM public.resources resource;
            CREATE VIEW swapped (id, home) AS
              SELECT resource.organization_id, resource.id FROM public.resources resource;
            GRANT SELECT ON all_resources, swapped TO app;",
        granted_view(MEMBER_RESOURCES)
    );
    assert_eq!(
        exposed_to_app_when_owned(
            &[
                through_member_resources(&view),
                definer(
                    "joined",
                    "SELECT note.id FROM public.notes note
                     JOIN public.member_resources reached ON reached.id = note.resource_id"
                ),
                definer(
                    "through_another",
                    "SELECT note.id FROM public.notes note WHERE EXISTS (
                       SELECT 1 FROM public.all_resources reached WHERE reached.id = note.resource_id)"
                ),
                definer(
                    "through_another_column",
                    "SELECT note.id FROM public.notes note
                     JOIN public.swapped reached ON reached.home = note.resource_id"
                ),
                definer(
                    "locking",
                    "SELECT reached.id FROM public.member_resources reached FOR UPDATE"
                ),
                // Which of the ids the view shows lie in an organization.
                "CREATE FUNCTION first_organization() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE resource.organization_id = 1 $$;
                 REVOKE EXECUTE ON FUNCTION first_organization() FROM app;"
                    .to_owned(),
                definer(
                    "telling",
                    "SELECT reached.id FROM public.all_resources reached
                     WHERE reached.id IN (SELECT public.first_organization())"
                ),
                "CREATE FUNCTION removing() RETURNS VOID LANGUAGE sql VOLATILE SECURITY DEFINER
                   SET search_path = pg_catalog, pg_temp AS $$
                     DELETE FROM public.all_resources reached WHERE reached.id = 1 $$;"
                    .to_owned(),
            ]
            .concat()
        ),
        [
            "locking()",
            "removing()",
            "telling()",
            "through_another()",
            "through_another_column()"
        ]
    );
}

#[test]
fn a_policy_reading_a_view_the_caller_may_not_evaluate_admits_no_row() {
    let arms = |view: &str| {
        exposed_to_app_when_owned(&format!(
            "CREATE TABLE notes (id INT, author TEXT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE VIEW shared AS SELECT resource.id FROM public.resources resource
               WHERE resource.organization_id IN (SELECT public.member_organizations());
             {view}
             CREATE POLICY own_or_shared ON notes FOR SELECT TO app
               USING (author = current_setting('app.user_id', true)
                 OR EXISTS (SELECT 1 FROM public.shared WHERE shared.id = notes.id));
             CREATE FUNCTION own_notes() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.author = current_setting('app.user_id', true) $$;"
        ))
    };
    assert_eq!(arms("GRANT SELECT ON shared TO app;"), [""; 0]);
    assert_eq!(arms(""), ["own_notes()"]);
    assert_eq!(
        arms(
            "GRANT SELECT ON shared TO app;
              REVOKE EXECUTE ON FUNCTION member_organizations() FROM app;"
        ),
        ["own_notes()"]
    );
}

#[test]
fn rows_from_values_a_with_item_or_an_open_parenthesized_join_confine_nothing_away() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "CREATE TABLE tags (id INT);
             CREATE FUNCTION with_values() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {confined}
                 UNION VALUES (0) $$;
             CREATE FUNCTION through_with_item() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH mine AS (SELECT resource.id FROM public.resources resource WHERE {confined})
                 SELECT mine.id FROM mine $$;
             CREATE FUNCTION beside_open_join() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource,
                   (public.tags tag JOIN public.tags other ON other.id = tag.id)
                 WHERE {confined} AND tag.id = resource.id $$;"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_called_invoker_is_proved_once_and_a_cycle_or_opaque_body_proves_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE FUNCTION own_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT membership.organization_id FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION own_first() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.own_organizations() $$;
             CREATE FUNCTION own_second() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.own_organizations() $$;
             CREATE FUNCTION both_owned() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.own_first() UNION SELECT public.own_second()
                 UNION SELECT membership.organization_id FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION ping() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.pong() $$;
             CREATE FUNCTION pong() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.ping() UNION SELECT resource.id FROM public.resources resource $$;
             CREATE FUNCTION cyclic() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.ping() UNION SELECT membership.organization_id
                 FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION native_ids() RETURNS SETOF INT
               LANGUAGE c STABLE AS 'native', 'native_ids';
             CREATE FUNCTION beside_native() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT public.native_ids() UNION SELECT membership.organization_id
                 FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;",
        ),
        ["beside_native()", "cyclic()"]
    );
}

#[test]
fn an_exempt_caller_needs_no_filter_and_an_unsettled_policy_role_proves_nothing() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE drafts (id INT);
             ALTER TABLE drafts ENABLE ROW LEVEL SECURITY;
             ALTER TABLE drafts OWNER TO app;
             CREATE FUNCTION draft_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT draft.id FROM public.drafts draft $$;
             CREATE TABLE notes (id INT, author TEXT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY own_notes ON notes FOR SELECT TO CURRENT_USER
               USING (author = current_setting('app.user_id', true));
             CREATE FUNCTION own_note_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.author = current_setting('app.user_id', true) $$;",
        ),
        ["own_note_ids()"]
    );
}

#[test]
fn a_filter_term_reading_a_relation_counts_when_every_caller_reads_it_alike() {
    assert_eq!(
        exposed_to_app(
            "CREATE TABLE flags (id INT);
             CREATE TABLE granted_flags (id INT);
             GRANT SELECT ON granted_flags TO app;
             CREATE FUNCTION open_flags() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT 1 $$;
             CREATE FUNCTION caller_flags() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT 1 WHERE current_user = 'app' $$;
             CREATE TABLE notes (id INT, kind TEXT);
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notes TO app;
             CREATE POLICY flagged ON notes FOR SELECT TO app
               USING (kind = 'flag' AND EXISTS (SELECT 1 FROM public.open_flags()));
             CREATE POLICY caller_flagged ON notes FOR SELECT TO app
               USING (kind = 'caller' AND EXISTS (SELECT 1 FROM public.caller_flags()));
             CREATE TABLE flag_notes (id INT, kind TEXT);
             ALTER TABLE flag_notes ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON flag_notes TO app;
             CREATE POLICY table_flagged ON flag_notes FOR SELECT TO app
               USING (kind = 'table' AND EXISTS (SELECT 1 FROM public.flags));
             CREATE POLICY granted_flagged ON notes FOR SELECT TO app
               USING (kind = 'granted' AND EXISTS (SELECT 1 FROM public.granted_flags));
             CREATE POLICY shadowed_flagged ON notes FOR SELECT TO app
               USING (kind = 'shadowed' AND EXISTS (SELECT 1 FROM granted_flags));
             CREATE FUNCTION flagged_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.kind = 'flag' AND EXISTS (SELECT 1 FROM public.open_flags()) $$;
             CREATE FUNCTION caller_flagged_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.kind = 'caller' AND EXISTS (SELECT 1 FROM public.caller_flags()) $$;
             CREATE FUNCTION table_flagged_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.flag_notes note
                 WHERE note.kind = 'table' AND EXISTS (SELECT 1 FROM public.flags) $$;
             CREATE FUNCTION granted_flagged_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.notes note
                 WHERE note.kind = 'granted' AND EXISTS (SELECT 1 FROM public.granted_flags) $$;
             CREATE FUNCTION shadowed_flagged_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_catalog, pg_temp AS $$
                 WITH granted_flags AS (SELECT 1 AS id)
                 SELECT note.id FROM public.notes note
                 WHERE note.kind = 'shadowed' AND EXISTS (SELECT 1 FROM granted_flags) $$;",
        ),
        [
            "caller_flagged_ids()",
            "shadowed_flagged_ids()",
            "table_flagged_ids()"
        ]
    );
}

#[test]
fn a_quoted_column_confines_by_its_exact_name() {
    assert_eq!(
        exposed_to_app(
            r#"CREATE TABLE posts (id INT, "userId" TEXT);
               CREATE TABLE entries (id INT, owner TEXT, "Owner" TEXT);
               ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
               ALTER TABLE entries ENABLE ROW LEVEL SECURITY;
               GRANT SELECT ON posts, entries TO app;
               CREATE POLICY own_posts ON posts FOR SELECT TO app
                 USING ("userId" = current_setting('app.user_id', true));
               CREATE POLICY own_entries ON entries FOR SELECT TO app
                 USING (owner = current_setting('app.user_id', true));
               CREATE FUNCTION own_post_ids() RETURNS SETOF INT
                 LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                   SELECT post.id FROM public.posts post
                   WHERE post."userId" = current_setting('app.user_id', true) $$;
               CREATE FUNCTION capitalized_owner_entry_ids() RETURNS SETOF INT
                 LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                   SELECT entry.id FROM public.entries entry
                   WHERE entry."Owner" = current_setting('app.user_id', true) $$;"#,
        ),
        ["capitalized_owner_entry_ids()"]
    );
}

#[test]
fn a_definer_setting_a_parameter_besides_its_path_is_reported() {
    assert_eq!(
        exposed_to_app(
            "CREATE FUNCTION administrator_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp SET app.user_id = 'administrator' AS $$
                 SELECT membership.organization_id FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;",
        ),
        ["administrator_organizations()"]
    );
}

#[test]
fn an_outer_join_condition_confines_only_the_side_it_extends_with_nulls() {
    assert_eq!(
        exposed_to_app(
            "CREATE FUNCTION left_extended() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.memberships membership
                 LEFT JOIN public.resources resource
                   ON resource.organization_id IN (SELECT public.member_organizations())
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION left_preserved() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 LEFT JOIN public.memberships membership
                   ON resource.organization_id IN (SELECT public.member_organizations())
                   AND membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION right_extended() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 RIGHT JOIN public.memberships membership
                   ON resource.organization_id IN (SELECT public.member_organizations())
                 WHERE membership.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION right_preserved() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.memberships membership
                 RIGHT JOIN public.resources resource
                   ON resource.organization_id IN (SELECT public.member_organizations())
                   AND membership.user_id = current_setting('app.user_id', true) $$;",
        ),
        ["left_preserved()", "right_preserved()"]
    );
}

#[test]
fn a_definer_projecting_a_column_its_callers_cannot_select_is_reported() {
    assert_eq!(
        exposed_to_app(
            "REVOKE SELECT ON resources FROM app;
             GRANT SELECT (id) ON resources TO app;
             CREATE FUNCTION member_resource_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.organization_id FROM public.resources resource
                 WHERE resource.organization_id IN (SELECT public.member_organizations()) $$;",
        ),
        ["member_resource_organizations()"]
    );
}

const PROJECTS: &str = "
    CREATE TABLE projects (id INT, organization_id INT);
    CREATE TABLE ledgers (id INT, organization_id NUMERIC);
    ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ledgers ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON projects, ledgers TO app;
    CREATE POLICY member_projects ON projects FOR SELECT TO app
      USING (organization_id IN (SELECT public.member_organizations()));
    CREATE POLICY member_ledgers ON ledgers FOR SELECT TO app
      USING (organization_id IN (SELECT public.member_organizations()));";

#[test]
fn a_join_equality_carries_a_condition_to_the_rows_it_joins() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE FUNCTION joined() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project ON project.organization_id = resource.organization_id
                 WHERE {confined} $$;
             CREATE FUNCTION left_joined() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 LEFT JOIN public.projects project ON project.organization_id = resource.organization_id
                 WHERE {confined} $$;
             CREATE FUNCTION numeric_joined() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT ledger.id FROM public.resources resource
                 JOIN public.ledgers ledger ON ledger.organization_id = resource.organization_id
                 WHERE {confined} $$;
             CREATE FUNCTION equated_under_or() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project
                   ON project.organization_id = resource.organization_id OR project.id = resource.id
                 WHERE {confined} $$;"
        )),
        ["equated_under_or()", "numeric_joined()"]
    );
}

#[test]
fn a_where_dropping_null_extended_rows_confines_the_preserved_side_of_an_outer_join() {
    let equated = "project.organization_id = resource.organization_id";
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE FUNCTION left_rejected() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource ON {equated}
                 WHERE {confined} $$;
             CREATE FUNCTION right_rejected() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 RIGHT JOIN public.projects project ON {equated}
                 WHERE {confined} $$;
             CREATE FUNCTION using_rejected() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource USING (organization_id)
                 WHERE {confined} $$;
             CREATE FUNCTION rejected_by_comparison() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource ON {equated} AND {confined}
                 WHERE resource.id > 0 $$;
             CREATE FUNCTION anti_joined() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource ON {equated} AND {confined}
                 WHERE resource.id IS NULL $$;
             CREATE FUNCTION left_preserved_tested() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource ON {equated} AND {confined}
                 WHERE project.id > 0 $$;
             CREATE FUNCTION right_preserved_tested() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 RIGHT JOIN public.projects project ON {equated} AND {confined}
                 WHERE project.id > 0 $$;
             CREATE FUNCTION not_in_kept() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 LEFT JOIN public.resources resource ON {equated} AND {confined}
                 WHERE resource.organization_id NOT IN (SELECT public.member_organizations()) $$;"
        )),
        [
            "anti_joined()",
            "left_preserved_tested()",
            "not_in_kept()",
            "right_preserved_tested()"
        ]
    );
}

#[test]
fn a_with_item_or_subquery_carries_its_filter_to_the_rows_equated_to_its_columns() {
    let chosen = "SELECT resource.organization_id FROM public.resources resource
                  WHERE resource.organization_id IN (SELECT public.member_organizations())";
    let equated = "project.organization_id = chosen.organization_id";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE TABLE sites (id INT, organization_id INT);
             CREATE FUNCTION item_equality() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS ({chosen})
                 SELECT project.id FROM chosen JOIN public.projects project ON {equated} $$;
             CREATE FUNCTION derived_equality() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM ({chosen}) chosen
                 JOIN public.projects project ON {equated} $$;
             CREATE FUNCTION renamed_in_where() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM ({chosen}) chosen (organization), public.projects project
                 WHERE project.organization_id = chosen.organization $$;
             CREATE FUNCTION unfiltered_item() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT site.organization_id FROM public.sites site)
                 SELECT project.id FROM chosen JOIN public.projects project ON {equated} $$;
             CREATE FUNCTION item_read_twice() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT site.organization_id FROM public.sites site)
                 SELECT project.id FROM chosen picked JOIN chosen other ON true
                 JOIN public.projects project ON project.organization_id = picked.organization_id
                 WHERE other.organization_id IN (SELECT public.member_organizations()) $$;
             CREATE FUNCTION united_item() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS ({chosen} UNION SELECT site.organization_id FROM public.sites site)
                 SELECT project.id FROM chosen JOIN public.projects project ON {equated} $$;
             CREATE FUNCTION expanded_before() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM (
                   SELECT site.*, resource.organization_id AS member_organization
                   FROM public.sites site, public.resources resource
                   WHERE resource.organization_id IN (SELECT public.member_organizations())) chosen
                 JOIN public.projects project ON {equated} $$;"
        )),
        [
            "expanded_before()",
            "item_read_twice()",
            "unfiltered_item()",
            "united_item()"
        ]
    );
}

#[test]
fn a_using_join_holds_its_merged_column_equal_to_each_side() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    let merged = "organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE TABLE teams (id INT, owner_organization INT);
             CREATE TABLE crews (id INT, organization_ids INT[]);
             CREATE TABLE rosters (id INT, organization_ids INT[]);
             ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE rosters ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON teams, rosters TO app;
             CREATE POLICY member_teams ON teams FOR SELECT TO app
               USING (owner_organization IN (SELECT public.member_organizations()));
             CREATE POLICY staffed_rosters ON rosters FOR SELECT TO app
               USING (cardinality(organization_ids) > 0);
             CREATE FUNCTION side_condition() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.crews crew
                 JOIN public.resources resource ON resource.id = crew.id
                 JOIN public.projects project USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION merged_condition() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.crews crew ON crew.id = resource.id
                 FULL JOIN public.projects project USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION merged_and_equated() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 JOIN public.teams team ON team.owner_organization = organization_id
                 WHERE {merged} $$;
             CREATE FUNCTION chained() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 JOIN public.projects other USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION numeric_chain() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 JOIN public.ledgers ledger USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION item_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT 1 AS organization_id)
                 SELECT project.id FROM chosen
                 JOIN public.projects project USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION derived_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 JOIN (SELECT 1 AS organization_id) chosen USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION outer_merge_held() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 WHERE {merged} AND EXISTS (
                   SELECT 1 FROM public.projects other
                   JOIN public.resources nearby USING (organization_id)) $$;
             CREATE FUNCTION numeric_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT ledger.id FROM public.resources resource
                 JOIN public.ledgers ledger USING (organization_id) WHERE {merged} $$;
             CREATE FUNCTION array_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT roster.id FROM public.crews crew
                 JOIN public.rosters roster ON roster.organization_ids = crew.organization_ids
                 WHERE cardinality(crew.organization_ids) > 0 $$;"
        )),
        [
            "array_side()",
            "derived_side()",
            "item_side()",
            "numeric_chain()",
            "numeric_side()",
            "outer_merge_held()"
        ]
    );
}

#[test]
fn a_using_join_carries_its_sides_through_chains_aliases_and_items() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    let chosen =
        format!("SELECT resource.organization_id FROM public.resources resource WHERE {confined}");
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE TABLE sites (id INT, organization_id INT);
             CREATE FUNCTION chain_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 JOIN public.projects other USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION chain_after_left() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 LEFT JOIN public.projects project USING (organization_id)
                 JOIN public.projects other USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION aliased_side() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id) AS joined WHERE {confined} $$;
             CREATE FUNCTION aliased_merge() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id) AS joined
                 WHERE joined.organization_id IN (SELECT public.member_organizations()) $$;
             CREATE FUNCTION item_using() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS ({chosen})
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION derived_using() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 JOIN ({chosen}) chosen USING (organization_id) $$;
             CREATE FUNCTION unfiltered_item_using() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT site.organization_id FROM public.sites site)
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION chain_left_joined() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 LEFT JOIN public.projects other USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION aliased_other_name() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (id) AS joined WHERE {confined} $$;
             CREATE FUNCTION chain_after_right() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 RIGHT JOIN public.projects project USING (organization_id)
                 JOIN public.projects other USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION chain_after_full() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT other.id FROM public.resources resource
                 FULL JOIN public.projects project USING (organization_id)
                 JOIN public.projects other USING (organization_id) WHERE {confined} $$;
             CREATE FUNCTION item_bare_name() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT organization_id FROM public.resources
                   WHERE organization_id IN (SELECT public.member_organizations()))
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION item_after_constant() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT 0, resource.organization_id
                   FROM public.resources resource WHERE {confined})
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION item_renamed() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen (organization_id) AS (SELECT resource.organization_id AS chosen_id
                   FROM public.resources resource WHERE {confined})
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION derived_renamed() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project
                 JOIN (SELECT resource.organization_id AS chosen_id FROM public.resources resource
                   WHERE {confined}) chosen (organization_id) USING (organization_id) $$;
             CREATE FUNCTION item_renamed_away() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen (organization_id, chosen_id) AS (
                   SELECT resource.id, resource.organization_id
                   FROM public.resources resource WHERE {confined})
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;
             CREATE FUNCTION item_star() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH chosen AS (SELECT * FROM public.resources resource WHERE {confined})
                 SELECT project.id FROM chosen JOIN public.projects project USING (organization_id) $$;"
        )),
        [
            "aliased_other_name()",
            "chain_after_full()",
            "item_renamed_away()",
            "item_star()",
            "unfiltered_item_using()"
        ]
    );
}

#[test]
fn a_subquery_filters_the_merged_column_of_the_join_it_reaches() {
    let member = "IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE TABLE sites (id INT, organization_id INT);
             CREATE FUNCTION outer_merge() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 WHERE EXISTS (SELECT 1 WHERE organization_id {member}) $$;
             CREATE FUNCTION aliased_outer_merge() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id) AS joined
                 WHERE EXISTS (SELECT 1 WHERE joined.organization_id {member}) $$;
             CREATE FUNCTION inner_merge() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.resources resource
                 JOIN public.projects project USING (organization_id)
                 WHERE EXISTS (SELECT 1 FROM public.sites site
                   JOIN public.sites other USING (organization_id) WHERE organization_id {member}) $$;"
        )),
        ["inner_merge()"]
    );
}

#[test]
fn a_correlated_subquery_holds_the_other_conditions_of_its_where() {
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE FUNCTION without_projects() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE {confined} AND NOT EXISTS (
                   SELECT 1 FROM public.projects project
                   WHERE project.organization_id = resource.organization_id AND project.id = resource.id) $$;
             CREATE FUNCTION through_nested_subqueries() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE {confined} AND resource.id IN (
                   SELECT project.id FROM public.projects project
                   WHERE project.organization_id = resource.organization_id
                     AND EXISTS (SELECT 1 FROM public.projects other
                       WHERE other.organization_id = project.organization_id)) $$;
             CREATE FUNCTION same_name_inside() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT item.id FROM public.resources item
                 WHERE item.organization_id IN (SELECT public.member_organizations())
                   AND EXISTS (SELECT 1 FROM public.projects item WHERE item.id > 0) $$;
             CREATE FUNCTION in_the_same_condition() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE {confined} AND resource.id IN (SELECT project.id FROM public.projects project
                   WHERE project.organization_id = resource.organization_id OR project.id > 0) $$;"
        )),
        ["in_the_same_condition()", "same_name_inside()"]
    );
}

#[test]
fn a_semi_join_carries_its_filter_to_the_outer_column_it_equates() {
    let equated = "resource.organization_id = project.organization_id";
    let confined = "resource.organization_id IN (SELECT public.member_organizations())";
    assert_eq!(
        exposed_to_app(&format!(
            "{PROJECTS}
             CREATE FUNCTION exists_correlated() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE EXISTS (
                   SELECT * FROM public.resources resource WHERE {equated} AND {confined}) $$;
             CREATE FUNCTION in_subquery() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE project.organization_id IN (
                   SELECT resource.organization_id FROM public.resources resource
                   WHERE {confined}) $$;
             CREATE FUNCTION not_exists() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE NOT EXISTS (
                   SELECT 1 FROM public.resources resource WHERE {equated} AND {confined}) $$;
             CREATE FUNCTION not_in() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE project.organization_id NOT IN (
                   SELECT resource.organization_id FROM public.resources resource
                   WHERE {confined}) $$;
             CREATE FUNCTION counted() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE EXISTS (
                   SELECT count(*) FROM public.resources resource WHERE {equated} AND {confined}) $$;
             CREATE FUNCTION having_none() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE EXISTS (
                   SELECT 1 FROM public.resources resource WHERE {equated} AND {confined}
                   HAVING count(*) = 0) $$;
             CREATE FUNCTION united() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE EXISTS (
                   SELECT 1 FROM public.resources resource WHERE {equated} AND {confined}
                   UNION ALL SELECT 1) $$;
             CREATE FUNCTION in_other_column() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT project.id FROM public.projects project WHERE project.id IN (
                   SELECT resource.organization_id FROM public.resources resource
                   WHERE {confined}) $$;"
        )),
        [
            "counted()",
            "having_none()",
            "in_other_column()",
            "not_exists()",
            "not_in()",
            "united()"
        ]
    );
}

#[test]
fn a_negated_in_holds_its_value_equal_to_the_column_it_reads_when_neither_holds_null() {
    let function = |name: &str, notes: &str, filter: &str, tested: &str, read: &str| {
        let tested = tested.replace(
            "SET",
            &format!("(SELECT kept.organization_id FROM public.{read})"),
        );
        format!(
            "CREATE FUNCTION {name}() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT note.id FROM public.{notes} note WHERE {filter} AND {tested} $$;"
        )
    };
    let either = "(note.organization_id > 0 OR note.organization_id IS NULL)";
    let negated = "note.organization_id NOT IN SET";
    assert_eq!(
        exposed_to_app(&format!(
            "CREATE TABLE unvalued_notes (id INT NOT NULL, organization_id INT);
             CREATE TABLE valued_notes (id INT NOT NULL, organization_id INT NOT NULL);
             CREATE TABLE kept (organization_id INT NOT NULL);
             CREATE TABLE loose (organization_id INT);
             ALTER TABLE kept ENABLE ROW LEVEL SECURITY;
             ALTER TABLE loose ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON unvalued_notes, valued_notes, kept, loose TO app;
             CREATE POLICY positive_kept ON kept FOR SELECT TO app
               USING (organization_id > 0 OR organization_id IS NULL);
             CREATE POLICY positive_loose ON loose FOR SELECT TO app
               USING (organization_id > 0);
             {}{}{}{}{}{}{}{}",
            function("not_in", "valued_notes", either, negated, "kept"),
            function(
                "plain_in",
                "valued_notes",
                either,
                "note.organization_id IN SET",
                "kept"
            ),
            function(
                "negated_in",
                "valued_notes",
                either,
                "NOT (note.organization_id IN SET)",
                "kept"
            ),
            function(
                "row_not_in",
                "valued_notes",
                either,
                "(note.organization_id, note.id) NOT IN
                   (SELECT kept.organization_id, kept.organization_id FROM public.kept)",
                "kept"
            ),
            function("nullable_value", "unvalued_notes", either, negated, "kept"),
            function(
                "nullable_column",
                "valued_notes",
                "note.organization_id > 0",
                negated,
                "loose kept"
            ),
            function("limited", "valued_notes", either, negated, "kept LIMIT 1"),
            function(
                "left_joined",
                "valued_notes",
                either,
                negated,
                "valued_notes other LEFT JOIN public.kept ON kept.organization_id = other.id"
            ),
        )),
        [
            "left_joined()",
            "limited()",
            "nullable_column()",
            "nullable_value()"
        ]
    );
}

#[test]
fn a_negated_row_in_carries_the_outer_exclusion_to_the_rows_it_reads() {
    let caller = "(SELECT authz.caller_id())";
    let organization = "(permission.namespace_id, permission.organization_id)";
    let unblocked =
        format!("NOT ({organization} IN (SELECT * FROM authz.blocking_organizations()))");
    let granted = |name: &str, filter: &str| {
        format!(
            "CREATE FUNCTION authz.{name}() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.user_grants permission
                 WHERE permission.user_id = {caller} AND {filter} $$;
             GRANT EXECUTE ON FUNCTION authz.{name}() TO app;"
        )
    };
    let deactivated = format!(
        "NOT ({organization} IN (SELECT membership.namespace_id, membership.organization_id
           FROM public.memberships membership
           WHERE membership.user_id = {caller} AND membership.deactivated))"
    );
    let correlated = "NOT EXISTS (SELECT 1 FROM public.memberships membership
           WHERE membership.namespace_id = permission.namespace_id
             AND membership.organization_id = permission.organization_id
             AND membership.user_id = permission.user_id AND membership.deactivated)";
    let deployment = Deployment::default()
        .with_app_role("app")
        .with_credential("authz.caller_id()")
        .expect("credential parses");
    assert_eq!(
        exposed(
            deployment,
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 CREATE FUNCTION authz.caller_id() RETURNS INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
                   AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::INT $$;
                 CREATE TABLE blocks (namespace_id INT NOT NULL, organization_id INT NOT NULL,
                   user_id INT NOT NULL);
                 CREATE TABLE memberships (namespace_id INT NOT NULL, organization_id INT NOT NULL,
                   user_id INT NOT NULL, deactivated BOOLEAN NOT NULL);
                 CREATE TABLE user_grants (namespace_id INT NOT NULL, organization_id INT NOT NULL,
                   resource_id INT NOT NULL, user_id INT NOT NULL);
                 ALTER TABLE blocks ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE user_grants ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON blocks, memberships, user_grants TO app;
                 CREATE FUNCTION authz.blocking_organizations()
                   RETURNS TABLE (namespace_id INT, organization_id INT)
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT block.namespace_id, block.organization_id FROM public.blocks block
                     WHERE block.user_id = {caller} $$;
                 GRANT EXECUTE ON FUNCTION authz.caller_id() TO app;
                 GRANT EXECUTE ON FUNCTION authz.blocking_organizations() TO app;
                 CREATE POLICY blocks_select ON blocks FOR SELECT TO app
                   USING (user_id = {caller});
                 CREATE POLICY memberships_select ON memberships FOR SELECT TO app
                   USING (user_id = {caller});
                 CREATE POLICY memberships_blocked ON memberships AS RESTRICTIVE FOR SELECT TO app
                   USING (NOT ((namespace_id, organization_id)
                     IN (SELECT * FROM authz.blocking_organizations())));
                 CREATE POLICY user_grants_select ON user_grants FOR SELECT TO app
                   USING (user_id = {caller});
                 CREATE POLICY user_grants_blocked ON user_grants AS RESTRICTIVE FOR SELECT TO app
                   USING (NOT ((namespace_id, organization_id)
                     IN (SELECT * FROM authz.blocking_organizations())));
                 {}{}{}",
                granted("correlated", &format!("{unblocked} AND {correlated}")),
                granted("negated_in", &format!("{unblocked} AND {deactivated}")),
                granted(
                    "swapped",
                    &format!(
                        "{unblocked} AND {}",
                        deactivated.replace(
                            "membership.namespace_id, membership.organization_id",
                            "membership.organization_id, membership.namespace_id"
                        )
                    )
                ),
            ),
        ),
        ["swapped()"]
    );
}

/// Teams of organizations whose members hold memberships, `keys` declaring
/// the keys of `teams` and `deferral` closing the key of `team_members` onto
/// it, with a team administrator helper that excludes blocked organizations.
fn teams(keys: &str, deferral: &str) -> String {
    format!(
        "CREATE ROLE app NOLOGIN;
         CREATE ROLE auditor NOLOGIN;
         CREATE SCHEMA authz;
         CREATE TABLE memberships (organization_id UUID NOT NULL, user_id UUID NOT NULL,
           active BOOLEAN NOT NULL, PRIMARY KEY (organization_id, user_id));
         CREATE TABLE teams (id UUID NOT NULL, organization_id UUID NOT NULL, {keys});
         CREATE TABLE team_members (team_id UUID NOT NULL, organization_id UUID NOT NULL,
           user_id UUID NOT NULL, admin BOOLEAN NOT NULL, PRIMARY KEY (team_id, user_id),
           FOREIGN KEY (organization_id, team_id) REFERENCES teams (organization_id, id){deferral},
           FOREIGN KEY (organization_id, user_id) REFERENCES memberships (organization_id, user_id));
         ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
         ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
         ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON memberships, teams, team_members TO app;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
         CREATE FUNCTION authz.caller_id() RETURNS UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
         CREATE FUNCTION authz.blocked() RETURNS SETOF UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT NULLIF(current_setting('app.blocked', true), '')::uuid $$;
         CREATE FUNCTION authz.member_organizations() RETURNS SETOF UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT membership.organization_id FROM public.memberships membership
             WHERE membership.user_id = authz.caller_id() AND membership.active
               AND NOT (membership.organization_id = ANY (ARRAY(SELECT authz.blocked()))) $$;
         CREATE FUNCTION authz.administered_teams() RETURNS SETOF UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT member.team_id FROM public.team_members member
             JOIN public.memberships membership
               ON membership.organization_id = member.organization_id AND membership.user_id = member.user_id
             WHERE member.user_id = authz.caller_id() AND member.admin AND membership.active
               AND NOT (member.organization_id = ANY (ARRAY(SELECT authz.blocked()))) $$;
         CREATE POLICY memberships_select ON memberships FOR SELECT TO app
           USING (user_id = (SELECT authz.caller_id()));
         CREATE POLICY teams_select ON teams FOR SELECT TO app
           USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
         CREATE POLICY team_members_select ON team_members FOR SELECT TO app
           USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
         CREATE POLICY teams_blocked ON teams AS RESTRICTIVE FOR ALL TO app
           USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocked()))));
         CREATE POLICY team_members_blocked ON team_members AS RESTRICTIVE FOR ALL TO app
           USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocked()))));"
    )
}

const TEAM_KEYS: &str = "PRIMARY KEY (id), UNIQUE (organization_id, id)";

/// Functions reported over [`teams`] and `sql`, the organizations of the
/// teams `helper` returns declared within the caller's.
fn exposed_over_teams(schema: &str, helper: &str, sql: &str) -> Vec<String> {
    exposed(
        Deployment::default()
            .with_app_role("app")
            .with_set_within(helper, "authz.member_organizations()")
            .expect("both sets parse"),
        &format!("{schema}{sql}"),
    )
}

#[test]
fn a_helper_filter_reaches_the_row_its_returned_key_references() {
    let administered = "
        CREATE FUNCTION authz.team_admin_organizations() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT team.organization_id FROM public.teams team
            WHERE team.id IN (SELECT authz.administered_teams()) $$;";
    let helper = "authz.team_admin_organizations()";
    assert_eq!(
        exposed_over_teams(&teams(TEAM_KEYS, ""), helper, administered),
        Vec::<String>::new()
    );
    let numeric_team_ids = teams(TEAM_KEYS, "")
        .replace("teams (id UUID", "teams (id NUMERIC")
        .replace("team_id UUID", "team_id NUMERIC")
        .replace(
            "administered_teams() RETURNS SETOF UUID",
            "administered_teams() RETURNS SETOF NUMERIC",
        );
    assert_eq!(
        exposed_over_teams(&numeric_team_ids, helper, administered),
        Vec::<String>::new()
    );
    for schema in [
        teams(TEAM_KEYS, " DEFERRABLE INITIALLY DEFERRED"),
        teams("UNIQUE (organization_id, id)", ""),
        teams(
            "PRIMARY KEY (id) DEFERRABLE, UNIQUE (organization_id, id)",
            "",
        ),
        teams(
            "PRIMARY KEY (id), code UUID NOT NULL, UNIQUE (organization_id, code)",
            "",
        )
        .replace(
            "REFERENCES teams (organization_id, id)",
            "REFERENCES teams (organization_id, code)",
        ),
    ] {
        assert_eq!(
            exposed_over_teams(&schema, helper, administered),
            ["team_admin_organizations()"]
        );
    }
    assert_eq!(
        exposed_over_teams(
            &teams(TEAM_KEYS, ""),
            "authz.volatile_admin_organizations()",
            "CREATE FUNCTION authz.volatile_administered_teams() RETURNS SETOF UUID
               LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.team_id FROM public.team_members member
                 WHERE member.user_id = authz.caller_id()
                   AND member.organization_id IN (SELECT authz.member_organizations())
                   AND NOT (member.organization_id = ANY (ARRAY(SELECT authz.blocked()))) $$;
             CREATE FUNCTION authz.volatile_admin_organizations() RETURNS SETOF UUID
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.organization_id FROM public.teams team
                 WHERE team.id IN (SELECT authz.volatile_administered_teams()) $$;"
        ),
        ["volatile_admin_organizations()"]
    );
}

/// Functions reported over teams visible to the members of each, and a
/// definer returning the organizations of the teams in the set of
/// `authz.administered_teams()`, `callee` declaring that function.
fn administered_organizations(callee: &str, tested: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE ROLE auditor NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE public.teams (id INT PRIMARY KEY, organization_id INT NOT NULL);
             CREATE TABLE public.team_members (team_id INT NOT NULL REFERENCES public.teams (id),
               user_id TEXT NOT NULL, admin BOOLEAN NOT NULL, PRIMARY KEY (team_id, user_id));
             ALTER TABLE public.teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.teams, public.team_members TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.member_teams() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.team_id FROM public.team_members member
                 WHERE member.user_id = current_setting('app.user_id', true) $$;
             CREATE POLICY team_members_select ON public.team_members FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             CREATE POLICY teams_select ON public.teams FOR SELECT TO app
               USING (id = ANY (ARRAY(SELECT authz.member_teams())));
             {callee}
             CREATE FUNCTION authz.team_admin_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.organization_id FROM public.teams team WHERE {tested} $$;"
        ),
    )
}

#[test]
fn a_callee_set_carries_the_policy_sets_its_arm_rows_stand_in() {
    let callee = |security: &str, volatility: &str, body: &str| {
        format!(
            "CREATE FUNCTION authz.administered_teams() RETURNS SETOF INT
               LANGUAGE sql {volatility} SECURITY {security}
               SET search_path = pg_catalog, pg_temp AS $$ {body} $$;"
        )
    };
    let own = "SELECT team_id FROM public.team_members
        WHERE user_id = current_setting('app.user_id', true) AND admin";
    let other = "SELECT team_id FROM public.team_members
        WHERE user_id = current_setting('app.user_id', true) AND NOT admin";
    let any = "SELECT team_id FROM public.team_members WHERE admin";
    let tested = "team.id IN (SELECT authz.administered_teams())";
    let listed = "team.id = ANY (ARRAY(SELECT authz.administered_teams()))";
    let united = format!("{own} UNION {other}");
    for tested in [tested, listed] {
        for callee in [
            callee("DEFINER", "STABLE", own),
            callee("INVOKER", "STABLE", own),
            callee("DEFINER", "STABLE", &united),
        ] {
            assert_eq!(
                administered_organizations(&callee, tested),
                Vec::<String>::new(),
                "{callee} {tested}"
            );
        }
        for callee in [
            callee("DEFINER", "STABLE", any),
            callee("DEFINER", "STABLE", &format!("{own} UNION {any}")),
            callee("DEFINER", "STABLE", &format!("{own} UNION VALUES (1)")),
            callee("DEFINER", "VOLATILE", own),
            format!(
                "{}ALTER FUNCTION authz.administered_teams() OWNER TO auditor;",
                callee("DEFINER", "STABLE", own)
            ),
        ] {
            assert!(
                administered_organizations(&callee, tested)
                    .contains(&"team_admin_organizations()".to_owned()),
                "{callee} {tested}"
            );
        }
    }
}

/// Functions reported over resources granted to their users, visible to a
/// user granted their organization or, for other kinds, the resource itself
/// through `authz.residual_read_resources()`, which reads the resources in
/// the set of `authz.residual_read_containers()` declared by `containers`.
fn residual_resources(containers: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE ROLE authz_owner NOLOGIN BYPASSRLS;
             CREATE ROLE auditor NOLOGIN BYPASSRLS;
             CREATE SCHEMA authz;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
             CREATE TYPE authz.resource_kind AS ENUM ('organization', 'folder', 'project');
             CREATE TABLE public.resources (id INT PRIMARY KEY, kind authz.resource_kind NOT NULL,
               organization_id INT NOT NULL);
             CREATE TABLE public.grants (resource_id INT NOT NULL REFERENCES public.resources (id),
               grantee_id TEXT NOT NULL, role authz.role NOT NULL, PRIMARY KEY (resource_id, grantee_id));
             ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.grants ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.resources, public.grants TO app;
             CREATE FUNCTION authz.granted_resources(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.grantee_id = current_setting('app.user_id', true)
                   AND permission.role >= min_role $$;
             CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.organization_id FROM public.resources resource
                 WHERE resource.kind = 'organization'
                   AND resource.id IN (SELECT authz.granted_resources(min_role)) $$;
             {containers}
             CREATE FUNCTION authz.residual_read_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.residual_read_containers()) $$;
             CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.granted_resources(min_role)) $$;
             ALTER FUNCTION authz.granted_resources(authz.role) OWNER TO authz_owner;
             ALTER FUNCTION authz.organizations_with(authz.role) OWNER TO authz_owner;
             ALTER FUNCTION authz.residual_read_resources() OWNER TO authz_owner;
             ALTER FUNCTION authz.resources_with(authz.role) OWNER TO authz_owner;
             REVOKE EXECUTE ON FUNCTION authz.granted_resources(authz.role),
               authz.residual_read_containers() FROM app;
             GRANT EXECUTE ON FUNCTION authz.organizations_with(authz.role),
               authz.residual_read_resources(), authz.resources_with(authz.role) TO app;
             CREATE POLICY grants_select ON public.grants FOR SELECT TO app
               USING (grantee_id = current_setting('app.user_id', true));
             CREATE POLICY resources_select ON public.resources FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.organizations_with('reader')))
                 OR id = ANY (ARRAY(SELECT authz.residual_read_resources())));"
        ),
    )
    .into_iter()
    .filter(|function| function.starts_with("resources_with"))
    .collect()
}

#[test]
fn a_policy_helper_arm_is_met_through_the_arms_of_the_helper_it_calls() {
    let containers = |volatility: &str, returned: &str, kinds: &str, owner: &str| {
        format!(
            "CREATE FUNCTION authz.residual_read_containers() RETURNS SETOF INT
               LANGUAGE sql {volatility} SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.{returned} FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.granted_resources('reader'))
                   AND resource.kind IN ({kinds}) $$;
             ALTER FUNCTION authz.residual_read_containers() OWNER TO {owner};"
        )
    };
    let kinds = "'folder', 'project'";
    assert_eq!(
        residual_resources(&containers("STABLE", "id", kinds, "authz_owner")),
        Vec::<String>::new()
    );
    for declared in [
        containers("STABLE", "id", "'folder'", "authz_owner"),
        containers("STABLE", "organization_id", kinds, "authz_owner"),
        containers("VOLATILE", "id", kinds, "authz_owner"),
        containers("STABLE", "id", kinds, "auditor"),
    ] {
        assert_eq!(
            residual_resources(&declared),
            ["resources_with(authz.role)"],
            "{declared}"
        );
    }
}

#[test]
fn a_function_returning_every_row_of_a_call_keeps_the_arms_the_call_returns_in_full() {
    let containers = |wrapper: &str, inner: &str, owner: &str, outer: &str| {
        format!(
            "CREATE FUNCTION authz.granted_containers() RETURNS SETOF INT
               LANGUAGE sql STABLE {inner} SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.granted_resources('reader'))
                   AND resource.kind IN ('folder', 'project') $$;
             CREATE FUNCTION authz.residual_read_containers() RETURNS SETOF INT
               LANGUAGE sql STABLE {outer} SET search_path = pg_catalog, pg_temp AS $$
                 {wrapper} $$;
             ALTER FUNCTION authz.granted_containers() OWNER TO {owner};
             ALTER FUNCTION authz.residual_read_containers() OWNER TO authz_owner;"
        )
    };
    let definer = "SECURITY DEFINER";
    let invoker = "SECURITY INVOKER";
    let reached = "SELECT reached.id FROM authz.granted_containers() reached (id)";
    let organizations = format!(
        "{reached} UNION SELECT resource.id FROM public.resources resource WHERE resource.kind = 'organization'"
    );
    for declared in [
        containers(reached, definer, "authz_owner", definer),
        containers(&organizations, definer, "authz_owner", definer),
        containers(reached, invoker, "auditor", definer),
    ] {
        assert_eq!(
            residual_resources(&declared),
            Vec::<String>::new(),
            "{declared}"
        );
    }
    for declared in [
        containers(
            &format!("{reached} WHERE reached.id <> 7"),
            definer,
            "authz_owner",
            definer,
        ),
        containers(reached, definer, "auditor", definer),
        containers(reached, definer, "authz_owner", invoker),
    ] {
        assert_eq!(
            residual_resources(&declared),
            ["resources_with(authz.role)"],
            "{declared}"
        );
    }
}

#[test]
fn a_membership_a_callee_arm_carries_is_read_through_the_function_it_names() {
    let own = "user_id = current_setting('app.user_id', true) AND admin";
    let layered = |filter: &str, owned: &str| {
        format!(
            "CREATE FUNCTION authz.own_admin_teams() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team_id FROM public.team_members WHERE {filter} $$;
             {owned}
             CREATE FUNCTION authz.administered_teams() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.id FROM public.teams team
                 WHERE team.id IN (SELECT authz.own_admin_teams()) $$;"
        )
    };
    let cycle = "CREATE FUNCTION authz.administered_teams() RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT team_id FROM public.team_members WHERE admin $$;
        CREATE FUNCTION authz.own_admin_teams() RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT team.id FROM public.teams team
            WHERE team.id IN (SELECT authz.administered_teams()) $$;
        CREATE OR REPLACE FUNCTION authz.administered_teams() RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT team.id FROM public.teams team
            WHERE team.id IN (SELECT authz.own_admin_teams()) $$;";
    let tested = "team.id IN (SELECT authz.administered_teams())";
    assert_eq!(
        administered_organizations(&layered(own, ""), tested),
        Vec::<String>::new()
    );
    for callee in [
        layered(
            own,
            "ALTER FUNCTION authz.own_admin_teams() OWNER TO auditor;",
        ),
        layered("admin", ""),
        cycle.to_owned(),
    ] {
        assert!(
            administered_organizations(&callee, tested)
                .contains(&"team_admin_organizations()".to_owned()),
            "{callee}"
        );
    }
}

/// Functions reported over resources reached from the resources granted to
/// their users through `public.resource_parents`, keyed onto its own
/// resource as `deferral` declares and onto its parent by `parent_key`,
/// visible to a user granted their organization or, for other kinds,
/// through `authz.residual_read_containers()` with the body `residual`.
fn walked_resources(deferral: &str, parent_key: &str, residual: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE ROLE authz_owner NOLOGIN BYPASSRLS;
             CREATE SCHEMA authz;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
             CREATE TYPE authz.resource_kind AS ENUM ('organization', 'folder', 'project');
             CREATE TABLE public.resources (id INT PRIMARY KEY, kind authz.resource_kind NOT NULL,
               organization_id INT NOT NULL, UNIQUE (organization_id, id));
             CREATE TABLE public.resource_parents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               parent_id INT NOT NULL,
               FOREIGN KEY (organization_id, id) REFERENCES public.resources (organization_id, id) {deferral},
               {parent_key});
             CREATE TABLE public.grants (resource_id INT NOT NULL, organization_id INT NOT NULL,
               grantee_id TEXT NOT NULL, role authz.role NOT NULL, PRIMARY KEY (resource_id, grantee_id),
               FOREIGN KEY (organization_id, resource_id) REFERENCES public.resources (organization_id, id));
             ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.grants ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.resources, public.resource_parents, public.grants TO app;
             CREATE FUNCTION authz.granted_resources(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.grantee_id = current_setting('app.user_id', true)
                   AND permission.role >= min_role $$;
             CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.organization_id FROM public.resources resource
                 WHERE resource.kind = 'organization'
                   AND resource.id IN (SELECT authz.granted_resources(min_role)) $$;
             CREATE FUNCTION authz.containers_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH RECURSIVE reached (id) AS (
                   SELECT granted.id FROM authz.granted_resources(min_role) granted (id)
                   UNION
                   SELECT parent.id FROM reached
                   JOIN public.resource_parents parent ON parent.parent_id = reached.id)
                 SELECT id FROM reached $$;
             CREATE FUNCTION authz.residual_read_containers() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {residual} $$;
             CREATE FUNCTION authz.residual_read_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.residual_read_containers()) $$;
             CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.containers_with(min_role)) $$;
             ALTER FUNCTION authz.granted_resources(authz.role) OWNER TO authz_owner;
             ALTER FUNCTION authz.organizations_with(authz.role) OWNER TO authz_owner;
             ALTER FUNCTION authz.containers_with(authz.role) OWNER TO authz_owner;
             ALTER FUNCTION authz.residual_read_containers() OWNER TO authz_owner;
             ALTER FUNCTION authz.residual_read_resources() OWNER TO authz_owner;
             ALTER FUNCTION authz.resources_with(authz.role) OWNER TO authz_owner;
             REVOKE EXECUTE ON FUNCTION authz.granted_resources(authz.role),
               authz.containers_with(authz.role), authz.residual_read_containers() FROM app;
             GRANT EXECUTE ON FUNCTION authz.organizations_with(authz.role),
               authz.residual_read_resources(), authz.resources_with(authz.role) TO app;
             CREATE POLICY grants_select ON public.grants FOR SELECT TO app
               USING (grantee_id = current_setting('app.user_id', true));
             CREATE POLICY resources_select ON public.resources FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.organizations_with('reader')))
                 OR id = ANY (ARRAY(SELECT authz.residual_read_resources())));"
        ),
    )
    .into_iter()
    .filter(|function| function.starts_with("resources_with"))
    .collect()
}

#[test]
fn a_walk_is_met_by_the_organization_it_keeps_or_by_a_policy_walk_from_its_other_seeds() {
    let residual = |kinds: &str, step: &str| {
        format!(
            "WITH RECURSIVE containers (id) AS (
               SELECT resource.id FROM public.resources resource
               WHERE resource.id IN (SELECT authz.granted_resources('reader'))
                 AND resource.kind IN ({kinds})
               UNION
               {step})
             SELECT id FROM containers"
        )
    };
    let kinds = "'folder', 'project'";
    let down = "SELECT parent.id FROM public.resource_parents parent
        JOIN containers ON parent.parent_id = containers.id";
    let deferred = "DEFERRABLE INITIALLY DEFERRED";
    let kept = "FOREIGN KEY (organization_id, parent_id) REFERENCES public.resources (organization_id, id)";
    let unkept = "FOREIGN KEY (parent_id) REFERENCES public.resources (id)";
    assert_eq!(
        walked_resources("", kept, &residual(kinds, down)),
        Vec::<String>::new()
    );
    for (deferral, parent_key, declared) in [
        (deferred, kept, residual(kinds, down)),
        ("", unkept, residual(kinds, down)),
        ("", kept, residual("'folder'", down)),
        (
            "",
            kept,
            residual(
                kinds,
                "SELECT parent.parent_id FROM public.resource_parents parent
                 JOIN containers ON parent.id = containers.id",
            ),
        ),
        (
            "",
            kept,
            residual(kinds, &format!("{down} WHERE parent.id <> 7")),
        ),
        (
            "",
            kept,
            format!(
                "SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.granted_resources('reader'))
                   AND resource.kind IN ({kinds})"
            ),
        ),
    ] {
        assert_eq!(
            walked_resources(deferral, parent_key, &declared),
            ["resources_with(authz.role)"],
            "{deferral} {parent_key} {declared}"
        );
    }
}

/// Resources in one table, each folder and project under an organization or
/// a folder and each ownable under a project, the checks tying
/// `parent_kind` to `parent_id` so that the key over both checks every
/// child. `authz.resources_with` reaches the folders and projects walked
/// down from the caller's grants and their children, under the caller's
/// installation caps, and `authz.organizations_reaching` reads the
/// organizations of those resources. The read policy splits that authority
/// into the organizations granted whole and a residual walk from the other
/// grants. The walk passes containers whose kind the caps leave out, which
/// the caller cannot read.
const FOLDED_RESOURCES: &str = "CREATE ROLE app NOLOGIN;
     CREATE ROLE authz_owner NOLOGIN BYPASSRLS;
     CREATE SCHEMA authz;
     ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
     CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
     CREATE TYPE authz.resource_kind AS ENUM ('organization', 'folder', 'project', 'ownable');
     CREATE TABLE public.resources (id INT PRIMARY KEY, kind authz.resource_kind NOT NULL,
       organization_id INT NOT NULL, parent_id INT, parent_kind authz.resource_kind,
       UNIQUE (organization_id, id), UNIQUE (organization_id, id, kind),
       CHECK ((kind = 'organization') = (parent_id IS NULL)),
       CHECK ((kind = 'organization') = (parent_kind IS NULL)),
       CHECK (kind = 'organization'
         OR (kind IN ('folder', 'project') AND parent_kind IN ('organization', 'folder'))
         OR (kind = 'ownable' AND parent_kind = 'project')),
       FOREIGN KEY (organization_id, parent_id, parent_kind)
         REFERENCES public.resources (organization_id, id, kind));
     CREATE TABLE public.grants (resource_id INT NOT NULL, organization_id INT NOT NULL,
       grantee_id TEXT NOT NULL, role authz.role NOT NULL, PRIMARY KEY (resource_id, grantee_id),
       FOREIGN KEY (organization_id, resource_id) REFERENCES public.resources (organization_id, id));
     CREATE TABLE public.installation_permissions (installation_id TEXT NOT NULL,
       organization_id INT NOT NULL, kind authz.resource_kind NOT NULL, max_role authz.role NOT NULL,
       PRIMARY KEY (organization_id, installation_id, kind));
     ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
     ALTER TABLE public.grants ENABLE ROW LEVEL SECURITY;
     ALTER TABLE public.installation_permissions ENABLE ROW LEVEL SECURITY;
     GRANT SELECT ON public.resources, public.grants, public.installation_permissions TO app;
     CREATE FUNCTION authz.acting_installation_id() RETURNS TEXT
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT NULLIF(current_setting('app.installation_id', true), '') $$;
     CREATE FUNCTION authz.capped_kinds(min_role authz.role)
       RETURNS TABLE (organization_id INT, kind authz.resource_kind)
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT permission.organization_id, permission.kind
         FROM public.installation_permissions permission
         WHERE permission.installation_id = (SELECT authz.acting_installation_id())
           AND permission.max_role >= min_role $$;
     CREATE FUNCTION authz.granted_resources(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT permission.resource_id FROM public.grants permission
         WHERE permission.grantee_id = current_setting('app.user_id', true)
           AND permission.role >= min_role
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (permission.organization_id, 'organization'::authz.resource_kind)
               IN (SELECT * FROM authz.capped_kinds('reader'))) $$;
     CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT resource.organization_id FROM public.resources resource
         WHERE resource.kind = 'organization'
           AND resource.id IN (SELECT authz.granted_resources(min_role))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (resource.organization_id, resource.kind)
               IN (SELECT * FROM authz.capped_kinds(min_role))) $$;
     CREATE FUNCTION authz.organization_resources_with(resource_kind authz.resource_kind)
       RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT resource.organization_id FROM public.resources resource
         WHERE resource.kind = 'organization'
           AND resource.id IN (SELECT authz.granted_resources('reader'))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (resource.organization_id, resource_kind)
               IN (SELECT * FROM authz.capped_kinds('reader'))) $$;
     CREATE FUNCTION authz.containers_with(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         WITH RECURSIVE reached (id) AS (
           SELECT granted.id FROM authz.granted_resources(min_role) granted (id)
           UNION
           SELECT child.id FROM reached JOIN public.resources child ON child.parent_id = reached.id
           WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM reached $$;
     CREATE FUNCTION authz.reached_with(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT reached.id FROM authz.containers_with(min_role) reached (id)
         UNION
         SELECT child.id FROM public.resources child
         WHERE child.parent_id IN (SELECT authz.containers_with(min_role)) $$;
     CREATE FUNCTION authz.residual_read_containers() RETURNS SETOF INT
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         WITH RECURSIVE containers (id) AS (
           SELECT resource.id FROM public.resources resource
           WHERE resource.id IN (SELECT authz.granted_resources('reader'))
             AND resource.kind IN ('folder', 'project', 'ownable')
           UNION
           SELECT child.id FROM containers
           JOIN public.resources child ON child.parent_id = containers.id
           WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM containers $$;
     CREATE FUNCTION authz.residual_read_reached() RETURNS SETOF INT
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT reached.id FROM authz.residual_read_containers() reached (id)
         UNION
         SELECT child.id FROM public.resources child
         WHERE child.parent_id IN (SELECT authz.residual_read_containers()) $$;
     CREATE FUNCTION authz.residual_read_resources() RETURNS SETOF INT
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT resource.id FROM public.resources resource
         WHERE resource.id IN (SELECT authz.residual_read_reached())
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (resource.organization_id, resource.kind)
               IN (SELECT * FROM authz.capped_kinds('reader'))) $$;
     CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT resource.id FROM public.resources resource
         WHERE resource.id IN (SELECT authz.reached_with(min_role))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (resource.organization_id, resource.kind)
               IN (SELECT * FROM authz.capped_kinds(min_role))) $$;
     CREATE FUNCTION authz.organizations_reaching(min_role authz.role) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         SELECT resource.organization_id FROM public.resources resource
         WHERE resource.id IN (SELECT authz.resources_with(min_role)) $$;
     ALTER FUNCTION authz.acting_installation_id() OWNER TO authz_owner;
     ALTER FUNCTION authz.capped_kinds(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.granted_resources(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.organizations_with(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.organization_resources_with(authz.resource_kind) OWNER TO authz_owner;
     ALTER FUNCTION authz.containers_with(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.reached_with(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.residual_read_containers() OWNER TO authz_owner;
     ALTER FUNCTION authz.residual_read_reached() OWNER TO authz_owner;
     ALTER FUNCTION authz.residual_read_resources() OWNER TO authz_owner;
     ALTER FUNCTION authz.resources_with(authz.role) OWNER TO authz_owner;
     ALTER FUNCTION authz.organizations_reaching(authz.role) OWNER TO authz_owner;
     REVOKE EXECUTE ON FUNCTION authz.granted_resources(authz.role),
       authz.containers_with(authz.role), authz.reached_with(authz.role),
       authz.residual_read_containers(), authz.residual_read_reached() FROM app;
     GRANT EXECUTE ON FUNCTION authz.acting_installation_id(), authz.capped_kinds(authz.role),
       authz.organizations_with(authz.role), authz.organization_resources_with(authz.resource_kind),
       authz.residual_read_resources(), authz.resources_with(authz.role),
       authz.organizations_reaching(authz.role) TO app;
     CREATE POLICY grants_select ON public.grants FOR SELECT TO app
       USING (grantee_id = current_setting('app.user_id', true));
     CREATE POLICY installation_permissions_select ON public.installation_permissions
       FOR SELECT TO app
       USING (installation_id = NULLIF(current_setting('app.installation_id', true), ''));
     CREATE POLICY resources_select ON public.resources FOR SELECT TO app
       USING ((kind = 'ownable'
           AND organization_id = ANY (ARRAY(SELECT authz.organization_resources_with('ownable'))))
         OR (kind IN ('organization', 'folder', 'project')
           AND organization_id = ANY (ARRAY(SELECT authz.organizations_with('reader')))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (organization_id, kind) IN (SELECT * FROM authz.capped_kinds('reader'))))
         OR id = ANY (ARRAY(SELECT authz.residual_read_resources())));";

/// The deployment [`FOLDED_RESOURCES`] is reported under, `app` reading
/// `authz.acting_installation_id()` as a request setting.
fn folded_deployment() -> Deployment {
    Deployment::default()
        .with_app_role("app")
        .with_request_setting("authz.acting_installation_id()")
        .expect("request setting parses")
}

/// The functions [`folded_resources_under`] reports under
/// [`folded_deployment`].
fn folded_resources(replaced: &[(&str, &str)]) -> Vec<String> {
    folded_resources_under(folded_deployment(), replaced)
}

/// The functions reported over [`FOLDED_RESOURCES`] under `deployment`
/// among those it walks with, with `written` in place of each `original`,
/// every replaced text written once.
fn folded_resources_under(deployment: Deployment, replaced: &[(&str, &str)]) -> Vec<String> {
    let mut sql = FOLDED_RESOURCES.to_owned();
    for (original, written) in replaced {
        assert_eq!(sql.matches(original).count(), 1, "{original}");
        sql = sql.replacen(original, written, 1);
    }
    exposed(deployment, &sql)
        .into_iter()
        .filter(|function| {
            [
                "resources_with",
                "organizations_reaching",
                "containers_with",
                "reached_with",
            ]
            .iter()
            .any(|helper| function.starts_with(helper))
        })
        .collect()
}

#[test]
fn a_read_of_resources_a_walk_over_one_table_finds_is_met_by_a_partitioned_read_policy() {
    assert_eq!(folded_resources(&[]), ["resources_with(authz.role)"]);
    assert_eq!(
        folded_resources(&[
            (
                "CREATE TABLE public.resources (",
                "CREATE TABLE public.organizations (id INT PRIMARY KEY);
     CREATE TABLE public.resources (",
            ),
            (
                "UNIQUE (organization_id, id), UNIQUE (organization_id, id, kind),",
                "UNIQUE (organization_id, id), UNIQUE (organization_id, id, kind),
       FOREIGN KEY (organization_id) REFERENCES public.organizations (id),",
            ),
        ]),
        ["resources_with(authz.role)"]
    );
}

#[test]
fn a_read_of_resources_a_walk_over_one_table_finds_beyond_its_read_policy_is_reported() {
    let unchecked: &[(&str, &str)] = &[
        (
            "CHECK ((kind = 'organization') = (parent_kind IS NULL)),",
            "",
        ),
        (
            "CHECK (kind = 'organization'
         OR (kind IN ('folder', 'project') AND parent_kind IN ('organization', 'folder'))
         OR (kind = 'ownable' AND parent_kind = 'project')),",
            "",
        ),
    ];
    let unvalidated: &[(&str, &str)] = &[
        (
            "CHECK ((kind = 'organization') = (parent_kind IS NULL)),",
            "",
        ),
        (
            "ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE public.resources ADD CONSTRAINT parent_kind_set
       CHECK ((kind = 'organization') = (parent_kind IS NULL)) NOT VALID;
     ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;",
        ),
    ];
    for replaced in [
        &[(
            "FOREIGN KEY (organization_id, parent_id, parent_kind)
         REFERENCES public.resources (organization_id, id, kind)",
            "FOREIGN KEY (parent_id) REFERENCES public.resources (id)",
        )],
        unchecked,
        unvalidated,
        &[(
            "JOIN public.resources child ON child.parent_id = containers.id
           WHERE child.kind IN ('folder', 'project')",
            "JOIN public.resources child ON child.parent_id = containers.id
           WHERE child.kind = 'folder'",
        )],
        &[(
            "WHERE resource.id IN (SELECT authz.residual_read_reached())",
            "WHERE resource.id IN (SELECT authz.residual_read_containers())",
        )],
        &[(
            "WHERE resource.id IN (SELECT authz.reached_with(min_role))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR (resource.organization_id, resource.kind)
               IN (SELECT * FROM authz.capped_kinds(min_role)))",
            "WHERE resource.id IN (SELECT authz.reached_with(min_role))",
        )],
    ] {
        assert_eq!(
            folded_resources(replaced),
            [
                "organizations_reaching(authz.role)",
                "resources_with(authz.role)"
            ],
            "{replaced:?}"
        );
    }
    assert_eq!(
        folded_resources(&[(
            "authz.residual_read_resources(), authz.resources_with(authz.role),",
            "authz.residual_read_resources(), authz.resources_with(authz.role),
               authz.containers_with(authz.role), authz.reached_with(authz.role),",
        )]),
        ["containers_with(authz.role)", "reached_with(authz.role)"]
    );
}

/// Whether `authz.organizations_reaching` is reported over
/// [`FOLDED_RESOURCES`] with each walk stepping past the children whose
/// kind is `skipped`, the walk the read reaches through called with
/// `'project'` and the one the read policy reaches through with `'folder'`.
fn skipping_reported(skipped: &str) -> bool {
    let sql = FOLDED_RESOURCES
        .replace(
            "containers_with(min_role authz.role)",
            "containers_with(skipped authz.resource_kind, min_role authz.role)",
        )
        .replace(
            "containers_with(authz.role)",
            "containers_with(authz.resource_kind, authz.role)",
        )
        .replace(
            "containers_with(min_role)",
            "containers_with('project', min_role)",
        )
        .replace(
            "residual_read_containers() RETURNS",
            "residual_read_containers(skipped authz.resource_kind) RETURNS",
        )
        .replace(
            "residual_read_containers() OWNER",
            "residual_read_containers(authz.resource_kind) OWNER",
        )
        .replace(
            "residual_read_containers(),",
            "residual_read_containers(authz.resource_kind),",
        )
        .replace(
            "residual_read_containers()",
            "residual_read_containers('folder')",
        )
        .replace(
            "WHERE child.kind IN ('folder', 'project')",
            &format!("WHERE child.kind IN ('folder', 'project') AND child.kind <> {skipped}"),
        );
    exposed(
        Deployment::default()
            .with_app_role("app")
            .with_request_setting("authz.acting_installation_id()")
            .expect("request setting parses"),
        &sql,
    )
    .iter()
    .any(|function| function.starts_with("organizations_reaching"))
}

#[test]
fn a_walk_whose_step_reads_a_parameter_is_not_met_by_a_walk_over_another_argument() {
    assert!(!skipping_reported("'project'"));
    assert!(skipping_reported("$1"));
}

/// The step of the walk over `item` at the end of [`FOLDED_RESOURCES`]'s
/// `containers_with` or `residual_read_containers`, capped by
/// `capped_kinds(cap)` unless no installation acts.
fn capped_step(item: &str, cap: &str) -> String {
    format!(
        "WHERE child.kind IN ('folder', 'project')
             AND ((SELECT authz.acting_installation_id()) IS NULL
               OR (child.organization_id, child.kind) IN (SELECT * FROM authz.capped_kinds({cap}))))
         SELECT id FROM {item} $$;"
    )
}

/// The functions [`folded_resources`] reports with the step of the walk the
/// read reaches through capped by `capped_kinds(read)` and the step of the
/// one the read policy reaches through by `capped_kinds(policy)`, each
/// unless no installation acts, and `app` also granted `EXECUTE` on the
/// functions `granted` lists.
fn capped_steps(read: &str, policy: &str, granted: &str) -> Vec<String> {
    let grants = "authz.residual_read_resources(), authz.resources_with(authz.role),";
    folded_resources(&[
        (
            "WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM reached $$;",
            &capped_step("reached", read),
        ),
        (
            "WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM containers $$;",
            &capped_step("containers", policy),
        ),
        (grants, &format!("{grants} {granted}")),
    ])
}

#[test]
fn a_walk_whose_step_tests_a_set_is_met_by_a_policy_walk_testing_a_set_within_it() {
    assert_eq!(
        capped_steps("min_role", "'reader'", ""),
        Vec::<String>::new()
    );
    assert_eq!(
        capped_steps("min_role", "'admin'", ""),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

#[test]
fn a_walk_whose_capped_step_reads_only_rows_the_read_policy_admits_confines_its_reads() {
    assert_eq!(
        capped_steps(
            "min_role",
            "'reader'",
            "authz.containers_with(authz.role), authz.reached_with(authz.role),"
        ),
        ["reached_with(authz.role)"]
    );
    assert_eq!(
        capped_steps(
            "min_role",
            "'admin'",
            "authz.containers_with(authz.role), authz.reached_with(authz.role),"
        ),
        [
            "containers_with(authz.role)",
            "organizations_reaching(authz.role)",
            "reached_with(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

const KIND_ARM: &str =
    "OR (organization_id, kind) IN (SELECT * FROM authz.capped_kinds('reader'))))";

const FOLDER_KIND_ARM: &str =
    "OR ((organization_id, kind) IN (SELECT * FROM authz.capped_kinds('reader'))
               AND (NOT path_has_folder
                 OR (organization_id, 'folder'::authz.resource_kind)
                   IN (SELECT * FROM authz.capped_kinds('reader'))))))";

/// `organizations_with` and `organization_resources_with`, the helpers
/// over organization rows alone, when reported over [`FOLDED_RESOURCES`]
/// with `columns` declared after `parent_kind`, `constraint` added after
/// its checks and the organization, folder and project arm of the read
/// policy also capping the folder of every row whose `path_has_folder`
/// holds.
fn folder_capped_organizations(columns: &str, constraint: &str) -> Vec<String> {
    let sql = FOLDED_RESOURCES
        .replacen(
            "parent_kind authz.resource_kind,",
            &format!("parent_kind authz.resource_kind, {columns},"),
            1,
        )
        .replacen(
            "ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;",
            &format!("{constraint} ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;"),
            1,
        )
        .replacen(KIND_ARM, FOLDER_KIND_ARM, 1);
    assert_eq!(sql.matches(FOLDER_KIND_ARM).count(), 1);
    exposed(
        Deployment::default()
            .with_app_role("app")
            .with_request_setting("authz.acting_installation_id()")
            .expect("request setting parses"),
        &sql,
    )
    .into_iter()
    .filter(|function| {
        ["organizations_with", "organization_resources_with"]
            .iter()
            .any(|helper| function.starts_with(helper))
    })
    .collect()
}

const GENERATED_FOLDER: &str = "parent_has_folder BOOLEAN NOT NULL DEFAULT FALSE,
       path_has_folder BOOLEAN GENERATED ALWAYS AS (kind = 'folder' OR parent_has_folder) STORED NOT NULL";

const ROOT_WITHOUT_FOLDER: &str = "ALTER TABLE public.resources ADD CONSTRAINT root_without_folder
       CHECK (kind <> 'organization' OR NOT parent_has_folder)";

#[test]
fn a_policy_condition_on_a_generated_column_holds_where_the_checks_force_it() {
    assert_eq!(
        folder_capped_organizations(GENERATED_FOLDER, &format!("{ROOT_WITHOUT_FOLDER};")),
        Vec::<String>::new()
    );
}

#[test]
fn a_policy_condition_on_a_column_nothing_forces_is_not_met() {
    let reported = [
        "organization_resources_with(authz.resource_kind)",
        "organizations_with(authz.role)",
    ];
    for (columns, constraint) in [
        ("path_has_folder BOOLEAN NOT NULL", String::new()),
        (GENERATED_FOLDER, String::new()),
        (
            GENERATED_FOLDER,
            format!("{ROOT_WITHOUT_FOLDER} NOT VALID;"),
        ),
        (
            "parent_has_folder BOOLEAN DEFAULT FALSE,
       path_has_folder BOOLEAN GENERATED ALWAYS AS (kind = 'folder' OR parent_has_folder) STORED",
            format!("{ROOT_WITHOUT_FOLDER};"),
        ),
    ] {
        assert_eq!(
            folder_capped_organizations(columns, &constraint),
            reported,
            "{columns} {constraint}"
        );
    }
}

const OWNABLE_ARM: &str =
    "AND organization_id = ANY (ARRAY(SELECT authz.organization_resources_with('ownable'))))";

const FOLDER_OWNABLE_ARM: &str =
    "AND organization_id = ANY (ARRAY(SELECT authz.organization_resources_with('ownable')))
           AND ((SELECT authz.acting_installation_id()) IS NULL
             OR ((organization_id, 'project'::authz.resource_kind)
                 IN (SELECT * FROM authz.capped_kinds('reader'))
               AND (NOT path_has_folder
                 OR (organization_id, 'folder'::authz.resource_kind)
                   IN (SELECT * FROM authz.capped_kinds('reader'))))))";

const PARENT_KEY: &str = "FOREIGN KEY (organization_id, parent_id, parent_kind)
         REFERENCES public.resources (organization_id, id, kind));";

const FOLDER_PARENT_KEY: &str = "UNIQUE (organization_id, id, kind, path_has_folder),
       FOREIGN KEY (organization_id, parent_id, parent_kind, parent_has_folder)
         REFERENCES public.resources (organization_id, id, kind, path_has_folder));";

/// The functions [`folded_resources_under`] reports under `deployment` with
/// each walk capping its step as [`capped_steps`] does, the read walk by its
/// own `min_role` and the read policy's by `'reader'`, `path_has_folder`
/// generated from `kind` and `parent_has_folder`, which the parent key
/// copies from the parent's `path_has_folder`, the read policy capping the
/// folder of every row whose `path_has_folder` holds and the project of
/// every ownable, and `authz_owner` owning the tables, so the helpers it
/// owns may read them, with `written` in place of each `original` of
/// `replaced` afterwards.
fn folder_capped_walks(deployment: Deployment, replaced: &[(&str, &str)]) -> Vec<String> {
    let columns = format!("parent_kind authz.resource_kind, {GENERATED_FOLDER},");
    let checked = format!(
        "{ROOT_WITHOUT_FOLDER};
     ALTER TABLE public.resources OWNER TO authz_owner;
     ALTER TABLE public.grants OWNER TO authz_owner;
     ALTER TABLE public.installation_permissions OWNER TO authz_owner;
     ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;"
    );
    let mut all = vec![
        (
            "WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM reached $$;",
            capped_step("reached", "min_role"),
        ),
        (
            "WHERE child.kind IN ('folder', 'project'))
         SELECT id FROM containers $$;",
            capped_step("containers", "'reader'"),
        ),
        ("parent_kind authz.resource_kind,", columns),
        (
            "ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;",
            checked,
        ),
        (PARENT_KEY, FOLDER_PARENT_KEY.to_owned()),
        (KIND_ARM, FOLDER_KIND_ARM.to_owned()),
        (OWNABLE_ARM, FOLDER_OWNABLE_ARM.to_owned()),
    ];
    all.extend(
        replaced
            .iter()
            .map(|(original, written)| (*original, (*written).to_owned())),
    );
    let all: Vec<(&str, &str)> = all
        .iter()
        .map(|(original, written)| (*original, written.as_str()))
        .collect();
    folded_resources_under(deployment, &all)
}

#[test]
fn a_policy_condition_every_step_of_a_walk_keeps_holds_of_every_row_it_reaches() {
    assert_eq!(
        folder_capped_walks(folded_deployment(), &[]),
        Vec::<String>::new()
    );
}

/// The replacements adding `authz.excluded()`, a set of values, and
/// leaving out of `authz.granted_resources` each grant whose `granted`
/// column holds one of them and out of `authz.residual_read_resources`
/// each row whose `residual` column does.
fn excluding(granted: &str, residual: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "CREATE FUNCTION authz.capped_kinds(min_role authz.role)",
            "CREATE FUNCTION authz.excluded() RETURNS SETOF INT
       LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$ SELECT 0 WHERE false $$;
     ALTER FUNCTION authz.excluded() OWNER TO authz_owner;
     CREATE FUNCTION authz.capped_kinds(min_role authz.role)"
                .to_owned(),
        ),
        (
            "AND permission.role >= min_role\n",
            format!(
                "AND permission.role >= min_role
           AND NOT ({granted} = ANY (ARRAY(SELECT authz.excluded())))\n"
            ),
        ),
        (
            "WHERE resource.id IN (SELECT authz.residual_read_reached())",
            format!(
                "WHERE resource.id IN (SELECT authz.residual_read_reached())
           AND NOT ({residual} = ANY (ARRAY(SELECT authz.excluded())))"
            ),
        ),
    ]
}

#[test]
fn a_seed_condition_on_columns_every_step_keeps_holds_of_every_row_it_reaches() {
    let excluded = excluding("permission.organization_id", "resource.organization_id");
    let seed_from_resources = (
        "SELECT granted.id FROM authz.granted_resources(min_role) granted (id)",
        "SELECT resource.id FROM public.resources resource
           WHERE resource.id IN (SELECT authz.granted_resources(min_role))
             AND ((SELECT authz.acting_installation_id()) IS NULL
               OR (resource.organization_id, resource.kind)
                 IN (SELECT * FROM authz.capped_kinds(min_role)))",
    );
    for seeded in [None, Some(seed_from_resources)] {
        let replaced: Vec<(&str, &str)> = excluded
            .iter()
            .map(|(original, written)| (*original, written.as_str()))
            .chain(seeded)
            .collect();
        assert_eq!(
            folder_capped_walks(folded_deployment(), &replaced),
            Vec::<String>::new(),
            "{seeded:?}"
        );
    }
}

#[test]
fn a_seed_condition_on_a_column_a_step_changes_is_not_met() {
    let excluded = excluding("permission.resource_id", "resource.id");
    let replaced: Vec<(&str, &str)> = excluded
        .iter()
        .map(|(original, written)| (*original, written.as_str()))
        .collect();
    assert_eq!(
        folder_capped_walks(folded_deployment(), &replaced),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

#[test]
fn a_policy_condition_a_step_of_a_walk_may_break_is_not_met() {
    for replaced in [
        (FOLDER_PARENT_KEY, PARENT_KEY),
        (
            GENERATED_FOLDER,
            "parent_has_folder BOOLEAN NOT NULL DEFAULT FALSE,
       path_has_folder BOOLEAN NOT NULL",
        ),
        (
            "OR (child.organization_id, child.kind) IN (SELECT * FROM authz.capped_kinds(min_role))",
            "OR (child.organization_id, 'project'::authz.resource_kind)
                 IN (SELECT * FROM authz.capped_kinds(min_role))",
        ),
    ] {
        assert_eq!(
            folder_capped_walks(folded_deployment(), &[replaced]),
            [
                "organizations_reaching(authz.role)",
                "resources_with(authz.role)"
            ],
            "{replaced:?}"
        );
    }
}

/// The replacements typing the acting installation as a `UUID` cast from
/// `app.installation_id`, a cast that raises on a setting holding anything
/// else.
const UUID_INSTALLATION: [(&str, &str); 4] = [
    (
        "installation_permissions (installation_id TEXT NOT NULL,",
        "installation_permissions (installation_id UUID NOT NULL,",
    ),
    (
        "acting_installation_id() RETURNS TEXT",
        "acting_installation_id() RETURNS UUID",
    ),
    (
        "SELECT NULLIF(current_setting('app.installation_id', true), '') $$;",
        "SELECT NULLIF(current_setting('app.installation_id', true), '')::UUID $$;",
    ),
    (
        "USING (installation_id = NULLIF(current_setting('app.installation_id', true), ''));",
        "USING (installation_id = NULLIF(current_setting('app.installation_id', true), '')::UUID);",
    ),
];

#[test]
fn a_policy_condition_casting_a_setting_requests_leave_typed_holds_of_every_row_a_walk_reaches() {
    let installation =
        SessionSetting::value("app.installation_id", SettingValue::Scalar(DataType::Uuid))
            .expect("setting is custom")
            .may_be_unset();
    let requests = Requests::new("app", ["app"], [installation]).expect("requests are declared");
    assert_eq!(
        folder_capped_walks(
            folded_deployment().with_requests(requests),
            &UUID_INSTALLATION
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_policy_condition_casting_a_setting_no_request_types_is_not_met() {
    assert_eq!(
        folder_capped_walks(folded_deployment(), &UUID_INSTALLATION),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

#[test]
fn a_policy_condition_split_into_more_label_cases_than_are_read_is_not_met() {
    assert_eq!(
        folder_capped_walks(
            folded_deployment(),
            &[(
                "'project', 'ownable');",
                "'project', 'ownable', 'k0', 'k1', 'k2', 'k3');"
            )]
        ),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

#[test]
fn a_policy_condition_that_may_raise_is_not_met() {
    assert_eq!(
        folder_capped_walks(
            folded_deployment(),
            &[
                ("USING ((kind = 'ownable'", "USING (((kind = 'ownable'"),
                (
                    "OR id = ANY (ARRAY(SELECT authz.residual_read_resources())));",
                    "OR id = ANY (ARRAY(SELECT authz.residual_read_resources())))
               AND 100 / organization_id > 0);"
                ),
            ]
        ),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)"
        ]
    );
}

/// The definers reported over `marks`, whose `folded` column is generated
/// from two others, under one policy for every command reading `using` of
/// the stored row and `check` of the written one, and `mark()` running
/// `statement` on the caller's rows where neither column holds.
fn generated_marks(using: &str, check: &str, statement: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE marks (id INT, owner TEXT, first BOOLEAN NOT NULL, second BOOLEAN NOT NULL,
               folded BOOLEAN GENERATED ALWAYS AS (first OR second) STORED NOT NULL);
             ALTER TABLE marks ENABLE ROW LEVEL SECURITY;
             GRANT SELECT, UPDATE, DELETE ON marks TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY own ON marks FOR ALL TO app
               USING (owner = current_setting('app.user_id', true){using})
               WITH CHECK (owner = current_setting('app.user_id', true){check});
             {}",
            writing_definer(
                "mark()",
                &format!(
                    "{statement} WHERE mark.owner = current_setting('app.user_id', true)
                       AND NOT mark.first AND NOT mark.second"
                ),
            )
        ),
    )
}

#[test]
fn a_generated_column_holds_as_generated_of_the_stored_row_only() {
    assert_eq!(
        generated_marks(" AND NOT folded", "", "DELETE FROM public.marks mark"),
        Vec::<String>::new()
    );
    assert_eq!(
        generated_marks(
            "",
            " AND NOT folded",
            "UPDATE public.marks mark SET second = TRUE"
        ),
        ["mark()"]
    );
}

/// Functions reported over `tables`, declaring `public.teams` and
/// `public.team_members`, and `definer`, the body of a function returning
/// the organizations of teams. A team and a member are visible in the
/// organizations of the caller's team memberships.
fn team_organizations(tables: &str, definer: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             {tables}
             ALTER TABLE public.teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.teams, public.team_members TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.member_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.organization_id FROM public.team_members member
                 WHERE member.user_id = current_setting('app.user_id', true) $$;
             CREATE POLICY team_members_select ON public.team_members FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
             CREATE POLICY teams_select ON public.teams FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
             CREATE FUNCTION authz.team_admin_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {definer} $$;"
        ),
    )
}

#[test]
fn a_composite_foreign_key_holds_its_other_columns_equal_once_a_key_is() {
    let tables = |keys: &str, organization: &str, reference: &str, more: &str| {
        format!(
            "CREATE TABLE public.teams (id INT NOT NULL, organization_id INT NOT NULL, {keys});
             CREATE TABLE public.team_members (team_id INT NOT NULL, organization_id INT {organization},
               user_id TEXT NOT NULL, admin BOOLEAN NOT NULL{reference});
             {more}"
        )
    };
    let keys = "PRIMARY KEY (id), UNIQUE (organization_id, id)";
    let reference = ",
        FOREIGN KEY (organization_id, team_id) REFERENCES public.teams (organization_id, id)";
    let joined = "SELECT team.organization_id FROM public.teams team
        JOIN public.team_members member ON member.team_id = team.id
        WHERE member.user_id = current_setting('app.user_id', true) AND member.admin";
    let listed = "SELECT team.organization_id FROM public.teams team, public.team_members member
        WHERE member.team_id = team.id
          AND member.user_id = current_setting('app.user_id', true) AND member.admin";
    let found = "SELECT team.organization_id FROM public.teams team
        WHERE team.id IN (SELECT member.team_id FROM public.team_members member
          WHERE member.user_id = current_setting('app.user_id', true) AND member.admin)";
    let full = format!("{reference} MATCH FULL");
    let deferrable = format!("{reference} DEFERRABLE");
    let unvalidated = "ALTER TABLE public.team_members ADD FOREIGN KEY (organization_id, team_id)
        REFERENCES public.teams (organization_id, id) NOT VALID;";
    let inherited = "CREATE TABLE public.archived_teams () INHERITS (public.teams);";
    let unbound = [
        tables(keys, "", reference, ""),
        tables(keys, "NOT NULL", &deferrable, ""),
        tables(keys, "NOT NULL", "", ""),
        tables(keys, "NOT NULL", "", unvalidated),
        tables(keys, "NOT NULL", reference, inherited),
        tables(
            "PRIMARY KEY (organization_id, id)",
            "NOT NULL",
            reference,
            "",
        ),
        tables(
            "PRIMARY KEY (id) DEFERRABLE, UNIQUE (organization_id, id)",
            "NOT NULL",
            reference,
            "",
        ),
    ];
    let written = joined.replace(
        "ON member.team_id = team.id",
        "ON member.team_id = team.id AND member.organization_id = team.organization_id",
    );
    for schema in &unbound {
        assert_eq!(
            team_organizations(schema, &written),
            Vec::<String>::new(),
            "{schema}"
        );
    }
    for definer in [joined, listed, found] {
        for schema in [
            tables(keys, "NOT NULL", reference, ""),
            tables(keys, "", &full, ""),
        ] {
            assert_eq!(
                team_organizations(&schema, definer),
                Vec::<String>::new(),
                "{schema} {definer}"
            );
        }
        for schema in &unbound {
            assert_eq!(
                team_organizations(schema, definer),
                ["team_admin_organizations()"],
                "{schema} {definer}"
            );
        }
    }
}

/// Functions reported over teams visible in the organizations of the
/// caller's active memberships, with `administered` the body of
/// `authz.administered_teams()`, then `owned`, and a definer returning the
/// organizations of the teams in its set.
fn administered_by_members(administered: &str, owned: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE ROLE auditor NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE public.teams (id INT PRIMARY KEY, organization_id INT NOT NULL,
               UNIQUE (organization_id, id));
             CREATE TABLE public.memberships (organization_id INT NOT NULL, user_id TEXT NOT NULL,
               active BOOLEAN NOT NULL, PRIMARY KEY (organization_id, user_id));
             CREATE TABLE public.team_members (team_id INT NOT NULL, organization_id INT NOT NULL,
               user_id TEXT NOT NULL, admin BOOLEAN NOT NULL,
               PRIMARY KEY (organization_id, team_id, user_id),
               FOREIGN KEY (organization_id, team_id) REFERENCES public.teams (organization_id, id),
               FOREIGN KEY (organization_id, user_id)
                 REFERENCES public.memberships (organization_id, user_id));
             ALTER TABLE public.teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.teams, public.memberships, public.team_members TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.member_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT membership.organization_id FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true)
                   AND membership.active $$;
             CREATE POLICY memberships_select ON public.memberships FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
             CREATE POLICY team_members_select ON public.team_members FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
             CREATE POLICY teams_select ON public.teams FOR SELECT TO app
               USING (organization_id = ANY (ARRAY(SELECT authz.member_organizations())));
             CREATE FUNCTION authz.administered_teams() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {administered} $$;
             {owned}
             CREATE FUNCTION authz.team_admin_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.organization_id FROM public.teams team
                 WHERE team.id IN (SELECT authz.administered_teams()) $$;"
        ),
    )
    .into_iter()
    .filter(|function| function == "team_admin_organizations()")
    .collect()
}

#[test]
fn a_callee_arm_carries_the_rows_its_joins_bind() {
    let administered = |join: &str, on: &str, active: &str| {
        format!(
            "SELECT member.team_id FROM public.team_members member
             {join} public.memberships membership ON membership.organization_id = member.organization_id{on}
             WHERE member.user_id = current_setting('app.user_id', true)
               AND member.admin{active}"
        )
    };
    let user = " AND membership.user_id = member.user_id";
    let active = " AND membership.active";
    let stated = "SELECT member.team_id FROM public.team_members member
        WHERE member.user_id = current_setting('app.user_id', true)
          AND member.organization_id IN (SELECT * FROM authz.member_organizations())";
    for declared in [administered("JOIN", user, active), stated.to_owned()] {
        assert_eq!(
            administered_by_members(&declared, ""),
            Vec::<String>::new(),
            "{declared}"
        );
    }
    let audited = "ALTER FUNCTION authz.administered_teams() OWNER TO auditor;";
    for (declared, owned) in [
        (administered("JOIN", user, ""), ""),
        (administered("JOIN", "", active), ""),
        (administered("LEFT JOIN", user, ""), ""),
        (administered("JOIN", user, active), audited),
    ] {
        assert_eq!(
            administered_by_members(&declared, owned),
            ["team_admin_organizations()"],
            "{declared} {owned}"
        );
    }
}

#[test]
fn every_arm_of_a_helper_carries_its_filter_or_none_does() {
    let excluded = "member.organization_id IN (SELECT authz.member_organizations())
        AND NOT (member.organization_id = ANY (ARRAY(SELECT authz.blocked())))";
    let reported = |teams_body: &str| {
        exposed_over_teams(
            &teams(TEAM_KEYS, ""),
            "authz.listed_organizations()",
            &format!(
                "SET check_function_bodies = false;
                 CREATE FUNCTION authz.listed_teams() RETURNS SETOF UUID
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT team_id FROM public.team_members WHERE admin $$;
                 CREATE OR REPLACE FUNCTION authz.listed_teams() RETURNS SETOF UUID
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {teams_body} $$;
                 CREATE FUNCTION authz.listed_organizations() RETURNS SETOF UUID
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT team.organization_id FROM public.teams team
                     WHERE team.id IN (SELECT authz.listed_teams()) $$;"
            ),
        )
    };
    let admin = format!(
        "SELECT member.team_id FROM public.team_members member WHERE member.admin AND {excluded}"
    );
    let own = format!(
        "SELECT member.team_id FROM public.team_members member
         WHERE member.user_id = authz.caller_id() AND {excluded}"
    );
    assert_eq!(
        reported(&format!("{admin} UNION {own}")),
        Vec::<String>::new()
    );
    for body in [
        format!("{admin} UNION VALUES ('00000000-0000-0000-0000-000000000000'::uuid)"),
        format!("{admin} UNION SELECT listed FROM authz.listed_teams() listed"),
        format!("{admin} UNION SELECT missing.team_id FROM public.missing_members missing"),
    ] {
        assert_eq!(reported(&body), ["listed_organizations()"], "{body}");
    }
    for body in [
        format!("{admin} UNION SELECT member.team_id FROM public.team_members member"),
        format!("{admin} UNION SELECT nobody.team_id FROM public.team_members member"),
        format!("{admin}; {own}"),
        "not a SQL statement".to_owned(),
    ] {
        assert_eq!(
            reported(&body),
            ["listed_organizations()", "listed_teams()"],
            "{body}"
        );
    }
}

#[test]
fn a_joined_row_meeting_a_helpers_whole_filter_proves_the_helpers_set() {
    let variants = "
        CREATE FUNCTION authz.inactive_teams() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT member.team_id FROM public.team_members member
            JOIN public.memberships membership
              ON membership.organization_id = member.organization_id AND membership.user_id = member.user_id
            WHERE member.user_id = authz.caller_id() AND member.admin
              AND NOT (member.organization_id = ANY (ARRAY(SELECT authz.blocked()))) $$;
        CREATE FUNCTION authz.left_joined_teams() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT member.team_id FROM public.team_members member
            LEFT JOIN public.memberships membership
              ON membership.organization_id = member.organization_id AND membership.user_id = member.user_id
              AND membership.active
            WHERE member.user_id = authz.caller_id() AND member.admin
              AND NOT (member.organization_id = ANY (ARRAY(SELECT authz.blocked()))) $$;";
    let unrelated = "authz.team_admin_organizations()";
    assert_eq!(
        exposed_over_teams(&teams(TEAM_KEYS, ""), unrelated, variants),
        ["inactive_teams()", "left_joined_teams()"]
    );
    assert_eq!(
        exposed_over_teams(
            &format!(
                "{}ALTER FUNCTION authz.member_organizations() OWNER TO auditor;",
                teams(TEAM_KEYS, "")
            ),
            unrelated,
            variants
        ),
        [
            "administered_teams()",
            "inactive_teams()",
            "left_joined_teams()"
        ]
    );
    for partial in [
        "FROM ONLY public.memberships membership",
        "FROM public.memberships membership TABLESAMPLE SYSTEM (10)",
    ] {
        assert_eq!(
            exposed_over_teams(
                &teams(TEAM_KEYS, "").replace("FROM public.memberships membership", partial),
                unrelated,
                variants
            ),
            [
                "administered_teams()",
                "inactive_teams()",
                "left_joined_teams()"
            ],
            "{partial}"
        );
    }
}

/// Grantees of three kinds, each user and organization pinned to its kind
/// by a key closed with `deferral`, with a helper yielding the caller, the
/// grantee standing for everyone and the caller's organizations.
fn grantees(deferral: &str) -> String {
    format!(
        "CREATE ROLE app NOLOGIN;
         CREATE SCHEMA authz;
         CREATE TYPE authz.grantee_kind AS ENUM ('user', 'organization', 'everyone');
         CREATE TABLE grantees (id UUID PRIMARY KEY, kind authz.grantee_kind NOT NULL, UNIQUE (id, kind));
         CREATE TABLE users (id UUID PRIMARY KEY,
           kind authz.grantee_kind GENERATED ALWAYS AS ('user'::authz.grantee_kind) STORED NOT NULL,
           FOREIGN KEY (id, kind) REFERENCES grantees (id, kind){deferral});
         CREATE TABLE organizations (id UUID PRIMARY KEY,
           kind authz.grantee_kind GENERATED ALWAYS AS ('organization'::authz.grantee_kind) STORED NOT NULL,
           FOREIGN KEY (id, kind) REFERENCES grantees (id, kind){deferral});
         CREATE TABLE memberships (organization_id UUID NOT NULL REFERENCES organizations (id),
           user_id UUID NOT NULL REFERENCES users (id), active BOOLEAN NOT NULL,
           PRIMARY KEY (organization_id, user_id));
         CREATE TABLE grants (resource_id UUID NOT NULL, organization_id UUID NOT NULL,
           grantee_id UUID NOT NULL REFERENCES grantees (id));
         ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON memberships TO app;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
         CREATE FUNCTION authz.caller_id() RETURNS UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
         CREATE FUNCTION authz.member_organizations() RETURNS SETOF UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT membership.organization_id FROM public.memberships membership
             WHERE membership.user_id = authz.caller_id() AND membership.active $$;
         CREATE FUNCTION authz.caller_grantees() RETURNS SETOF UUID
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             WITH RECURSIVE reached (id) AS (
               SELECT grantee.id FROM public.grantees grantee
               WHERE grantee.id = authz.caller_id() AND grantee.kind = 'user'
               UNION
               SELECT grantee.id FROM public.grantees grantee WHERE grantee.kind = 'everyone'
               UNION
               SELECT organization FROM authz.member_organizations() organization
             )
             SELECT id FROM reached $$;
         CREATE POLICY memberships_select ON memberships FOR SELECT TO app
           USING (user_id = (SELECT authz.caller_id()));"
    )
}

#[test]
fn a_helper_arm_whose_kind_the_keys_rule_out_drops_from_its_set() {
    let functions = "
        CREATE FUNCTION authz.listed_grantees() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT id FROM public.grantees WHERE id = authz.caller_id()
            UNION SELECT id FROM public.grantees WHERE kind = 'user' $$;
        CREATE FUNCTION authz.granted_resources() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT permission.resource_id FROM public.grants permission
            WHERE permission.grantee_id IN (SELECT authz.caller_grantees())
              AND NOT EXISTS (
                SELECT 1 FROM public.memberships membership
                WHERE membership.organization_id = permission.organization_id
                  AND membership.user_id = permission.grantee_id AND NOT membership.active) $$;
        CREATE FUNCTION authz.granted_to_listed() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT permission.resource_id FROM public.grants permission
            WHERE permission.grantee_id IN (SELECT authz.listed_grantees())
              AND NOT EXISTS (
                SELECT 1 FROM public.memberships membership
                WHERE membership.organization_id = permission.organization_id
                  AND membership.user_id = permission.grantee_id AND NOT membership.active) $$;";
    let app = || Deployment::default().with_app_role("app");
    assert_eq!(
        exposed(app(), &format!("{}{functions}", grantees(""))),
        ["granted_to_listed()"]
    );
    assert_eq!(
        exposed(
            app(),
            &format!("{}{functions}", grantees(" DEFERRABLE INITIALLY DEFERRED"))
        ),
        ["granted_resources()", "granted_to_listed()"]
    );
    let text_kinds = |user: &str| {
        grantees("")
            .replace("kind authz.grantee_kind", "kind TEXT")
            .replace("('user'::authz.grantee_kind)", user)
            .replace(
                "('organization'::authz.grantee_kind)",
                "('organization'::TEXT)",
            )
    };
    assert_eq!(
        exposed(
            app(),
            &format!("{}{functions}", text_kinds("('user'::TEXT)"))
        ),
        ["granted_to_listed()"]
    );
    let everyone = "grantee.kind = 'everyone'";
    for (kinds, reported) in [
        ("grantee.kind = ('everyone')", &["granted_to_listed()"][..]),
        (
            "grantee.kind IN ('everyone', 'organization')",
            &["granted_to_listed()"],
        ),
        (
            "grantee.kind IN ('everyone', 'user')",
            &["granted_resources()", "granted_to_listed()"],
        ),
    ] {
        assert_eq!(
            exposed(
                app(),
                &format!("{}{functions}", grantees("").replace(everyone, kinds))
            ),
            reported,
            "{kinds}"
        );
    }
    assert_eq!(
        exposed(
            app(),
            &format!(
                "{}ALTER TABLE grantees ADD FOREIGN KEY (id) REFERENCES grantees (id);{functions}",
                grantees("")
            )
        ),
        ["granted_to_listed()"]
    );
    for schema in [
        text_kinds("('useridx'::VARCHAR(4))"),
        format!(
            "{}CREATE TABLE guest_grantees () INHERITS (grantees);",
            grantees("")
        ),
    ] {
        assert_eq!(
            exposed(app(), &format!("{schema}{functions}")),
            ["granted_resources()", "granted_to_listed()"],
            "{schema}"
        );
    }
}

#[test]
fn a_validated_check_pins_a_not_null_kind_as_a_generated_one_does() {
    let functions = "
        CREATE FUNCTION authz.granted_resources() RETURNS SETOF UUID
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT permission.resource_id FROM public.grants permission
            WHERE permission.grantee_id IN (SELECT authz.caller_grantees())
              AND NOT EXISTS (
                SELECT 1 FROM public.memberships membership
                WHERE membership.organization_id = permission.organization_id
                  AND membership.user_id = permission.grantee_id AND NOT membership.active) $$;";
    let checked = |user: &str| {
        format!(
            "{}{functions}",
            grantees("")
                .replace(
                    "GENERATED ALWAYS AS ('organization'::authz.grantee_kind) STORED NOT NULL",
                    "NOT NULL DEFAULT 'organization' CHECK (kind = 'organization')",
                )
                .replace(
                    "GENERATED ALWAYS AS ('user'::authz.grantee_kind) STORED NOT NULL",
                    user,
                )
        )
    };
    let app = || Deployment::default().with_app_role("app");
    let added = format!(
        "{}ALTER TABLE users ADD CONSTRAINT user_kind CHECK (kind = 'user') NOT VALID;",
        checked("NOT NULL")
    );
    assert_eq!(exposed(app(), &added), ["granted_resources()"]);
    assert_eq!(
        exposed(
            app(),
            &format!("{added}ALTER TABLE users VALIDATE CONSTRAINT user_kind;")
        ),
        Vec::<String>::new()
    );
    for (user, reported) in [
        ("NOT NULL DEFAULT 'user' CHECK (kind = 'user')", &[][..]),
        ("NOT NULL CHECK ('user' = kind)", &[]),
        ("NOT NULL CHECK (kind IN ('user'))", &[]),
        (
            "NOT NULL, CHECK ((kind = 'user'::authz.grantee_kind) AND id IS NOT NULL)",
            &[],
        ),
        (
            "DEFAULT 'user' CHECK (kind = 'user')",
            &["granted_resources()"],
        ),
        (
            "NOT NULL CHECK (kind = 'user' OR id IS NULL)",
            &["granted_resources()"],
        ),
        (
            "NOT NULL CHECK (kind IN ('user', 'organization'))",
            &["granted_resources()"],
        ),
        (
            "NOT NULL, CHECK (kind = 'user') NOT ENFORCED",
            &["granted_resources()"],
        ),
        ("NOT NULL", &["granted_resources()"]),
    ] {
        assert_eq!(exposed(app(), &checked(user)), reported, "{user}");
    }
}

#[test]
fn a_strict_helper_a_policy_calls_with_null_admits_no_witnessed_row() {
    let reported = |strict: &str, default: &str, argument: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "{ORGANIZATIONS}
                 CREATE FUNCTION authz.founded_with(min_role authz.role{default}) RETURNS SETOF INT
                   LANGUAGE sql STABLE {strict} SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {FOUNDED} $$;
                 CREATE FUNCTION authz.founded_list() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {FOUNDED} $$;
                 CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
                   USING (id = ANY (ARRAY(SELECT authz.founded_with({argument}))));"
            ),
        )
    };
    for (strict, default, argument) in [("STRICT", "", "NULL"), ("STRICT", " DEFAULT NULL", "")] {
        assert_eq!(
            reported(strict, default, argument),
            ["founded_list()", "founded_with(authz.role)"],
            "{default} {argument}"
        );
    }
    assert_eq!(reported("STRICT", "", "'reader'"), Vec::<String>::new());
    assert_eq!(reported("", "", "NULL"), Vec::<String>::new());
}

const ROLE_SETS: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE SCHEMA authz;
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE TABLE resources (id INT PRIMARY KEY, role_floor authz.role);
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON resources TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
      AS $$ SELECT 1 WHERE min_role IN ('reader', 'writer', 'admin') $$;
    CREATE POLICY readable_resources ON resources FOR SELECT TO app
      USING (id = ANY (ARRAY(SELECT authz.resources_with('reader'))));";

/// Functions reported over [`ROLE_SETS`] and `sql` under `deployment`.
fn exposed_over_role_sets(deployment: Deployment, sql: &str) -> Vec<String> {
    exposed(
        deployment.with_app_role("app"),
        &format!("{ROLE_SETS}{sql}"),
    )
}

/// `deployment` declaring each set `within` lists within the next one.
fn nested(deployment: Deployment, within: &[&str]) -> Deployment {
    within.windows(2).fold(deployment, |deployment, pair| {
        deployment
            .with_set_within(pair[0], pair[1])
            .expect("both sets parse")
    })
}

fn role_ladder() -> Deployment {
    nested(
        Deployment::default(),
        &[
            "authz.resources_with('admin')",
            "authz.resources_with('writer')",
            "authz.resources_with('reader')",
        ],
    )
}

#[test]
fn an_enum_parameter_confines_when_every_label_is_within_the_policys_set() {
    let functions = "
        CREATE FUNCTION named_reach(min_role authz.role) RETURNS SETOF INT
          LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.id IN (SELECT authz.resources_with(min_role)) $$;
        CREATE FUNCTION qualified_reach(min_role authz.role) RETURNS SETOF INT
          LANGUAGE sql STABLE RETURNS NULL ON NULL INPUT SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.id = ANY (ARRAY(SELECT authz.resources_with(qualified_reach.min_role))) $$;
        CREATE FUNCTION positional_reach(authz.role) RETURNS SETOF INT
          LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.id IN (SELECT authz.resources_with($1)) $$;";
    assert_eq!(
        exposed_over_role_sets(Deployment::default(), functions),
        [
            "named_reach(authz.role)",
            "positional_reach(authz.role)",
            "qualified_reach(authz.role)"
        ]
    );
    assert_eq!(
        exposed_over_role_sets(role_ladder(), functions),
        Vec::<String>::new()
    );
}

#[test]
fn a_null_parameter_confines_only_through_a_strict_function() {
    let lenient = "
        CREATE FUNCTION lenient_reach(min_role authz.role) RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.id IN (SELECT authz.resources_with(min_role)) $$;";
    assert_eq!(
        exposed_over_role_sets(role_ladder(), lenient),
        ["lenient_reach(authz.role)"]
    );
    let strict_helper = format!(
        "{}{lenient}",
        "CREATE FUNCTION authz.strict_resources_with(min_role authz.role) RETURNS SETOF INT
           LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT 1 $$;"
    )
    .replace(
        "SELECT authz.resources_with(min_role)) $$",
        "SELECT authz.strict_resources_with(min_role)) $$",
    );
    assert_eq!(
        exposed_over_role_sets(role_ladder(), &strict_helper),
        ["lenient_reach(authz.role)"]
    );
    assert_eq!(
        exposed_over_role_sets(
            nested(
                role_ladder(),
                &[
                    "authz.strict_resources_with('admin')",
                    "authz.strict_resources_with('writer')",
                    "authz.strict_resources_with('reader')",
                    "authz.resources_with('reader')",
                ],
            ),
            &strict_helper,
        ),
        Vec::<String>::new()
    );
}

/// [`role_ladder`] declaring `authz.audience_resources_with(r, audiences)`
/// within `authz.resources_with(r)` for every role `r` and each value of
/// `audiences`.
fn audience_ladder(audiences: &[&str]) -> Deployment {
    let mut deployment = role_ladder();
    for role in ["admin", "writer", "reader"] {
        for value in audiences {
            deployment = deployment
                .with_set_within(
                    &format!("authz.audience_resources_with('{role}', {value})"),
                    &format!("authz.resources_with('{role}')"),
                )
                .expect("both sets parse");
        }
    }
    deployment
}

#[test]
fn a_boolean_parameter_confines_when_both_values_are_within_the_policys_set() {
    let functions = "
        CREATE FUNCTION authz.audience_resources_with(min_role authz.role, audiences BOOLEAN)
          RETURNS SETOF INT LANGUAGE sql STABLE STRICT SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
        CREATE FUNCTION audience_reach(min_role authz.role, audiences BOOLEAN) RETURNS SETOF INT
          LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT resource.id FROM public.resources resource
            WHERE resource.id IN (SELECT authz.audience_resources_with(min_role, audiences)) $$;";
    assert_eq!(
        exposed_over_role_sets(audience_ladder(&["true", "false"]), functions),
        Vec::<String>::new()
    );
    assert_eq!(
        exposed_over_role_sets(audience_ladder(&["true"]), functions),
        ["audience_reach(authz.role, BOOLEAN)"]
    );
}

#[test]
fn a_parameter_confines_nothing_unless_it_is_an_enum_no_column_shadows() {
    assert_eq!(
        exposed_over_role_sets(
            role_ladder(),
            "CREATE FUNCTION shadowed_reach(role_floor authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.resources_with(role_floor)) $$;
             CREATE FUNCTION text_reach(min_role TEXT) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.resources_with(min_role::authz.role)) $$;"
        ),
        ["shadowed_reach(authz.role)", "text_reach(TEXT)"]
    );
}

/// `resources` whose permissive read policies admit the rows of two sets,
/// with a third set holding both, every set's helper executable by `app`.
const SPLIT_READS: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE SCHEMA authz;
    CREATE TABLE resources (id INT PRIMARY KEY, hidden BOOLEAN NOT NULL);
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON resources TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION authz.owned_resources() RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
    CREATE FUNCTION authz.shared_resources() RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 2 $$;
    CREATE FUNCTION authz.readable_resources() RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 UNION SELECT 2 $$;
    CREATE POLICY owned ON resources FOR SELECT TO app
      USING (id IN (SELECT authz.owned_resources()));
    CREATE POLICY shared ON resources FOR SELECT TO app
      USING (id IN (SELECT authz.shared_resources()));
    CREATE FUNCTION readable_reach() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT resource.id FROM public.resources resource
        WHERE resource.id IN (SELECT authz.readable_resources()) $$;";

/// Functions reported over [`SPLIT_READS`] and `sql`, with the rows of
/// `authz.readable_resources()` declared readable when `declared` is set.
fn exposed_over_split_reads(declared: bool, sql: &str) -> Vec<String> {
    let deployment = Deployment::default().with_app_role("app");
    let deployment = if declared {
        deployment
            .with_readable_rows(
                "public",
                "resources",
                "id IN (SELECT authz.readable_resources())",
            )
            .expect("the readable rows condition parses")
    } else {
        deployment
    };
    exposed(deployment, &format!("{SPLIT_READS}{sql}"))
}

#[test]
fn rows_declared_readable_confine_a_read_no_single_policy_admits() {
    assert_eq!(exposed_over_split_reads(false, ""), ["readable_reach()"]);
    assert_eq!(exposed_over_split_reads(true, ""), Vec::<String>::new());
}

#[test]
fn rows_declared_readable_still_meet_the_restrictive_policies() {
    assert_eq!(
        exposed_over_split_reads(
            true,
            "CREATE POLICY shown ON resources AS RESTRICTIVE FOR SELECT TO app USING (NOT hidden);"
        ),
        ["readable_reach()"]
    );
}

#[test]
fn rows_declared_readable_confine_no_write() {
    assert_eq!(
        exposed_over_split_reads(
            true,
            "GRANT DELETE ON resources TO app;
             CREATE POLICY removable ON resources FOR DELETE TO app
               USING (id IN (SELECT authz.owned_resources()));
             CREATE FUNCTION readable_removal() RETURNS VOID
               LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 DELETE FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.readable_resources()) $$;"
        ),
        ["readable_removal()"]
    );
}

const ALLOWED: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE ROLE owner NOLOGIN BYPASSRLS;
    CREATE SCHEMA authz;
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE TABLE resources (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, role authz.role NOT NULL);
    CREATE TABLE listed_ids (id TEXT);
    CREATE FUNCTION authz.allowed(min_role authz.role) RETURNS SETOF TEXT
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT resource.id FROM public.resources resource
        WHERE resource.user_id = current_setting('app.user_id', true) AND resource.role >= min_role $$;
    CREATE FUNCTION authz.listed() RETURNS SETOF TEXT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT listed.id FROM public.listed_ids listed $$;
    ALTER FUNCTION authz.allowed(authz.role) OWNER TO owner;
    ALTER FUNCTION authz.listed() OWNER TO owner;
    REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA authz FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION authz.allowed(authz.role), authz.listed() TO app;
    GRANT USAGE ON SCHEMA authz TO app;
    GRANT SELECT ON resources TO app, owner;
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;";

/// Functions reported over [`ALLOWED`], the `helpers` declared after it, the
/// read policy of `resources` admitting rows under `admitted`, and a definer
/// `visible` per body of `bodies`, each executable by `app` alone and named
/// after its position.
fn reported_over_allowed(helpers: &str, admitted: &str, bodies: &[&str]) -> Vec<String> {
    use std::fmt::Write;
    let mut sql = format!(
        "{ALLOWED}{helpers}
         CREATE POLICY resources_select ON resources FOR SELECT TO app USING ({admitted});"
    );
    for (position, body) in bodies.iter().enumerate() {
        write!(
            sql,
            "CREATE FUNCTION authz.visible_{position}(min_role authz.role) RETURNS SETOF TEXT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ {body} $$;
             ALTER FUNCTION authz.visible_{position}(authz.role) OWNER TO owner;
             REVOKE EXECUTE ON FUNCTION authz.visible_{position}(authz.role) FROM PUBLIC;
             GRANT EXECUTE ON FUNCTION authz.visible_{position}(authz.role) TO app;"
        )
        .expect("a `String` takes every write");
    }
    exposed(Deployment::default().with_app_role("app"), &sql)
}

const GRANTED_ROWS: &str = "id IN (SELECT authz.allowed('reader'))";

#[test]
fn a_set_tested_through_a_with_item_reads_as_the_items_set() {
    let tested = "SELECT resource.id FROM public.resources resource
                  WHERE resource.id IN (SELECT * FROM granted)";
    assert_eq!(
        reported_over_allowed(
            "",
            GRANTED_ROWS,
            &[
                &format!("WITH granted AS MATERIALIZED (SELECT authz.allowed(min_role)) {tested}"),
                &format!("WITH granted AS (SELECT authz.allowed(min_role)) {tested}"),
                &format!("WITH granted AS (SELECT authz.allowed('reader')) {tested}"),
                &format!("WITH granted AS (SELECT * FROM authz.allowed(min_role)) {tested}"),
                &format!("WITH granted (id) AS (SELECT authz.allowed(min_role)) {tested}"),
                &format!(
                    "WITH granted AS (SELECT authz.allowed(min_role)), unused AS (SELECT 1)
                 SELECT tested.id FROM ({tested}) tested"
                ),
            ]
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_with_item_yielding_another_set_or_rows_confines_nothing() {
    let tested = "SELECT resource.id FROM public.resources resource
                  WHERE resource.id IN (SELECT * FROM granted)";
    assert_eq!(
        reported_over_allowed(
            "",
            GRANTED_ROWS,
            &[
                &format!("WITH granted AS (SELECT authz.listed()) {tested}"),
                &format!(
                    "WITH granted AS (SELECT authz.allowed(min_role)
                   UNION SELECT authz.listed()) {tested}"
                ),
                "WITH granted AS (SELECT authz.allowed(min_role)) SELECT resource.id
             FROM public.resources resource
             WHERE resource.id IN (WITH granted AS (SELECT authz.listed())
               SELECT * FROM granted)",
                "WITH granted AS (SELECT authz.allowed(min_role)) SELECT resource.id
             FROM public.resources resource
             WHERE resource.id IN (SELECT * FROM granted LIMIT 1 OFFSET 0)
               OR resource.id IN (SELECT * FROM (WITH granted AS (SELECT authz.listed())
                 SELECT * FROM granted) listed)",
                &format!(
                    "WITH listed AS (SELECT authz.listed()), granted AS (SELECT * FROM listed)
                 {tested}"
                ),
                "WITH granted (id) AS (SELECT authz.allowed(min_role)),
               listed (id) AS (SELECT authz.listed())
             SELECT resource.id FROM public.resources resource
             WHERE resource.id IN (SELECT * FROM granted NATURAL FULL JOIN listed)",
                "WITH granted AS (SELECT authz.listed()) SELECT resource.id
             FROM public.resources resource
             WHERE resource.id IN (SELECT DISTINCT * FROM granted)",
            ]
        ),
        [
            "visible_0(authz.role)",
            "visible_1(authz.role)",
            "visible_2(authz.role)",
            "visible_3(authz.role)",
            "visible_4(authz.role)",
            "visible_5(authz.role)",
            "visible_6(authz.role)"
        ]
    );
}

#[test]
fn a_row_read_through_a_with_items_set_meets_the_conditions_it_was_drawn_under() {
    assert_eq!(
        reported_over_allowed(
            "",
            "user_id = current_setting('app.user_id', true)",
            &[
                "SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT * FROM authz.allowed(min_role))",
                "WITH granted AS MATERIALIZED (SELECT * FROM authz.allowed(min_role))
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT * FROM granted)",
            ]
        ),
        Vec::<String>::new()
    );
}

/// A definer per spelling of a row of `resources` joined by `user_id` to a
/// row whose `id` lies in the set of `granting`, directly, through a derived
/// table and through a `WITH` item, then as a semi-join testing `user_id`,
/// or `user_id` and `role` as a row, against a subquery and against a `WITH`
/// item.
fn joined_to_granted(granting: &str) -> [String; 7] {
    [
        format!(
            "SELECT resource.id FROM public.resources granted
             JOIN public.resources resource ON resource.user_id = granted.user_id
             WHERE granted.id IN (SELECT * FROM {granting})"
        ),
        format!(
            "SELECT resource.id FROM (SELECT granted.user_id FROM public.resources granted
               WHERE granted.id IN (SELECT * FROM {granting})) owners
             JOIN public.resources resource ON resource.user_id = owners.user_id"
        ),
        format!(
            "WITH granted AS (SELECT * FROM {granting}),
               owners AS (SELECT resource.user_id FROM public.resources resource
                 WHERE resource.id IN (SELECT * FROM granted))
             SELECT resource.id FROM owners JOIN public.resources resource
               ON resource.user_id = owners.user_id"
        ),
        format!(
            "SELECT resource.id FROM public.resources resource
             WHERE resource.user_id IN (SELECT granted.user_id FROM public.resources granted
               WHERE granted.id IN (SELECT * FROM {granting}))"
        ),
        format!(
            "WITH owners AS (SELECT granted.user_id FROM public.resources granted
               WHERE granted.id IN (SELECT * FROM {granting}))
             SELECT resource.id FROM public.resources resource
             WHERE resource.user_id IN (SELECT * FROM owners)"
        ),
        format!(
            "SELECT resource.id FROM public.resources resource
             WHERE (resource.user_id, resource.role) IN (
               SELECT granted.user_id, granted.role FROM public.resources granted
               WHERE granted.id IN (SELECT * FROM {granting}))"
        ),
        format!(
            "WITH owners AS (SELECT granted.user_id, granted.role FROM public.resources granted
               WHERE granted.id IN (SELECT * FROM {granting}))
             SELECT resource.id FROM public.resources resource
             WHERE (resource.user_id, resource.role) IN (SELECT * FROM owners)"
        ),
    ]
}

/// `authz.owners` returning the users of the rows `authz.allowed` returns,
/// those meeting `owned` appended to its filter, executable by `app`.
fn owners_helper(owned: &str) -> String {
    format!(
        "CREATE FUNCTION authz.owners(min_role authz.role) RETURNS SETOF TEXT
           LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.user_id FROM public.resources resource
             WHERE resource.id IN (SELECT * FROM authz.allowed(min_role)){owned} $$;
         ALTER FUNCTION authz.owners(authz.role) OWNER TO owner;
         REVOKE EXECUTE ON FUNCTION authz.owners(authz.role) FROM PUBLIC;
         GRANT EXECUTE ON FUNCTION authz.owners(authz.role) TO app;"
    )
}

#[test]
fn a_row_joined_to_a_row_tested_against_a_set_is_in_the_set_that_row_witnesses() {
    let direct = joined_to_granted("authz.allowed('reader')");
    let listed = joined_to_granted("authz.listed()");
    let bodies: Vec<&str> = direct.iter().chain(&listed).map(String::as_str).collect();
    assert_eq!(
        reported_over_allowed(
            &owners_helper(""),
            "id IN (SELECT authz.allowed('reader'))
             OR user_id IN (SELECT * FROM authz.owners('reader'))",
            &bodies
        ),
        [
            "visible_10(authz.role)",
            "visible_11(authz.role)",
            "visible_12(authz.role)",
            "visible_13(authz.role)",
            "visible_7(authz.role)",
            "visible_8(authz.role)",
            "visible_9(authz.role)"
        ]
    );
}

#[test]
fn a_joined_witness_meets_the_conditions_its_row_was_drawn_under() {
    let spellings = joined_to_granted("authz.allowed(min_role)");
    let spellings: Vec<&str> = spellings.iter().map(String::as_str).collect();
    let owned = owners_helper(" AND resource.user_id = current_setting('app.user_id', true)");
    assert_eq!(
        reported_over_allowed(
            &owned,
            "user_id IN (SELECT * FROM authz.owners('reader'))",
            &spellings
        ),
        Vec::<String>::new()
    );
    let reported: Vec<String> = reported_over_allowed(
        &owned,
        "user_id IN (SELECT * FROM authz.owners('admin'))",
        &spellings,
    )
    .into_iter()
    .filter(|function| function.starts_with("visible_"))
    .collect();
    assert_eq!(
        reported,
        [
            "visible_0(authz.role)",
            "visible_1(authz.role)",
            "visible_2(authz.role)",
            "visible_3(authz.role)",
            "visible_4(authz.role)",
            "visible_5(authz.role)",
            "visible_6(authz.role)"
        ]
    );
}

/// A definer `authz.reach_i` per spelling of [`joined_to_granted`] over
/// `granting`, and the body of a definer reading the rows of `resources`
/// whose `id` lies in its set, each executable by `app` alone.
fn reaching(granting: &str) -> (String, Vec<String>) {
    use std::fmt::Write;
    let mut helpers = owners_helper("");
    let mut callers = Vec::new();
    for (position, body) in joined_to_granted(granting).iter().enumerate() {
        write!(
            helpers,
            "CREATE FUNCTION authz.reach_{position}(min_role authz.role) RETURNS SETOF TEXT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ {body} $$;
             ALTER FUNCTION authz.reach_{position}(authz.role) OWNER TO owner;
             REVOKE EXECUTE ON FUNCTION authz.reach_{position}(authz.role) FROM PUBLIC;
             GRANT EXECUTE ON FUNCTION authz.reach_{position}(authz.role) TO app;"
        )
        .expect("a `String` takes every write");
        callers.push(format!(
            "SELECT resource.id FROM public.resources resource
             WHERE resource.id IN (SELECT * FROM authz.reach_{position}(min_role))"
        ));
    }
    (helpers, callers)
}

#[test]
fn a_row_drawn_from_a_joined_arm_carries_the_set_its_witness_is_in() {
    let admitted = "id IN (SELECT authz.allowed('reader'))
                    OR user_id IN (SELECT * FROM authz.owners('reader'))";
    let (helpers, callers) = reaching("authz.allowed('reader')");
    let callers: Vec<&str> = callers.iter().map(String::as_str).collect();
    assert_eq!(
        reported_over_allowed(&helpers, admitted, &callers),
        Vec::<String>::new()
    );
    let (helpers, callers) = reaching("authz.listed()");
    let callers: Vec<&str> = callers.iter().map(String::as_str).collect();
    assert_eq!(
        reported_over_allowed(&helpers, admitted, &callers),
        [
            "reach_0(authz.role)",
            "reach_1(authz.role)",
            "reach_2(authz.role)",
            "reach_3(authz.role)",
            "reach_4(authz.role)",
            "reach_5(authz.role)",
            "reach_6(authz.role)",
            "visible_0(authz.role)",
            "visible_1(authz.role)",
            "visible_2(authz.role)",
            "visible_3(authz.role)",
            "visible_4(authz.role)",
            "visible_5(authz.role)",
            "visible_6(authz.role)"
        ]
    );
}

const OWNED: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE SCHEMA authz;
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE TABLE public.resources (
      id INT PRIMARY KEY, parent_id INT, organization_id INT NOT NULL, owner_id INT NOT NULL,
      granted_role authz.role NOT NULL
    );
    ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON public.resources TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION authz.caller_id() RETURNS INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;";

#[test]
fn a_helper_drawing_the_tested_row_by_its_key_carries_every_condition_of_it() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "{OWNED}
                 CREATE POLICY owned_resources ON public.resources FOR SELECT TO app
                   USING (owner_id = authz.caller_id());
                 CREATE FUNCTION authz.owned_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.owner_id = authz.caller_id() $$;
                 CREATE FUNCTION authz.owned_parent_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.parent_id FROM public.resources resource
                     WHERE resource.owner_id = authz.caller_id() $$;
                 CREATE FUNCTION authz.through_owned() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.id IN (SELECT authz.owned_ids()) $$;
                 CREATE FUNCTION authz.parents_through_owned() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.parent_id IN (SELECT authz.owned_ids()) $$;
                 CREATE FUNCTION authz.through_owned_parents() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.parent_id IN (SELECT authz.owned_parent_ids()) $$;"
            ),
        ),
        ["parents_through_owned()", "through_owned_parents()"]
    );
}

/// The functions `exposed` reports when `authz.reached()`, private, runs
/// `helper` and `authz.owned_reached()`, granted to `app`, runs `body`.
fn reported_over_keyed_helper(helper: &str, body: &str) -> Vec<String> {
    reported_over_resources(&format!(
        "{}{}",
        set_definer("reached()", "sql", helper),
        set_definer("owned_reached()", "sql", body)
    ))
}

/// `CREATE FUNCTION authz.{signature}`, a `STABLE SECURITY DEFINER`
/// function written in `language` returning a set of `INT` by running
/// `body`.
fn set_definer(signature: &str, language: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION authz.{signature} RETURNS SETOF INT
           LANGUAGE {language} STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             {body} $$;"
    )
}

/// The functions `exposed` reports over `functions`, which declare
/// `authz.owned_reached()`, granted to `app`, and every function it calls.
fn reported_over_resources(functions: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE public.kinds (id INT PRIMARY KEY, shown BOOLEAN NOT NULL);
             CREATE TABLE public.audits (resource_id INT NOT NULL);
             CREATE TABLE public.resources (
               id INT PRIMARY KEY, code INT UNIQUE, parent_id INT, kind_id INT NOT NULL,
               owner_id TEXT NOT NULL, hidden BOOLEAN NOT NULL
             );
             CREATE TABLE public.secrets (resource_id INT NOT NULL);
             ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.kinds, public.resources, public.secrets TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             CREATE POLICY owned ON public.resources FOR SELECT TO app
               USING (owner_id = current_setting('app.user_id', true));
             {functions}
             GRANT EXECUTE ON FUNCTION authz.owned_reached() TO app;"
        ),
    )
}

/// The caller's own resources whose row passes `test`.
fn owned_where(test: &str) -> String {
    format!(
        "SELECT resource.id FROM public.resources resource
         WHERE {test} AND resource.owner_id = current_setting('app.user_id', true)"
    )
}

const EVERY_RESOURCE: &str = "SELECT resource.id FROM public.resources resource";

#[test]
fn a_private_helper_keyed_by_the_rows_it_reads_confines_a_test_of_their_key() {
    let reported = reported_over_keyed_helper;
    let filtered = owned_where;
    let every = EVERY_RESOURCE;
    let shown = "SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden";
    let tested = filtered("resource.id IN (SELECT authz.reached())");
    for (helper, body) in [
        (every, tested.clone()),
        (shown, tested.clone()),
        (shown, filtered("resource.id = ANY (ARRAY(SELECT authz.reached()))")),
        (
            "SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden
             UNION SELECT resource.id FROM public.resources resource WHERE resource.parent_id IS NULL",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             JOIN public.kinds kind ON kind.id = resource.kind_id WHERE kind.shown",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             WHERE resource.kind_id IN (SELECT kind.id FROM public.kinds kind WHERE kind.shown)",
            tested.clone(),
        ),
        (every, filtered("resource.id NOT IN (SELECT authz.reached())")),
        (every, filtered("resource.id <> ALL (ARRAY(SELECT authz.reached()))")),
        (
            every,
            filtered("resource.id IN (SELECT reached.id FROM authz.reached() reached (id))"),
        ),
        (
            every,
            filtered("NOT EXISTS (SELECT 1 FROM authz.reached() reached WHERE reached = resource.id)"),
        ),
        (
            every,
            "SELECT CASE WHEN resource.id IN (SELECT authz.reached()) THEN resource.id END
             FROM public.resources resource
             WHERE resource.owner_id = current_setting('app.user_id', true)"
                .to_owned(),
        ),
        (
            every,
            "SELECT resource.id FROM public.resources resource
             JOIN public.kinds kind
               ON kind.id = resource.kind_id AND resource.id NOT IN (SELECT authz.reached())
             WHERE resource.owner_id = current_setting('app.user_id', true)"
                .to_owned(),
        ),
        (every, filtered("resource.id = ANY (SELECT authz.reached())")),
        (
            every,
            filtered("resource.id IN (SELECT authz.reached()) AND resource.kind_id = ANY (ARRAY[1, 2])"),
        ),
        (
            every,
            filtered(
                "resource.id IN (SELECT authz.reached())
                 AND EXISTS (SELECT 1 FROM generate_series(1, 3) listed WHERE listed = resource.kind_id)",
            ),
        ),
        (every, format!("SELECT count(*)::INT FROM public.kinds; {tested}")),
        (
            "(SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden)
             UNION SELECT resource.id FROM public.resources resource WHERE resource.parent_id IS NULL",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden;
             SELECT resource.id FROM public.resources resource",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource WHERE resource.owner_id <> lower('x')",
            tested.clone(),
        ),
    ] {
        assert_eq!(reported(helper, &body), Vec::<String>::new(), "{helper} {body}");
    }
}

#[test]
fn a_private_helper_reading_more_than_the_keyed_row_or_tested_otherwise_is_reported() {
    let reported = reported_over_keyed_helper;
    let filtered = owned_where;
    let every = EVERY_RESOURCE;
    let tested = filtered("resource.id IN (SELECT authz.reached())");
    for (helper, body) in [
        (
            every,
            "SELECT CASE WHEN resource.id NOT IN (SELECT authz.reached()) IS NULL THEN kind.id END
             FROM public.kinds kind LEFT JOIN public.resources resource
               ON resource.kind_id = kind.id
              AND resource.owner_id = current_setting('app.user_id', true)"
                .to_owned(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             WHERE resource.id IN (SELECT secret.resource_id FROM public.secrets secret)",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             WHERE EXISTS (SELECT 1 FROM public.resources child WHERE child.parent_id = resource.id)",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             JOIN public.audits audit ON audit.resource_id = resource.id",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.kinds kind
             LEFT JOIN public.resources resource ON resource.kind_id = kind.id",
            filtered("resource.id NOT IN (SELECT authz.reached())"),
        ),
        (
            "SELECT resource.id FROM public.resources resource ORDER BY resource.hidden LIMIT 1",
            tested.clone(),
        ),
        ("SELECT secret.resource_id FROM public.secrets secret", tested.clone()),
        ("SELECT resource.parent_id FROM public.resources resource", tested.clone()),
        (
            "SELECT resource.code FROM public.resources resource",
            filtered("resource.code NOT IN (SELECT authz.reached())"),
        ),
        (every, filtered("resource.parent_id IN (SELECT authz.reached())")),
        (every, filtered("(SELECT count(*) FROM authz.reached()) > 0")),
        (
            every,
            filtered("EXISTS (SELECT 1 FROM authz.reached() reached WHERE reached = resource.parent_id)"),
        ),
        (
            every,
            filtered(
                "EXISTS (SELECT 1 FROM public.resources other
                         WHERE other.parent_id = resource.id AND other.id IN (SELECT authz.reached()))",
            ),
        ),
        (
            "SELECT resource.id FROM public.resources resource;
             SELECT resource.code FROM public.resources resource",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             WHERE set_config('app.user_id', 'x', true) IS NOT NULL",
            tested.clone(),
        ),
        (
            "SELECT * FROM (SELECT resource.id FROM public.resources resource) listed",
            tested.clone(),
        ),
        (
            "SELECT listed.id FROM (SELECT resource.id FROM public.resources resource) listed",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource UNION SELECT 0",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource UNION VALUES (0)",
            tested.clone(),
        ),
        (
            "SELECT resource.id FROM public.resources resource
             UNION SELECT kind.id FROM public.kinds kind",
            tested.clone(),
        ),
        (
            "(SELECT resource.id FROM public.resources resource LIMIT 1)
             UNION SELECT resource.id FROM public.resources resource",
            tested.clone(),
        ),
    ] {
        assert_eq!(reported(helper, &body), ["owned_reached()"], "{helper} {body}");
    }
}

/// The functions `exposed` reports where private `authz.reached()` keeps
/// the resources `helper` reads, the caller's own of which
/// `authz.owned_reached()` returns, `invoker` is the body of
/// `authz.invoked()`, which runs as its caller, and `granted` runs last.
fn reported_over_invoker_filter(helper: &str, invoker: &str, granted: &str) -> Vec<String> {
    reported_over_resources(&format!(
        "CREATE FUNCTION authz.invoked() RETURNS SETOF INT
           LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$ {invoker} $$;
         {}{}{granted}",
        set_definer("reached()", "sql", helper),
        set_definer(
            "owned_reached()",
            "sql",
            &owned_where("resource.id IN (SELECT authz.reached())")
        ),
    ))
}

#[test]
fn an_invoker_filter_of_a_keyed_helper_reads_alike_whoever_may_execute_it() {
    let granted = "GRANT EXECUTE ON FUNCTION authz.invoked() TO app;";
    let in_invoked = "SELECT resource.id FROM public.resources resource WHERE resource.kind_id IN (SELECT authz.invoked())";
    let shown_kinds = "SELECT kind.id FROM public.kinds kind WHERE kind.shown";
    for execute in ["", granted] {
        assert_eq!(
            reported_over_invoker_filter(in_invoked, shown_kinds, execute),
            Vec::<String>::new(),
            "{execute}"
        );
        for invoker in [
            "SELECT secret.resource_id FROM public.secrets secret",
            "SELECT kind.id FROM public.kinds kind WHERE length(current_user) > 3",
        ] {
            assert_eq!(
                reported_over_invoker_filter(in_invoked, invoker, execute),
                ["owned_reached()"],
                "{invoker} {execute}"
            );
        }
    }
}

/// The definers the rule reports where a policy shows the caller's own
/// `resources` rows, a second permissive policy states `other`, `invoker`
/// declares the functions it calls, and `granted` runs last.
fn second_policy_exposed(other: &str, invoker: &str, granted: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE resources (id INT PRIMARY KEY, owner TEXT NOT NULL);
             CREATE TABLE flags (resource_id INT NOT NULL);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY own ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             {invoker}
             CREATE POLICY other ON resources FOR SELECT TO app USING ({other});
             CREATE FUNCTION own_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.owner = current_setting('app.user_id', true) $$;
             {granted}"
        ),
    )
}

#[test]
fn a_policy_reading_a_table_the_caller_may_not_select_admits_no_row() {
    let flagged = "EXISTS (SELECT 1 FROM public.flags flag WHERE flag.resource_id = id)";
    let invoker = "CREATE FUNCTION public.flagged(resource INT) RETURNS BOOLEAN
          LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
            SELECT EXISTS (SELECT 1 FROM public.flags flag WHERE flag.resource_id = flagged.resource) $$;";
    for (other, declared) in [(flagged, ""), ("public.flagged(id)", invoker)] {
        assert_eq!(
            second_policy_exposed(other, declared, "GRANT SELECT ON flags TO app;"),
            Vec::<String>::new(),
            "{other}"
        );
        assert_eq!(
            second_policy_exposed(other, declared, ""),
            ["own_ids()"],
            "{other}"
        );
    }
}

#[test]
fn a_private_helper_returning_the_set_of_a_function_counts_only_where_that_function_confines_its_reads()
 {
    let reported = |source: &str, listed: &str| {
        reported_over_resources(&format!(
            "{}{}{}",
            set_definer("source()", "sql", source),
            set_definer(
                "reached()",
                "sql",
                &format!(
                    "SELECT listed.id FROM {listed} listed (id)
                     UNION SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden"
                )
            ),
            set_definer(
                "owned_reached()",
                "sql",
                &owned_where("resource.id IN (SELECT authz.reached())")
            )
        ))
    };
    let owned = "SELECT resource.id FROM public.resources resource
        WHERE resource.owner_id = current_setting('app.user_id', true)";
    assert_eq!(reported(owned, "authz.source()"), Vec::<String>::new());
    for (source, listed) in [
        (
            "SELECT secret.resource_id FROM public.secrets secret",
            "authz.source()",
        ),
        (owned, "generate_series(1, 3)"),
    ] {
        assert_eq!(
            reported(source, listed),
            ["owned_reached()"],
            "{source} {listed}"
        );
    }
}

#[test]
fn a_test_of_a_private_helper_set_other_than_the_whole_call_against_the_key_is_reported() {
    for test in [
        "resource.id IN (SELECT authz.reached() UNION SELECT 0)",
        "resource.id IN (SELECT authz.reached() + 0)",
        "resource.id IN (SELECT reached.id FROM authz.reached() reached (id), public.kinds kind)",
        "EXISTS (SELECT 1 FROM authz.reached() reached WHERE reached = resource.id UNION SELECT 1)",
        "EXISTS (SELECT 1 FROM authz.reached())",
        "EXISTS (SELECT 1 FROM authz.reached() reached
                 JOIN public.kinds kind ON kind.id = reached WHERE reached = resource.id)",
        "EXISTS (SELECT 1 FROM authz.reached() WITH ORDINALITY reached (id, position)
                 WHERE reached.id = resource.id)",
    ] {
        assert_eq!(
            reported_over_keyed_helper(EVERY_RESOURCE, &owned_where(test)),
            ["owned_reached()"],
            "{test}"
        );
    }
}

#[test]
fn a_plpgsql_caller_or_helper_confines_a_key_test_only_where_each_statement_does() {
    let tested = owned_where("resource.id IN (SELECT authz.reached())");
    let over_plpgsql_caller = |body: &str| {
        format!(
            "{}{}",
            set_definer("reached()", "sql", EVERY_RESOURCE),
            set_definer("owned_reached()", "plpgsql", body)
        )
    };
    let over_plpgsql_helper = |helper: &str| {
        format!(
            "{}{}",
            set_definer("reached()", "plpgsql", helper),
            set_definer("owned_reached()", "sql", &tested)
        )
    };
    for functions in [
        over_plpgsql_caller(&format!("BEGIN RETURN QUERY {tested}; END")),
        over_plpgsql_caller(&format!(
            "BEGIN
               IF current_setting('app.user_id', true) IS NULL THEN RETURN; END IF;
               RETURN QUERY {tested};
             END"
        )),
        over_plpgsql_helper(
            "BEGIN
               RETURN QUERY SELECT resource.id FROM public.resources resource WHERE NOT resource.hidden;
               RETURN QUERY SELECT resource.id FROM public.resources resource WHERE resource.parent_id IS NULL;
             END",
        ),
    ] {
        assert_eq!(reported_over_resources(&functions), Vec::<String>::new(), "{functions}");
    }
    for functions in [
        over_plpgsql_caller(&format!(
            "BEGIN RETURN QUERY {tested}; EXCEPTION WHEN others THEN RETURN; END"
        )),
        over_plpgsql_caller(&format!(
            "BEGIN
               IF NOT EXISTS (SELECT 1 FROM authz.reached()) THEN RETURN; END IF;
               RETURN QUERY {tested};
             END"
        )),
        over_plpgsql_caller(&format!(
            "BEGIN
               IF current_setting('app.user_id', true) IS NULL THEN
                 RAISE EXCEPTION 'none of %', ARRAY(SELECT authz.reached());
               END IF;
               RETURN QUERY {tested};
             END"
        )),
        over_plpgsql_helper(
            "BEGIN
               RETURN QUERY SELECT resource.id FROM public.resources resource;
               RETURN QUERY SELECT resource.code FROM public.resources resource;
             END",
        ),
    ] {
        assert_eq!(
            reported_over_resources(&functions),
            ["owned_reached()"],
            "{functions}"
        );
    }
}

#[test]
fn a_private_helper_passed_arguments_that_differ_or_reading_another_definer_is_reported() {
    let over_parameter = |test: &str| {
        format!(
            "{}{}",
            set_definer("reached(wanted TEXT)", "sql", EVERY_RESOURCE),
            set_definer("owned_reached()", "sql", &owned_where(test))
        )
    };
    assert_eq!(
        reported_over_resources(&over_parameter(
            "resource.id IN (SELECT authz.reached('x'))"
        )),
        Vec::<String>::new()
    );
    for functions in [
        over_parameter("resource.id IN (SELECT authz.reached(wanted => 'x'))"),
        over_parameter("resource.id IN (SELECT authz.reached((SELECT 'x')))"),
        over_parameter("resource.id IN (SELECT authz.reached(current_user))"),
        over_parameter(
            "EXISTS (SELECT 1 FROM authz.reached(wanted => 'x') reached WHERE reached = resource.id)",
        ),
        format!(
            "CREATE FUNCTION authz.secret_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT secret.resource_id FROM public.secrets secret $$;
             {}{}",
            set_definer(
                "reached()",
                "sql",
                "SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.secret_ids())"
            ),
            set_definer(
                "owned_reached()",
                "sql",
                &owned_where("resource.id IN (SELECT authz.reached())")
            )
        ),
    ] {
        assert_eq!(
            reported_over_resources(&functions),
            ["owned_reached()"],
            "{functions}"
        );
    }
}

/// The functions `exposed` reports where private `authz.walk()` runs `walk`
/// and `authz.readable()`, granted to `app`, runs `body`, both returning
/// pairs of `public.resources`, keyed by `(namespace_id, id)`, whose policy
/// shows `app` the readable rows.
fn reported_over_composite_walk(walk: &str, body: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE public.resources (
               namespace_id INT NOT NULL, id INT NOT NULL, code INT NOT NULL,
               readable BOOLEAN NOT NULL, PRIMARY KEY (namespace_id, id)
             );
             ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             CREATE POLICY readable ON public.resources FOR SELECT TO app USING (readable);
             CREATE FUNCTION authz.walk() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {walk} $$;
             CREATE FUNCTION authz.readable() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {body} $$;
             GRANT EXECUTE ON FUNCTION authz.readable() TO app;"
        ),
    )
}

/// The readable resources whose row passes `test`.
fn readable_where(test: &str) -> String {
    format!(
        "SELECT resource.namespace_id, resource.id FROM public.resources resource
         WHERE resource.readable AND {test}"
    )
}

const EVERY_PAIR: &str = "SELECT resource.namespace_id, resource.id FROM public.resources resource";

#[test]
fn a_private_walk_keyed_by_a_composite_key_confines_a_test_of_the_whole_key() {
    let tested =
        readable_where("(resource.namespace_id, resource.id) IN (SELECT * FROM authz.walk())");
    for (walk, body) in [
        (EVERY_PAIR, tested.as_str()),
        (
            "SELECT resource.namespace_id, resource.id FROM public.resources resource
             WHERE resource.code > 0
             UNION SELECT other.namespace_id, other.id FROM public.resources other WHERE other.readable",
            tested.as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id) NOT IN (SELECT * FROM authz.walk())",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id)
                 IN (SELECT walked.namespace_id, walked.id FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.id, resource.namespace_id)
                 IN (SELECT walked.id, walked.namespace_id FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id)
                 IN (SELECT walked.a, walked.b FROM authz.walk() walked (a, b))",
            ).as_str(),
        ),
        (
            "SELECT resource.id, resource.namespace_id FROM public.resources resource",
            readable_where("(resource.id, resource.namespace_id) IN (SELECT * FROM authz.walk())").as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "EXISTS (SELECT 1 FROM authz.walk() walked
                         WHERE walked.namespace_id = resource.namespace_id AND walked.id = resource.id)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "NOT EXISTS (SELECT 1 FROM authz.walk() walked
                             WHERE resource.id = walked.id AND (walked.namespace_id = resource.namespace_id))",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "EXISTS (SELECT 1 FROM authz.walk() walked
                         WHERE (walked.namespace_id, walked.id) = (resource.namespace_id, resource.id))",
            ).as_str(),
        ),
    ] {
        assert_eq!(
            reported_over_composite_walk(walk, body),
            Vec::<String>::new(),
            "{walk} {body}"
        );
    }
}

#[test]
fn a_test_of_part_of_a_composite_key_or_its_columns_out_of_place_is_reported() {
    let tested =
        readable_where("(resource.namespace_id, resource.id) IN (SELECT * FROM authz.walk())");
    for (walk, body) in [
        (
            EVERY_PAIR,
            readable_where("resource.id IN (SELECT walked.id FROM authz.walk() walked)").as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id)
                 IN (SELECT walked.id, walked.namespace_id FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id)
                 IN (SELECT walked.id, walked.id FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.id, resource.id) IN (SELECT walked.id, walked.id FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "(resource.namespace_id, resource.id)
                 IN (SELECT walked.namespace_id, walked.id + 0 FROM authz.walk() walked)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where("(resource.namespace_id, resource.id + 0) IN (SELECT * FROM authz.walk())").as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where("(resource.namespace_id, resource.namespace_id) IN (SELECT * FROM authz.walk())").as_str(),
        ),
        (
            EVERY_PAIR,
            "SELECT resource.namespace_id, resource.id
             FROM public.resources resource JOIN public.resources other ON other.readable
             WHERE resource.readable AND (resource.namespace_id, other.id) IN (SELECT * FROM authz.walk())",
        ),
        (
            EVERY_PAIR,
            readable_where("EXISTS (SELECT 1 FROM authz.walk() walked WHERE walked.id = resource.id)").as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "EXISTS (SELECT 1 FROM authz.walk() walked
                         WHERE walked.namespace_id = resource.id AND walked.id = resource.namespace_id)",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "EXISTS (SELECT 1 FROM authz.walk() walked
                         WHERE (walked.namespace_id, walked.id) = (resource.id, resource.namespace_id))",
            ).as_str(),
        ),
        (
            EVERY_PAIR,
            readable_where(
                "EXISTS (SELECT 1 FROM authz.walk() walked
                         WHERE walked.namespace_id = resource.namespace_id OR walked.id = resource.id)",
            ).as_str(),
        ),
        (
            "SELECT resource.id, resource.namespace_id FROM public.resources resource",
            tested.as_str(),
        ),
        (
            "SELECT resource.namespace_id, resource.code FROM public.resources resource",
            readable_where("(resource.namespace_id, resource.code) IN (SELECT * FROM authz.walk())").as_str(),
        ),
        (
            "SELECT resource.namespace_id, resource.id FROM public.resources resource
             UNION SELECT other.id, other.namespace_id FROM public.resources other",
            tested.as_str(),
        ),
        (
            "SELECT resource.namespace_id, other.id
             FROM public.resources resource, public.resources other",
            tested.as_str(),
        ),
    ] {
        assert_eq!(
            reported_over_composite_walk(walk, body),
            ["readable()"],
            "{walk} {body}"
        );
    }
}

#[test]
fn public_helpers_over_a_private_writer_testing_composite_keys_against_a_private_walk_pass() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            "CREATE ROLE app;
             CREATE ROLE owner BYPASSRLS;
             CREATE SCHEMA authz;
             CREATE TABLE resources (
               namespace_id UUID NOT NULL, id UUID NOT NULL, readable BOOLEAN NOT NULL,
               PRIMARY KEY (namespace_id, id)
             );
             GRANT USAGE ON SCHEMA authz TO app, owner;
             CREATE FUNCTION authz.walk() RETURNS TABLE (namespace_id UUID, id UUID)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT namespace_id, id FROM public.resources $$;
             ALTER FUNCTION authz.walk() OWNER TO owner;
             CREATE FUNCTION authz.writer_sharable_resources() RETURNS TABLE (namespace_id UUID, id UUID)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT namespace_id, id FROM public.resources
                 WHERE readable AND (namespace_id, id) IN (SELECT * FROM authz.walk()) $$;
             ALTER FUNCTION authz.writer_sharable_resources() OWNER TO owner;
             CREATE FUNCTION authz.sharable_resources() RETURNS TABLE (namespace_id UUID, id UUID)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.namespace_id, resource.id FROM authz.writer_sharable_resources() resource $$;
             ALTER FUNCTION authz.sharable_resources() OWNER TO owner;
             CREATE FUNCTION authz.sharable_grants() RETURNS TABLE (namespace_id UUID, id UUID, role TEXT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.namespace_id, resource.id, 'reader'::TEXT
                 FROM authz.writer_sharable_resources() resource $$;
             ALTER FUNCTION authz.sharable_grants() OWNER TO owner;
             GRANT SELECT ON resources TO owner, app;
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             CREATE POLICY resources_select ON resources FOR SELECT TO app USING (readable);
             REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA authz FROM PUBLIC;
             GRANT EXECUTE ON FUNCTION authz.sharable_resources(), authz.sharable_grants() TO app;"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_policy_helper_parameter_takes_the_literal_the_policy_passes() {
    let reported = |policy_role: &str, filter: &str| {
        exposed(
            nested(
                Deployment::default(),
                &[
                    "authz.granted_ids('admin')",
                    "authz.granted_ids('writer')",
                    "authz.granted_ids('reader')",
                ],
            )
            .with_app_role("app"),
            &format!(
                "{OWNED}
                 CREATE FUNCTION authz.granted_ids(min_role authz.role) RETURNS SETOF INT
                   LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.owner_id = authz.caller_id() AND resource.granted_role >= min_role $$;
                 CREATE POLICY granted_resources ON public.resources FOR SELECT TO app
                   USING (id IN (SELECT authz.granted_ids({policy_role})));
                 CREATE FUNCTION authz.readable_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE {filter} $$;"
            ),
        )
    };
    let granted = "resource.owner_id = authz.caller_id() AND resource.granted_role >= 'reader'";
    let cast =
        "resource.owner_id = authz.caller_id() AND resource.granted_role >= 'reader'::authz.role";
    assert_eq!(reported("'reader'", granted), Vec::<String>::new());
    assert_eq!(reported("'reader'", cast), Vec::<String>::new());
    assert_eq!(
        reported("'reader'::authz.role", granted),
        Vec::<String>::new()
    );
    assert_eq!(
        reported("'reader'", "resource.owner_id = authz.caller_id()"),
        ["readable_ids()"]
    );
    for filter in [granted, cast] {
        assert_eq!(
            reported("'admin'", filter),
            ["granted_ids(authz.role)", "readable_ids()"],
            "{filter}"
        );
    }
    assert_eq!(
        reported(
            "'reader'",
            "resource.owner_id = authz.caller_id() AND resource.granted_role::text >= 'reader'::text"
        ),
        ["readable_ids()"]
    );
}

#[test]
fn a_filter_meets_a_policy_arm_for_each_value_its_row_may_hold() {
    let reported = |kinds: &str, kind_column: &str, filter: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 CREATE TYPE authz.kind AS ENUM ({kinds});
                 CREATE TABLE public.resources (
                   id INT PRIMARY KEY, organization_id INT NOT NULL, owner_id INT NOT NULL,
                   {kind_column}
                 );
                 ALTER TABLE public.resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON public.resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE FUNCTION authz.caller_id() RETURNS INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
                 CREATE FUNCTION authz.organizations() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource
                     WHERE resource.owner_id = authz.caller_id() AND resource.kind = 'organization' $$;
                 CREATE FUNCTION authz.folders() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.owner_id = authz.caller_id() AND resource.kind = 'folder' $$;
                 CREATE POLICY readable_resources ON public.resources FOR SELECT TO app
                   USING (organization_id IN (SELECT authz.organizations())
                     OR id IN (SELECT authz.folders()));
                 CREATE FUNCTION authz.owned() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {filter} $$;"
            ),
        )
    };
    let two = "'organization', 'folder'";
    let three = "'organization', 'folder', 'project'";
    let required = "kind authz.kind NOT NULL";
    let owned = "resource.owner_id = authz.caller_id()";
    let listed = format!("{owned} AND resource.kind IN ('organization', 'folder')");
    let either =
        format!("{owned} AND (resource.kind = 'organization' OR resource.kind = 'folder')");
    let arms = format!(
        "(resource.kind = 'organization' AND {owned}) OR (resource.kind = 'folder' AND {owned})"
    );
    for filter in [owned, &listed, &either, &arms] {
        assert_eq!(
            reported(two, required, filter),
            Vec::<String>::new(),
            "{filter}"
        );
    }
    for filter in [&listed, &either, &arms] {
        assert_eq!(
            reported(three, required, filter),
            Vec::<String>::new(),
            "{filter}"
        );
    }
    for (kinds, kind_column, filter) in [
        (three, required, owned),
        (two, "kind authz.kind", owned),
        (two, "kind TEXT NOT NULL", owned),
        (two, required, "resource.organization_id > 0"),
        (
            three,
            required,
            &format!("{owned} AND resource.kind IN ('organization', 'project')"),
        ),
        (
            two,
            required,
            &format!("(resource.kind = 'organization' AND {owned}) OR resource.kind = 'folder'"),
        ),
    ] {
        assert_eq!(
            reported(kinds, kind_column, filter),
            ["owned()"],
            "{kinds} {kind_column} {filter}"
        );
    }
}

#[test]
fn a_helper_parameter_takes_the_argument_its_caller_passes() {
    let organization_ladder = nested(
        Deployment::default(),
        &[
            "authz.organizations_with('admin')",
            "authz.organizations_with('writer')",
            "authz.organizations_with('reader')",
        ],
    );
    let schema = format!(
        "{OWNED}
         CREATE TABLE public.memberships (user_id INT NOT NULL, organization_id INT NOT NULL, role authz.role NOT NULL);
         CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
           LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT membership.organization_id FROM public.memberships membership
             WHERE membership.user_id = authz.caller_id() AND membership.role >= min_role $$;
         CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
           LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.id FROM public.resources resource
             WHERE resource.organization_id IN (SELECT authz.organizations_with(min_role)) $$;
         CREATE POLICY member_resources ON public.resources FOR SELECT TO app
           USING (organization_id IN (SELECT authz.organizations_with('reader')));
         CREATE FUNCTION authz.organizations_reaching(min_role authz.role) RETURNS SETOF INT
           LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.organization_id FROM public.resources resource
             WHERE resource.id IN (SELECT authz.resources_with(min_role)) $$;
         CREATE FUNCTION authz.writable_ids() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.id FROM public.resources resource
             WHERE resource.id IN (SELECT authz.resources_with('writer')) $$;"
    );
    assert_eq!(
        exposed(organization_ladder.with_app_role("app"), &schema),
        Vec::<String>::new()
    );
    assert_eq!(
        exposed(Deployment::default().with_app_role("app"), &schema),
        Vec::<String>::new()
    );
    let unordered = schema.replace("membership.role >= min_role", "membership.role = min_role");
    assert_eq!(
        exposed(Deployment::default().with_app_role("app"), &unordered),
        [
            "organizations_reaching(authz.role)",
            "resources_with(authz.role)",
            "writable_ids()"
        ]
    );
}

/// Functions reported over [`OWNED`] with grants walked up a resource tree,
/// a policy admitting the resources `authz.resources_with('reader')` reaches
/// and a definer `authz.organizations_with(min_role)` drawing resources by
/// `drawn`, with `seed` the call seeding the walk.
fn reached(seed: &str, drawn: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "{OWNED}
             CREATE TABLE public.grants (resource_id INT NOT NULL, user_id INT NOT NULL, role authz.role NOT NULL);
             CREATE TABLE public.resource_parents (id INT NOT NULL, parent_id INT NOT NULL);
             CREATE TABLE public.ownables (id INT NOT NULL, project_id INT NOT NULL);
             CREATE FUNCTION authz.granted_resources(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.user_id = authz.caller_id() AND permission.role >= min_role $$;
             CREATE FUNCTION authz.shared_resources(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.role >= min_role $$;
             CREATE FUNCTION authz.containers_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 WITH RECURSIVE reached (id) AS (
                   SELECT granted.id FROM {seed} granted (id)
                   UNION
                   SELECT parent.id FROM reached JOIN public.resource_parents parent ON parent.parent_id = reached.id
                 )
                 SELECT id FROM reached $$;
             CREATE FUNCTION authz.reached_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT reached.id FROM authz.containers_with(min_role) reached (id)
                 UNION
                 SELECT ownable.id FROM public.ownables ownable
                 WHERE ownable.project_id IN (SELECT authz.containers_with(min_role)) $$;
             CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.reached_with(min_role)) $$;
             CREATE POLICY readable_resources ON public.resources FOR SELECT TO app
               USING (id = ANY (ARRAY(SELECT authz.resources_with('reader'))));
             CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.organization_id FROM public.resources resource
                 WHERE resource.id IN (SELECT {drawn}) $$;"
        ),
    )
}

#[test]
fn a_set_seeding_the_walk_a_policy_helper_reaches_confines_a_read() {
    let granted = "authz.granted_resources(min_role)";
    assert_eq!(reached(granted, granted), Vec::<String>::new());
    assert_eq!(
        reached(granted, "authz.granted_resources('admin')"),
        Vec::<String>::new()
    );
    for seed in [
        "authz.shared_resources(min_role)",
        "authz.granted_resources('admin')",
        "authz.granted_resources($2)",
    ] {
        assert_eq!(
            reached(seed, granted),
            ["organizations_with(authz.role)"],
            "{seed}"
        );
    }
}

const CAPPED_KINDS: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE SCHEMA authz;
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE TYPE authz.resource_kind AS ENUM ('organization', 'team');
    CREATE TABLE memberships (organization_id INT NOT NULL, team_id INT NOT NULL);
    CREATE TABLE reader_caps (resource_id INT, kind authz.resource_kind);
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON memberships TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION authz.capped_kinds(min_role authz.role)
      RETURNS TABLE (resource_id INT, kind authz.resource_kind)
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
      AS $$ SELECT 1, 'organization'::authz.resource_kind WHERE min_role IN ('reader', 'writer', 'admin') $$;";

const READER_CAP: &str = "SELECT * FROM authz.capped_kinds('reader')";

/// Functions reported over [`CAPPED_KINDS`], a policy admitting the
/// memberships of the organizations `policy` yields, and a definer named
/// `name` whose read of `memberships` keeps the rows `filter` admits.
fn capped(deployment: Deployment, policy: &str, name: &str, filter: &str) -> Vec<String> {
    exposed(
        deployment.with_app_role("app"),
        &format!(
            "{CAPPED_KINDS}
             CREATE POLICY capped_memberships ON memberships FOR SELECT TO app
               USING ((organization_id, 'organization'::authz.resource_kind) IN ({policy}));
             CREATE FUNCTION {name} RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT membership.organization_id FROM public.memberships membership
                 WHERE {filter} $$;"
        ),
    )
}

fn capped_ladder() -> Deployment {
    nested(
        Deployment::default(),
        &[
            "authz.capped_kinds('admin')",
            "authz.capped_kinds('writer')",
            "authz.capped_kinds('reader')",
        ],
    )
}

#[test]
fn a_row_value_in_a_call_declared_within_the_policys_call_confines_a_read() {
    let admin = "(membership.organization_id, 'organization'::authz.resource_kind)
        IN (SELECT * FROM authz.capped_kinds('admin'))";
    assert_eq!(
        capped(Deployment::default(), READER_CAP, "admin_capped()", admin),
        ["admin_capped()"]
    );
    assert_eq!(
        capped(capped_ladder(), READER_CAP, "admin_capped()", admin),
        Vec::<String>::new()
    );
    for (name, filter) in [
        (
            "role_capped(min_role authz.role)",
            "IN (SELECT * FROM authz.capped_kinds(min_role))",
        ),
        (
            "lateral_capped()",
            "IN (SELECT * FROM LATERAL authz.capped_kinds('admin'))",
        ),
    ] {
        assert_eq!(
            capped(
                capped_ladder(),
                READER_CAP,
                name,
                &format!(
                    "(membership.organization_id, 'organization'::authz.resource_kind) {filter}"
                ),
            ),
            Vec::<String>::new()
        );
    }
}

#[test]
fn a_row_value_confines_only_when_it_lines_up_with_the_policys() {
    for (name, row) in [
        (
            "other_kind()",
            "(membership.organization_id, 'team'::authz.resource_kind)",
        ),
        (
            "other_column()",
            "(membership.team_id, 'organization'::authz.resource_kind)",
        ),
        (
            "computed_column()",
            "(membership.organization_id + 0, 'organization'::authz.resource_kind)",
        ),
    ] {
        assert_eq!(
            capped(
                capped_ladder(),
                READER_CAP,
                name,
                &format!("{row} IN (SELECT * FROM authz.capped_kinds('admin'))"),
            ),
            [name],
        );
    }
    for policy in [
        "SELECT * FROM authz.capped_kinds('reader') capped WHERE capped.resource_id > 1",
        "SELECT DISTINCT ON (capped.kind) * FROM authz.capped_kinds('reader') capped",
        "SELECT * FROM authz.capped_kinds('reader') NATURAL JOIN authz.capped_kinds('admin')",
    ] {
        assert_eq!(
            capped(
                capped_ladder(),
                policy,
                "under_narrowed_policy()",
                "(membership.organization_id, 'organization'::authz.resource_kind)
                   IN (SELECT * FROM authz.capped_kinds('admin'))",
            ),
            ["under_narrowed_policy()"]
        );
    }
    assert_eq!(
        capped(
            nested(
                capped_ladder(),
                &["authz.capped_kinds('reader')", "public.reader_caps()"]
            ),
            "SELECT * FROM public.reader_caps",
            "under_table_policy()",
            "(membership.organization_id, 'organization'::authz.resource_kind)
               IN (SELECT * FROM authz.capped_kinds('admin'))",
        ),
        ["under_table_policy()"]
    );
}

const ORGANIZATIONS: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE SCHEMA authz;
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE TABLE public.organizations (id INT PRIMARY KEY, parent_id INT, created_by_id INT, founded_at TIMESTAMP);
    ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON public.organizations TO app;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
    CREATE FUNCTION authz.caller_id() RETURNS INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
    CREATE FUNCTION authz.acting_installation_id() RETURNS INT
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT NULL::INT $$;";

const FOUNDED: &str = "SELECT organization.id FROM public.organizations organization
    WHERE organization.created_by_id = authz.caller_id()
      AND organization.founded_at IS NULL
      AND authz.acting_installation_id() IS NULL";

/// Functions the rule reports for `app` once `helper` is defined, with the
/// policy admitting the organizations `authz.founded_organizations()`
/// returns outside an installation and the `extra` statements after it.
fn founded(helper: &str, extra: &str, deployment: Deployment) -> Vec<String> {
    exposed(
        deployment.with_app_role("app"),
        &format!(
            "{ORGANIZATIONS}
             {helper}
             CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
               USING (id = ANY (ARRAY(SELECT authz.founded_organizations()))
                 AND (SELECT authz.acting_installation_id()) IS NULL);
             {extra}"
        ),
    )
}

/// The definition of `authz.founded_organizations()` running `body`.
fn founded_organizations(body: &str) -> String {
    format!(
        "CREATE FUNCTION authz.founded_organizations() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {body} $$;"
    )
}

#[test]
fn a_definer_returning_the_keys_its_policy_admits_through_it_is_not_reported() {
    assert_eq!(
        founded(&founded_organizations(FOUNDED), "", Deployment::default()),
        Vec::<String>::new()
    );
    assert_eq!(
        founded(
            &founded_organizations(&FOUNDED.replace(
                "SELECT organization.id FROM public.organizations organization",
                "SELECT other.id FROM public.organizations organization
                 JOIN public.organizations other ON other.id = organization.id",
            )),
            "",
            Deployment::default()
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        founded(
            &founded_organizations(
                "SELECT organization.id FROM public.organizations organization
                 WHERE organization.created_by_id = authz.caller_id()"
            ),
            "",
            Deployment::default()
        ),
        ["founded_organizations()"]
    );
}

#[test]
fn a_key_changed_or_dropped_on_its_way_to_the_result_proves_nothing() {
    for body in [
        FOUNDED.replace("SELECT organization.id", "SELECT organization.id + 0"),
        FOUNDED.replace("SELECT organization.id", "SELECT max(organization.id)"),
        format!("{FOUNDED} LIMIT 1"),
        format!("{FOUNDED} OFFSET 1"),
        format!("{FOUNDED} EXCEPT SELECT 0"),
        format!("WITH found (id) AS ({FOUNDED}) SELECT id FROM found WHERE id > 0"),
        format!("WITH found (id) AS ({FOUNDED}) SELECT id FROM found LIMIT 1"),
        format!("WITH found (id) AS ({FOUNDED}) SELECT DISTINCT ON (id) id FROM found"),
        format!(
            "WITH found (id) AS ({FOUNDED})
             SELECT id FROM found WHERE (SELECT count(*) FROM found) > 1"
        ),
        FOUNDED.replace(
            "SELECT organization.id FROM public.organizations organization",
            "SELECT other.id FROM public.organizations organization
             JOIN public.organizations other ON other.parent_id = organization.id",
        ),
    ] {
        assert_eq!(
            founded(&founded_organizations(&body), "", Deployment::default()),
            ["founded_organizations()"],
            "{body}"
        );
    }
    assert_eq!(
        founded(
            &founded_organizations(FOUNDED).replace("STABLE", "VOLATILE"),
            "",
            Deployment::default()
        ),
        ["founded_organizations()"]
    );
}

#[test]
fn every_union_arm_and_recursive_step_carries_the_key() {
    let reached = |step_filter: &str, outer_filter: &str| {
        founded(
            &founded_organizations(&format!(
                "WITH RECURSIVE reached (id) AS (
                   {FOUNDED}
                   UNION
                   SELECT organization.id FROM public.organizations organization
                   JOIN reached ON organization.parent_id = reached.id
                   WHERE {step_filter}
                 )
                 SELECT reached.id FROM reached {outer_filter}"
            )),
            "",
            Deployment::default(),
        )
    };
    assert_eq!(
        reached("authz.acting_installation_id() IS NULL", ""),
        Vec::<String>::new()
    );
    assert_eq!(
        reached("organization.founded_at IS NULL", ""),
        ["founded_organizations()"]
    );
    assert_eq!(
        reached(
            "authz.acting_installation_id() IS NULL",
            "WHERE reached.id > 0"
        ),
        ["founded_organizations()"]
    );
}

const MOVES: &str = "
    CREATE ROLE helper_owner NOLOGIN BYPASSRLS;
    CREATE TABLE public.grants (item_id INT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (item_id, user_id));
    CREATE TABLE public.moves (
      id INT PRIMARY KEY, item_id INT NOT NULL, container_id INT NOT NULL, hidden BOOLEAN NOT NULL
    );
    ALTER TABLE public.grants ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.moves ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON public.grants, public.moves TO PUBLIC;
    CREATE POLICY grants_select ON public.grants FOR SELECT
      USING (user_id = current_setting('app.user_id', true));
    CREATE FUNCTION public.enclosing() RETURNS TABLE (id INT)
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {walk} $$;
    ALTER FUNCTION public.enclosing() OWNER TO helper_owner;
    CREATE POLICY moves_select ON public.moves FOR SELECT
      USING (item_id IN (SELECT * FROM public.enclosing()));";

const COMPOSITE_MOVES: &str = "
    CREATE ROLE helper_owner NOLOGIN BYPASSRLS;
    CREATE TABLE public.grants (
      namespace_id INT NOT NULL, item_id INT NOT NULL, user_id TEXT NOT NULL,
      PRIMARY KEY (namespace_id, item_id, user_id)
    );
    CREATE TABLE public.moves (
      id INT PRIMARY KEY, item_namespace_id INT NOT NULL, item_id INT NOT NULL,
      container_namespace_id INT NOT NULL, container_id INT NOT NULL
    );
    ALTER TABLE public.grants ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.moves ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON public.grants, public.moves TO PUBLIC;
    CREATE POLICY grants_select ON public.grants FOR SELECT
      USING (user_id = current_setting('app.user_id', true));
    CREATE FUNCTION public.enclosing() RETURNS TABLE (namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {walk} $$;
    ALTER FUNCTION public.enclosing() OWNER TO helper_owner;
    CREATE POLICY moves_select ON public.moves FOR SELECT
      USING ((item_namespace_id, item_id) IN (SELECT * FROM public.enclosing()));";

/// The functions `exposed` reports where `public.enclosing()` of `schema`
/// runs `walk`, with the `extra` statements after it.
fn enclosing_exposed(schema: &str, walk: &str, extra: &str) -> Vec<String> {
    exposed(
        Deployment::default(),
        &format!("{}{extra}", schema.replace("{walk}", walk)),
    )
}

/// The walk from the items the caller is granted up the containers `moves`
/// places them in, its step joined `on` the walked rows and filtered by
/// `step_filter`, returning the rows `outer_filter` keeps.
fn enclosing_walk(on: &str, step_filter: &str, outer_filter: &str) -> String {
    format!(
        "WITH RECURSIVE enclosing (id) AS (
           SELECT granted.item_id FROM public.grants granted
           WHERE granted.user_id = current_setting('app.user_id', true)
           UNION
           SELECT move.container_id FROM public.moves move
           JOIN enclosing ON {on}
           WHERE {step_filter}
         )
         SELECT enclosing.id FROM enclosing {outer_filter}"
    )
}

/// [`enclosing_walk`] over the items keyed by `(namespace_id, id)`.
fn composite_enclosing_walk(on: &str) -> String {
    format!(
        "WITH RECURSIVE enclosing (namespace_id, id) AS (
           SELECT granted.namespace_id, granted.item_id FROM public.grants granted
           WHERE granted.user_id = current_setting('app.user_id', true)
           UNION
           SELECT move.container_namespace_id, move.container_id FROM public.moves move
           JOIN enclosing ON {on}
         )
         SELECT enclosing.namespace_id, enclosing.id FROM enclosing"
    )
}

const HIDDEN_MOVES: &str = "CREATE POLICY moves_shown ON public.moves AS RESTRICTIVE FOR SELECT
    USING (NOT hidden);";

#[test]
fn a_read_joined_to_rows_of_its_own_set_meets_a_policy_testing_that_set() {
    let walked = enclosing_walk("enclosing.id = move.item_id", "true", "");
    assert_eq!(enclosing_exposed(MOVES, &walked, ""), Vec::<String>::new());
    assert_eq!(
        enclosing_exposed(
            MOVES,
            &enclosing_walk("move.item_id = enclosing.id", "NOT move.hidden", ""),
            HIDDEN_MOVES
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        enclosing_exposed(MOVES, &walked, HIDDEN_MOVES),
        ["enclosing()"]
    );
    let granted = "WITH granted (id) AS (
        SELECT granted.item_id FROM public.grants granted
        WHERE granted.user_id = current_setting('app.user_id', true)
      )";
    assert_eq!(
        enclosing_exposed(
            MOVES,
            &format!(
                "{granted} SELECT granted.id FROM granted
                 UNION SELECT move.container_id FROM public.moves move
                 JOIN granted ON granted.id = move.item_id"
            ),
            ""
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        enclosing_exposed(
            MOVES,
            &format!(
                "{granted} SELECT granted.id FROM granted WHERE granted.id > 0
                 UNION SELECT move.container_id FROM public.moves move
                 JOIN granted ON granted.id = move.item_id"
            ),
            ""
        ),
        ["enclosing()"]
    );
}

#[test]
fn a_read_joined_to_rows_outside_its_own_set_is_reported() {
    for walk in [
        enclosing_walk(
            "enclosing.id = move.item_id",
            "true",
            "WHERE enclosing.id > 0",
        ),
        enclosing_walk("enclosing.id = move.item_id", "true", "LIMIT 1"),
        enclosing_walk("enclosing.id = move.container_id", "true", ""),
        enclosing_walk("enclosing.id <> move.item_id", "true", ""),
        enclosing_walk("true", "enclosing.id = move.item_id OR move.hidden", ""),
        enclosing_walk("enclosing.id = 7", "true", ""),
        enclosing_walk(
            "enclosing.id = move.container_id
             JOIN (SELECT 1 AS id) listed ON listed.id = move.item_id",
            "true",
            "",
        ),
    ] {
        assert_eq!(
            enclosing_exposed(MOVES, &walk, ""),
            ["enclosing()"],
            "{walk}"
        );
    }
    assert_eq!(
        enclosing_exposed(
            &MOVES.replace("STABLE", "VOLATILE"),
            &enclosing_walk("enclosing.id = move.item_id", "true", ""),
            ""
        ),
        ["enclosing()"]
    );
}

#[test]
fn a_walk_keyed_by_a_composite_key_reads_its_own_set_only_through_the_whole_key() {
    for on in [
        "(enclosing.namespace_id, enclosing.id) = (move.item_namespace_id, move.item_id)",
        "enclosing.namespace_id = move.item_namespace_id AND enclosing.id = move.item_id",
    ] {
        assert_eq!(
            enclosing_exposed(COMPOSITE_MOVES, &composite_enclosing_walk(on), ""),
            Vec::<String>::new(),
            "{on}"
        );
    }
    for on in [
        "enclosing.id = move.item_id",
        "(enclosing.id, enclosing.namespace_id) = (move.item_namespace_id, move.item_id)",
    ] {
        assert_eq!(
            enclosing_exposed(COMPOSITE_MOVES, &composite_enclosing_walk(on), ""),
            ["enclosing()"],
            "{on}"
        );
    }
}

#[test]
fn a_set_declared_within_the_policys_set_carries_the_key() {
    let helpers = format!(
        "{}
         CREATE FUNCTION authz.parentless_founded_organizations() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             {FOUNDED} AND organization.parent_id IS NULL $$;",
        founded_organizations(FOUNDED)
    );
    assert_eq!(
        founded(&helpers, "", Deployment::default()),
        Vec::<String>::new()
    );
    assert_eq!(
        founded(&helpers, AUDITOR_OWNS_FOUNDED, Deployment::default()),
        ["parentless_founded_organizations()"]
    );
    assert_eq!(
        founded(
            &helpers,
            AUDITOR_OWNS_FOUNDED,
            Deployment::default()
                .with_set_within(
                    "authz.parentless_founded_organizations()",
                    "authz.founded_organizations()"
                )
                .expect("both sets parse")
        ),
        Vec::<String>::new()
    );
}

const AUDITOR_OWNS_FOUNDED: &str = "CREATE ROLE auditor NOLOGIN;
    ALTER FUNCTION authz.founded_organizations() OWNER TO auditor;";

#[test]
fn a_restrictive_policy_still_needs_the_filter_to_imply_it() {
    let restrictive = |using: &str| {
        founded(
            &founded_organizations(FOUNDED),
            &format!(
                "CREATE POLICY organizations_restricted ON public.organizations AS RESTRICTIVE
                   FOR SELECT TO app USING ({using});"
            ),
            Deployment::default(),
        )
    };
    assert_eq!(restrictive("founded_at IS NULL"), Vec::<String>::new());
    assert_eq!(
        restrictive("parent_id IS NULL"),
        ["founded_organizations()"]
    );
}

#[test]
fn a_parameter_is_carried_over_every_value_a_strict_definer_takes() {
    let schema = |strict: &str| {
        exposed(
            Deployment::default()
                .with_app_role("app")
                .with_set_within(
                    "authz.organizations_with('admin')",
                    "authz.organizations_with('writer')",
                )
                .and_then(|deployment| {
                    deployment.with_set_within(
                        "authz.organizations_with('writer')",
                        "authz.organizations_with('reader')",
                    )
                })
                .expect("both sets parse"),
            &format!(
                "{ORGANIZATIONS}
                 CREATE FUNCTION authz.organizations_with(min_role authz.role) RETURNS SETOF INT
                   LANGUAGE sql STABLE {strict} SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {FOUNDED} AND min_role IS NOT NULL $$;
                 CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
                   USING (id = ANY (ARRAY(SELECT authz.organizations_with('reader')))
                     AND (SELECT authz.acting_installation_id()) IS NULL);"
            ),
        )
    };
    assert_eq!(schema("STRICT"), Vec::<String>::new());
    assert_eq!(schema(""), ["organizations_with(authz.role)"]);
}

#[test]
fn a_key_named_through_a_with_item_in_any_spelling_is_carried() {
    for body in [
        format!("WITH found (id) AS ({FOUNDED}) SELECT id FROM found"),
        format!(
            "WITH found AS ({}) SELECT key FROM found",
            FOUNDED.replace("SELECT organization.id", "SELECT organization.id AS key")
        ),
        "WITH found AS (
           SELECT id FROM public.organizations
           WHERE created_by_id = authz.caller_id()
             AND founded_at IS NULL
             AND authz.acting_installation_id() IS NULL
         )
         SELECT id FROM found"
            .to_owned(),
        format!("WITH found AS (({FOUNDED}) UNION {FOUNDED}) SELECT id FROM found"),
        format!(
            "WITH RECURSIVE reached (id) AS ({FOUNDED} UNION SELECT reached.id FROM reached)
             SELECT id FROM reached"
        ),
    ] {
        assert_eq!(
            founded(&founded_organizations(&body), "", Deployment::default()),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_with_item_column_holding_another_value_carries_no_key() {
    for body in [
        format!(
            "WITH found (id, parent_id) AS ({}) SELECT id FROM found",
            FOUNDED.replace(
                "SELECT organization.id",
                "SELECT organization.parent_id, organization.id"
            )
        ),
        format!(
            "WITH found AS ({}) SELECT coalesce FROM found",
            FOUNDED.replace(
                "SELECT organization.id",
                "SELECT COALESCE(organization.parent_id, organization.id)"
            )
        ),
    ] {
        assert_eq!(
            founded(&founded_organizations(&body), "", Deployment::default()),
            ["founded_organizations()"],
            "{body}"
        );
    }
}

#[test]
fn a_definer_returning_every_key_its_policy_admits_through_it_is_not_reported() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "{ORGANIZATIONS}
                 CREATE FUNCTION authz.every_organization() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
                     SELECT id FROM organizations $$;
                 CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
                   USING (id = ANY (ARRAY(SELECT authz.every_organization())));"
            ),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_quoted_definer_name_carries_the_key_as_written() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "{ORGANIZATIONS}
                 CREATE SCHEMA \"Authz\";
                 {}
                 CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
                   USING (id = ANY (ARRAY(SELECT \"Authz\".\"Founded organizations\"()))
                     AND (SELECT authz.acting_installation_id()) IS NULL);",
                founded_organizations(FOUNDED).replace(
                    "authz.founded_organizations()",
                    "\"Authz\".\"Founded organizations\"()"
                )
            ),
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_with_an_input_output_parameter_or_returning_its_input_carries_no_key() {
    let reported = |extra: &str, projected: &str| {
        founded(
            &founded_organizations(FOUNDED),
            &format!(
                "{AUDITOR_OWNS_FOUNDED}
                 CREATE FUNCTION {extra} RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     {} $$;",
                FOUNDED.replace("organization.id FROM", &format!("{projected} FROM"))
            ),
            Deployment::default(),
        )
    };
    assert_eq!(
        reported("authz.founded_from(INOUT wanted INT)", "organization.id"),
        ["founded_from(INT)"]
    );
    assert_eq!(
        reported("authz.echoed(wanted INT)", "wanted"),
        ["echoed(INT)"]
    );
}

#[test]
fn a_parameter_compared_directly_confines_only_in_a_strict_function() {
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            "CREATE ROLE app NOLOGIN;
             CREATE TYPE clearance AS ENUM ('public');
             CREATE TABLE notices (id INT, level clearance);
             ALTER TABLE notices ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON notices TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY public_notices ON notices FOR SELECT TO app USING (level = 'public');
             CREATE FUNCTION strict_notices(wanted clearance) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT notice.id FROM public.notices notice WHERE notice.level = wanted $$;
             CREATE FUNCTION lenient_notices(wanted clearance) RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT notice.id FROM public.notices notice WHERE notice.level = wanted $$;",
        ),
        ["lenient_notices(clearance)"]
    );
}

const ROLE: &str = "CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');";

/// Functions reported when `role` declares `authz.role`, `body` is the body
/// of `authz.resources_with(min_role)`, the policy on `resources` tests
/// `policy_set`, and `writable()` reads the resources
/// `authz.resources_with('writer')` returns.
fn exposed_through_ladder(
    deployment: Deployment,
    role: &str,
    body: &str,
    policy_set: &str,
) -> Vec<String> {
    exposed(
        deployment.with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             {role}
             CREATE TABLE grants (resource_id INT, role authz.role);
             CREATE TABLE edges (id INT, parent_id INT);
             CREATE TABLE resources (id INT PRIMARY KEY);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.granted(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.role >= min_role $$;
             CREATE FUNCTION authz.granted_below(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT permission.resource_id FROM public.grants permission
                 WHERE permission.role <= min_role $$;
             CREATE FUNCTION authz.other_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT edge.id FROM public.edges edge $$;
             CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
               LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 {body} $$;
             CREATE POLICY readable_resources ON resources FOR SELECT TO app
               USING (id = ANY (ARRAY(SELECT {policy_set})));
             CREATE FUNCTION writable() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.id IN (SELECT authz.resources_with('writer')) $$;"
        ),
    )
}

/// [`exposed_through_ladder`] over [`ROLE`] and a policy testing
/// `authz.resources_with('reader')`.
fn exposed_through_reader_ladder(body: &str) -> Vec<String> {
    exposed_through_ladder(
        Deployment::default(),
        ROLE,
        body,
        "authz.resources_with('reader')",
    )
}

#[test]
fn a_helper_testing_its_role_column_at_or_above_the_parameter_nests_its_sets() {
    let reported = |condition: &str| {
        exposed_through_reader_ladder(&format!(
            "SELECT permission.resource_id FROM public.grants permission WHERE {condition}"
        ))
    };
    for nested in [
        "permission.role >= min_role",
        "min_role <= permission.role",
        "permission.role > $1",
        "permission.resource_id > 0 AND (permission.role >= min_role OR permission.role = 'admin')",
    ] {
        assert_eq!(reported(nested), Vec::<String>::new(), "{nested}");
    }
    for unordered in [
        "permission.role <= min_role",
        "NOT (permission.role >= min_role)",
        "permission.role::text >= min_role::text",
        "permission.role >= min_role OR min_role = 'admin'",
    ] {
        assert_eq!(reported(unordered), ["writable()"], "{unordered}");
    }
}

#[test]
fn a_helper_passing_its_parameter_to_a_nested_helper_nests_its_sets() {
    for body in [
        "SELECT granted.id FROM authz.granted(min_role) granted (id)",
        "SELECT edge.id FROM public.edges edge
         WHERE edge.parent_id IS NULL OR edge.parent_id IN (SELECT authz.granted(min_role))",
        "WITH RECURSIVE reached (id) AS (
           SELECT granted.id FROM authz.granted(min_role) granted (id)
           UNION SELECT edge.id FROM reached JOIN public.edges edge ON edge.parent_id = reached.id)
         SELECT id FROM reached",
        "SELECT edge.id FROM public.edges edge
         WHERE EXISTS (SELECT 1 FROM authz.granted($1) granted (id) WHERE granted.id = edge.parent_id)",
    ] {
        assert_eq!(
            exposed_through_reader_ladder(body),
            Vec::<String>::new(),
            "{body}"
        );
    }
    for body in [
        "SELECT authz.granted_below(min_role)",
        "SELECT edge.id FROM public.edges edge EXCEPT SELECT authz.granted(min_role)",
        "SELECT edge.id FROM public.edges edge
         WHERE edge.parent_id NOT IN (SELECT authz.granted(min_role))",
        "SELECT edge.id FROM public.edges edge
         LEFT JOIN authz.granted(min_role) granted (id) ON granted.id = edge.parent_id
         WHERE granted.id IS NULL",
        "SELECT count(*)::INT FROM authz.granted(min_role)",
        "SELECT granted.id FROM authz.granted(min_role) granted (id) LIMIT 1",
    ] {
        assert_eq!(
            exposed_through_reader_ladder(body),
            ["writable()"],
            "{body}"
        );
    }
}

#[test]
fn the_ladder_follows_the_label_order_after_every_added_value() {
    let body = "SELECT authz.granted(min_role)";
    let reported = |role: &str| {
        exposed_through_ladder(
            Deployment::default(),
            role,
            body,
            "authz.resources_with('reader')",
        )
    };
    assert_eq!(
        reported(
            "CREATE TYPE authz.role AS ENUM ('writer', 'admin');
             ALTER TYPE authz.role ADD VALUE 'reader' BEFORE 'writer';"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        reported(
            "CREATE TYPE authz.role AS ENUM ('writer', 'admin');
             ALTER TYPE authz.role ADD VALUE 'reader' AFTER 'admin';"
        ),
        ["writable()"]
    );
}

#[test]
fn an_inferred_ladder_composes_with_declared_sets() {
    let body = "SELECT authz.granted(min_role)";
    let declared = Deployment::default()
        .with_set_within("authz.resources_with('reader')", "authz.other_resources()")
        .expect("both sets parse");
    assert_eq!(
        exposed_through_ladder(declared, ROLE, body, "authz.other_resources()"),
        Vec::<String>::new()
    );
    assert_eq!(
        exposed_through_ladder(Deployment::default(), ROLE, body, "authz.other_resources()"),
        ["writable()"]
    );
}

/// A schema where `authz.readable()` returns the resources `filter` admits
/// among those a private recursive helper, declared `volatility`, reaches
/// over `edges`, `helpers` declares further functions, and `policy` is the
/// read policy of `resources`.
fn private_helper_schema(volatility: &str, filter: &str, policy: &str, helpers: &str) -> String {
    format!(
        "CREATE ROLE app NOLOGIN;
         CREATE SCHEMA authz;
         CREATE TABLE resources (id INT PRIMARY KEY, hidden BOOLEAN NOT NULL);
         CREATE TABLE edges (id INT, parent_id INT);
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         ALTER TABLE edges ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON resources, edges TO app;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
         CREATE FUNCTION authz.reached() RETURNS SETOF INT
           LANGUAGE sql {volatility} SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             WITH RECURSIVE reached (id) AS (
               SELECT 1 UNION SELECT edge.id FROM reached JOIN public.edges edge ON edge.parent_id = reached.id)
             SELECT id FROM reached $$;
         REVOKE EXECUTE ON FUNCTION authz.reached() FROM app;
         {helpers}
         CREATE FUNCTION authz.readable() RETURNS SETOF INT
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.id FROM public.resources resource
             WHERE {filter} resource.id IN (SELECT authz.reached()) $$;
         CREATE POLICY readable_resources ON resources FOR SELECT TO app USING ({policy});
         CREATE POLICY readable_edges ON edges FOR SELECT TO app
           USING (id IN (SELECT authz.readable()));"
    )
}

/// Functions reported over [`private_helper_schema`] with no further
/// helpers.
fn exposed_behind_private_helper(volatility: &str, filter: &str, policy: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &private_helper_schema(volatility, filter, policy, ""),
    )
}

#[test]
fn a_private_helper_counts_when_the_policy_tests_every_value_its_caller_returns() {
    let tested = "id IN (SELECT authz.readable())";
    assert_eq!(
        exposed_behind_private_helper("STABLE", "", tested),
        Vec::<String>::new()
    );
    assert_eq!(
        exposed_behind_private_helper("VOLATILE", "", tested),
        ["readable()"]
    );
    assert_eq!(
        exposed_behind_private_helper("STABLE", "NOT resource.hidden AND", "NOT hidden"),
        ["readable()"]
    );
}

#[test]
fn a_private_helper_counts_only_while_every_function_it_reaches_only_reads() {
    let tested = "id IN (SELECT authz.readable())";
    let reported = |helper: &str, helpers: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &private_helper_schema(
                "STABLE",
                &format!("resource.id IN (SELECT authz.{helper}()) AND"),
                tested,
                &format!(
                    "{helpers}
                     CREATE FUNCTION authz.{helper}() RETURNS SETOF INT
                       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                         SELECT edge.id FROM public.edges edge
                         WHERE edge.parent_id IN (SELECT authz.{helper}_source()) $$;
                     REVOKE EXECUTE ON FUNCTION authz.{helper}() FROM app;"
                ),
            ),
        )
    };
    assert_eq!(
        reported(
            "looped",
            "CREATE FUNCTION authz.looped_source() RETURNS SETOF INT
               LANGUAGE sql STABLE AS $$ SELECT authz.looped() $$;"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        reported(
            "stamped",
            "CREATE FUNCTION authz.stamped_source() RETURNS SETOF INT
               LANGUAGE sql VOLATILE AS $$ SELECT 1 $$;"
        ),
        ["readable()"]
    );
    assert_eq!(
        reported(
            "native",
            "CREATE FUNCTION authz.native_source() RETURNS SETOF INT
               LANGUAGE plpython3u STABLE AS $$ return [1] $$;"
        ),
        ["readable()"]
    );
    assert_eq!(
        reported(
            "empty",
            "CREATE FUNCTION authz.empty_source() RETURNS SETOF INT
               LANGUAGE sql STABLE AS $$ $$;"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_private_helper_counts_only_for_a_caller_a_policy_can_call_alike() {
    let schema = private_helper_schema("STABLE", "", "id IN (SELECT authz.readable())", "");
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            &schema.replace(
                "authz.readable() RETURNS SETOF INT",
                "authz.readable(OUT id INT) RETURNS SETOF INT"
            )
        ),
        ["readable()"]
    );
}

#[test]
fn a_row_drawn_through_a_helper_call_lies_in_the_set_of_that_helper() {
    let reported = |policy_role: &str, drawn_from: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 {ROLE}
                 CREATE TABLE grants (resource_id INT, role authz.role);
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE FUNCTION authz.residual(min_role authz.role) RETURNS SETOF INT
                   LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.id IN (SELECT permission.resource_id FROM public.grants permission
                                           WHERE permission.role >= min_role) $$;
                 CREATE POLICY readable_resources ON resources FOR SELECT TO app
                   USING (id IN (SELECT authz.residual({policy_role})));
                 CREATE FUNCTION authz.resources_with(min_role authz.role) RETURNS SETOF INT
                   LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT residual.id FROM {drawn_from} $$;
                 CREATE FUNCTION authz.organizations_reaching(min_role authz.role) RETURNS SETOF INT
                   LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource
                     WHERE resource.id IN (SELECT authz.resources_with(min_role)) $$;"
            ),
        )
    };
    let through = |passed: &str| format!("authz.residual({passed}) residual (id)");
    assert_eq!(
        reported("'reader'", &through("min_role")),
        Vec::<String>::new()
    );
    assert_eq!(
        reported("'reader'", &through("'writer'")),
        Vec::<String>::new()
    );
    assert_eq!(
        reported("'admin'", &through("min_role")),
        ["organizations_reaching(authz.role)", "residual(authz.role)"]
    );
    for unknown in [
        through("min_role::text::authz.role"),
        "public.grants permission, authz.residual(permission.role) residual (id)".to_owned(),
    ] {
        assert_eq!(
            reported("'reader'", &unknown),
            ["organizations_reaching(authz.role)"],
            "{unknown}"
        );
    }
}

#[test]
fn a_row_drawn_through_helpers_returning_an_out_column_keeps_its_conditions() {
    let reported = |condition: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
                   hidden BOOLEAN NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY readable_resources ON resources FOR SELECT TO app USING (NOT hidden);
                 CREATE FUNCTION authz.listed(OUT id INT) RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {condition} $$;
                 CREATE FUNCTION authz.visible_ids(OUT id INT) RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT listed.id FROM authz.listed() listed $$;
                 CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource
                     WHERE resource.id IN (SELECT authz.visible_ids()) $$;"
            ),
        )
    };
    assert_eq!(reported("NOT resource.hidden"), Vec::<String>::new());
    assert_eq!(
        reported("resource.organization_id > 0"),
        ["listed()", "organizations_reaching()"]
    );
}

#[test]
fn a_row_drawn_through_invoker_helpers_keeps_their_conditions() {
    let reported = |condition: &str, tested: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
                   hidden BOOLEAN NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY readable_resources ON resources FOR SELECT TO app USING (NOT hidden);
                 CREATE FUNCTION authz.listed() RETURNS SETOF INT
                   LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {condition} $$;
                 CREATE FUNCTION authz.visible_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                     SELECT listed.id FROM authz.listed() listed (id) $$;
                 CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource
                     WHERE resource.id IN (SELECT authz.{tested}()) $$;"
            ),
        )
    };
    for tested in ["listed", "visible_ids"] {
        assert_eq!(
            reported("NOT resource.hidden", tested),
            Vec::<String>::new(),
            "{tested}"
        );
        assert_eq!(
            reported("resource.organization_id > 0", tested),
            ["organizations_reaching()"],
            "{tested}"
        );
    }
}

#[test]
fn a_row_held_equal_to_a_helper_value_keeps_the_conditions_it_is_drawn_under() {
    let reported = |condition: &str, read: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
                   hidden BOOLEAN NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY readable_resources ON resources FOR SELECT TO app USING (NOT hidden);
                 CREATE FUNCTION authz.listed() RETURNS SETOF INT
                   LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {condition} $$;
                 CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource {read} $$;"
            ),
        )
    };
    for read in [
        "JOIN authz.listed() listed (id) ON listed.id = resource.id",
        "CROSS JOIN authz.listed() listed (id) WHERE resource.id = listed.id",
        "JOIN authz.listed() listed (id) ON (listed.id, 1) = (resource.id, 1)",
        "CROSS JOIN authz.listed() listed (id) WHERE (resource.id, 1) = (listed.id, 1)",
        "WHERE resource.id IN (SELECT listed.id FROM authz.listed() listed (id))",
        "WHERE EXISTS (SELECT 1 FROM authz.listed() listed (id) WHERE listed.id = resource.id)",
        "LEFT JOIN authz.listed() listed (id) ON TRUE WHERE listed.id = resource.id",
        "WHERE resource.id IN (SELECT authz.listed())
           OR (NOT resource.hidden AND resource.id > 5)",
        "WHERE (resource.id IN (SELECT authz.listed())
             AND resource.organization_id = length(current_user))
           OR NOT resource.hidden",
    ] {
        assert_eq!(
            reported("NOT resource.hidden", read),
            Vec::<String>::new(),
            "{read}"
        );
        assert_eq!(
            reported("resource.organization_id > 0", read),
            ["organizations_reaching()"],
            "{read}"
        );
    }
    for read in [
        "LEFT JOIN authz.listed() listed (id) ON listed.id = resource.id",
        "WHERE NOT EXISTS (SELECT 1 FROM authz.listed() listed (id) WHERE listed.id = resource.id)",
        "WHERE resource.id IN (SELECT authz.listed()) OR resource.id > 5",
        "WHERE resource.id IN (SELECT authz.listed())
           OR resource.organization_id = length(current_user)",
        "JOIN authz.listed() listed (id) ON listed.id > resource.id",
    ] {
        assert_eq!(
            reported("NOT resource.hidden", read),
            ["organizations_reaching()"],
            "{read}"
        );
    }
}

#[test]
fn a_helper_passed_one_label_spelled_two_ways_yields_one_set() {
    assert_eq!(
        exposed_through_ladder(
            Deployment::default(),
            ROLE,
            "SELECT authz.granted(min_role)",
            "authz.resources_with('writer'::authz.role)"
        ),
        Vec::<String>::new()
    );
}

/// [`ROLE`] and helpers over `public.grants` the ladder reads only in part.
const ROLE_AND_HELPERS: &str = "
    CREATE TYPE authz.role AS ENUM ('reader', 'writer', 'admin');
    CREATE FUNCTION authz.volatile_granted(min_role authz.role) RETURNS SETOF INT
      LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT permission.resource_id FROM public.grants permission
        WHERE permission.role >= min_role $$;
    CREATE FUNCTION authz.procedural_granted(min_role authz.role) RETURNS SETOF INT
      LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          RETURN QUERY SELECT permission.resource_id FROM public.grants permission
          WHERE permission.role >= min_role;
        END $$;
    CREATE FUNCTION authz.granted_in(tenant INT, min_role authz.role) RETURNS SETOF INT
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT permission.resource_id FROM public.grants permission
        WHERE permission.resource_id > tenant AND permission.role >= min_role $$;
    CREATE FUNCTION authz.granted_rows(min_role authz.role, OUT id INT) RETURNS SETOF INT
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT permission.resource_id FROM public.grants permission
        WHERE permission.role >= min_role $$;
    CREATE FUNCTION authz.granted_any(VARIADIC roles authz.role[]) RETURNS SETOF INT
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT permission.resource_id FROM public.grants permission
        WHERE permission.role = ANY (roles) $$;";

/// [`exposed_through_ladder`] over [`ROLE_AND_HELPERS`] and a policy
/// testing `authz.resources_with('reader')`.
fn exposed_through_helpers(body: &str) -> Vec<String> {
    exposed_through_ladder(
        Deployment::default(),
        ROLE_AND_HELPERS,
        body,
        "authz.resources_with('reader')",
    )
}

#[test]
fn a_helper_reading_its_parameter_through_nested_queries_nests_its_sets() {
    for body in [
        "SELECT edge.id FROM public.edges edge",
        "WITH other AS (SELECT edge.id FROM public.edges edge)
         SELECT granted.id FROM authz.granted(min_role) granted (id)
         WHERE granted.id IN (SELECT id FROM other)",
        "(SELECT authz.granted(min_role)) UNION (SELECT authz.granted(min_role))",
        "SELECT * FROM authz.granted(min_role)",
        "SELECT sub.id FROM (SELECT authz.granted(min_role) AS id) sub",
        "SELECT granted.id
         FROM (authz.granted(min_role) granted (id) JOIN public.edges edge ON edge.id = granted.id)",
        "SELECT authz.granted_in(1, min_role)",
        "SELECT authz.granted((min_role))",
        "SELECT granted.id FROM authz.granted_rows(min_role) granted",
        "SELECT edge.id FROM public.edges edge
         WHERE edge.parent_id = ANY (ARRAY(SELECT authz.granted(min_role)))",
        "SELECT permission.resource_id FROM public.grants permission
         WHERE permission.role >= (min_role)",
    ] {
        assert_eq!(exposed_through_helpers(body), Vec::<String>::new(), "{body}");
    }
}

#[test]
fn a_helper_whose_descent_the_ladder_cannot_read_is_reported() {
    for body in [
        "SELECT authz.volatile_granted(min_role)",
        "SELECT authz.procedural_granted(min_role)",
        "SELECT authz.resources_with(min_role)",
        "SELECT authz.granted_any(min_role)",
        "SELECT authz.missing(min_role)",
        "SELECT granted.id FROM authz.missing(min_role) granted (id)",
        "SELECT granted.id FROM authz.granted(min_role) WITH ORDINALITY granted (id, n)",
        "SELECT authz.other_resources() FROM authz.granted(min_role) granted (id)",
        "SELECT DISTINCT ON (granted.id) granted.id FROM authz.granted(min_role) granted (id)",
        "WITH below (id) AS (SELECT authz.granted_below(min_role)) SELECT id FROM below",
        "SELECT edge.id FROM public.edges edge UNION VALUES ((SELECT 1 WHERE min_role = 'admin'))",
        "SELECT edge.id FROM public.edges edge
         JOIN public.grants permission ON permission.role <= min_role",
        "SELECT edge.id FROM public.edges edge
         JOIN authz.granted_below(min_role) granted (id) ON granted.id = edge.id",
        "SELECT listed.id FROM unnest(ARRAY[min_role::text::INT]) listed (id)",
        "SELECT edge.id FROM public.edges edge WHERE edge.parent_id = ANY (ARRAY[min_role::text::INT])",
        "SELECT edge.id FROM public.edges edge WHERE edge.parent_id = ANY (array(min_role))",
        "SELECT listed.id FROM (SELECT permission.resource_id AS id, NULL AS role
         FROM public.grants permission) listed WHERE listed.role >= min_role",
        "SELECT permission.resource_id FROM public.grants permission, public.grants other
         WHERE role >= min_role",
    ] {
        assert_eq!(exposed_through_helpers(body), ["writable()"], "{body}");
    }
}

#[test]
fn a_policy_passing_its_label_other_than_as_one_literal_is_not_nested() {
    for policy_set in [
        "authz.resources_with(current_setting('app.role')::authz.role)",
        "authz.resources_with(min_role => 'reader')",
    ] {
        assert_eq!(
            exposed_through_ladder(
                Deployment::default(),
                ROLE,
                "SELECT authz.granted(min_role)",
                policy_set
            ),
            ["writable()"],
            "{policy_set}"
        );
    }
}

#[test]
fn a_declared_set_nests_through_a_ladder_over_every_other_argument_alike() {
    let reported = |within: &str, policy_set: &str| {
        let declared = Deployment::default()
            .with_set_within("authz.resources_with('writer')", within)
            .expect("both sets parse");
        exposed_through_ladder(
            declared,
            ROLE_AND_HELPERS,
            "SELECT authz.granted(min_role)",
            policy_set,
        )
    };
    assert_eq!(
        reported(
            "authz.granted_in(1, 'writer')",
            "authz.granted_in(1, 'reader')"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        reported(
            "authz.granted_in(1, 'writer')",
            "authz.granted_in(2, 'reader')"
        ),
        ["writable()"]
    );
    assert_eq!(
        reported("authz.missing()", "authz.other_resources()"),
        ["writable()"]
    );
}

#[test]
fn the_default_constrainer_runs_the_function_rules_at_their_group_levels() {
    let found = findings(
        &DefaultConstrainer::<ParserDB>::default(),
        &format!(
            "{PROTECTED}
             CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
               SET search_path = public AS 'SELECT count(*) FROM docs';
             CREATE FUNCTION unpinned() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
               AS 'SELECT 1';"
        ),
    );
    let function_rules: Vec<_> = found
        .into_iter()
        .filter(|(rule, _, _)| {
            rule.starts_with("definer_") || rule == "exposed_definer_over_protected_table"
        })
        .collect();
    assert_eq!(
        function_rules,
        [
            (
                "definer_schema_without_default_revoke".to_owned(),
                Level::Warn,
                "doc_count()".to_owned()
            ),
            (
                "definer_temporary_schema_not_last".to_owned(),
                Level::Deny,
                "doc_count()".to_owned()
            ),
            (
                "definer_without_owner".to_owned(),
                Level::Warn,
                "doc_count()".to_owned()
            ),
            (
                "definer_without_owner".to_owned(),
                Level::Warn,
                "unpinned()".to_owned()
            ),
            (
                "definer_without_search_path".to_owned(),
                Level::Deny,
                "unpinned()".to_owned()
            ),
            (
                "exposed_definer_over_protected_table".to_owned(),
                Level::Warn,
                "doc_count()".to_owned()
            ),
        ]
    );
}

/// Functions reported when `authz.kinded()` returns the resources `filter`
/// admits and `policy` is the read policy of `resources`, both free to test
/// pairs against `authz.capped()`.
fn exposed_through_pairs(filter: &str, policy: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE caps (resource_id INT, kind TEXT);
             CREATE TABLE resources (id INT PRIMARY KEY, kind TEXT NOT NULL);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.capped() RETURNS TABLE (resource_id INT, kind TEXT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT cap.resource_id, cap.kind FROM public.caps cap $$;
             CREATE POLICY readable_resources ON resources FOR SELECT TO app USING ({policy});
             CREATE FUNCTION authz.kinded() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource WHERE {filter} $$;"
        ),
    )
}

#[test]
fn a_column_fixed_to_a_literal_stands_for_it_in_a_tested_pair() {
    let by_kind = "(id, kind) IN (SELECT * FROM authz.capped())";
    let by_literal = "(id, 'organization') IN (SELECT * FROM authz.capped())";
    let literal_pair = "(resource.id, 'organization') IN (SELECT * FROM authz.capped())";
    let column_pair = "(resource.id, resource.kind) IN (SELECT * FROM authz.capped())";
    for (filter, policy) in [
        (
            format!("resource.kind = 'organization' AND {literal_pair}"),
            by_kind,
        ),
        (
            format!("'organization' = resource.kind AND {literal_pair}"),
            by_kind,
        ),
        (
            format!("resource.kind = 'organization' AND {column_pair}"),
            by_literal,
        ),
        (
            format!("(resource.kind, resource.id) = ('organization', 1) AND {literal_pair}"),
            by_kind,
        ),
    ] {
        assert_eq!(
            exposed_through_pairs(&filter, policy),
            Vec::<String>::new(),
            "{filter}"
        );
    }
    for (filter, policy) in [
        (literal_pair.to_owned(), by_kind),
        (
            format!("resource.kind = 'project' AND {literal_pair}"),
            by_kind,
        ),
        (
            format!("resource.kind <> 'organization' AND {literal_pair}"),
            by_kind,
        ),
        (
            format!("resource.kind = 'project' AND {column_pair}"),
            by_literal,
        ),
    ] {
        assert_eq!(
            exposed_through_pairs(&filter, policy),
            ["kinded()"],
            "{filter}"
        );
    }
}

/// Functions reported over organizations keyed by `(namespace_id, id)`, the
/// policy admitting the rows whose `tested` pair lies in the set of
/// `authz.founded_organizations()`, which returns pairs through `body`.
fn founded_pairs(body: &str, tested: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE public.organizations (namespace_id INT NOT NULL, id INT NOT NULL,
               created_by_id INT NOT NULL, founded_at TIMESTAMP, PRIMARY KEY (namespace_id, id));
             ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.organizations TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.caller_id() RETURNS INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
             CREATE FUNCTION authz.founded_organizations() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {body} $$;
             CREATE POLICY organizations_select ON public.organizations FOR SELECT TO app
               USING ({tested} IN (SELECT * FROM authz.founded_organizations()));"
        ),
    )
}

const FOUNDED_PAIRS: &str =
    "SELECT organization.namespace_id, organization.id FROM public.organizations organization
     WHERE organization.created_by_id = authz.caller_id() AND organization.founded_at IS NULL";

#[test]
fn a_definer_returning_the_key_pairs_its_policy_admits_through_it_is_not_reported() {
    let pair = "(namespace_id, id)";
    for body in [
        FOUNDED_PAIRS.to_owned(),
        format!("WITH found AS ({FOUNDED_PAIRS}) SELECT namespace_id, id FROM found"),
        format!(
            "WITH found (namespace_id, id) AS ({FOUNDED_PAIRS})
             SELECT found.namespace_id, found.id FROM found"
        ),
    ] {
        assert_eq!(founded_pairs(&body, pair), Vec::<String>::new(), "{body}");
    }
    for (body, tested) in [
        (FOUNDED_PAIRS.to_owned(), "(id, namespace_id)"),
        (
            FOUNDED_PAIRS.replace(
                "organization.namespace_id, organization.id FROM",
                "organization.id, organization.namespace_id FROM",
            ),
            pair,
        ),
        (
            FOUNDED_PAIRS.replace("organization.id FROM", "organization.id + 0 FROM"),
            pair,
        ),
        (
            format!(
                "WITH found (id, namespace_id) AS ({FOUNDED_PAIRS}) SELECT namespace_id, id FROM found"
            ),
            pair,
        ),
        (
            format!("WITH found AS ({FOUNDED_PAIRS}) SELECT id, namespace_id FROM found"),
            pair,
        ),
    ] {
        assert_eq!(
            founded_pairs(&body, tested),
            ["founded_organizations()"],
            "{body} {tested}"
        );
    }
}

/// Functions reported over teams keyed by namespaced pairs, the policy of
/// `teams` testing a pair against `authz.member_teams()`, with
/// `authz.administered_teams()` returning the pairs of the team members
/// `administered` keeps and `authz.team_admin_organizations()` reading the
/// teams whose `tested` pair `authz.administered_teams()` returns.
fn namespaced_teams(administered: &str, tested: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE teams (namespace_id INT NOT NULL, id INT NOT NULL, organization_id INT NOT NULL,
               PRIMARY KEY (namespace_id, id));
             CREATE TABLE team_members (team_namespace_id INT NOT NULL, team_id INT NOT NULL,
               user_id TEXT NOT NULL, admin BOOLEAN NOT NULL,
               PRIMARY KEY (team_namespace_id, team_id, user_id),
               FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams (namespace_id, id));
             ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON teams, team_members TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.member_teams() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.team_namespace_id, member.team_id FROM public.team_members member
                 WHERE member.user_id = current_setting('app.user_id', true) $$;
             CREATE FUNCTION authz.administered_teams() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.team_namespace_id, member.team_id FROM public.team_members member
                 WHERE {administered} AND member.admin $$;
             CREATE FUNCTION authz.team_admin_organizations() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT team.organization_id FROM public.teams team
                 WHERE {tested} IN (SELECT * FROM authz.administered_teams()) $$;
             CREATE POLICY team_members_select ON team_members FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             CREATE POLICY teams_select ON teams FOR SELECT TO app
               USING ((namespace_id, id) IN (SELECT * FROM authz.member_teams()));"
        ),
    )
}

#[test]
fn a_row_tested_as_a_pair_against_a_helper_keeps_what_the_helper_draws_it_under() {
    let caller = "member.user_id = current_setting('app.user_id', true)";
    let pair = "(team.namespace_id, team.id)";
    assert_eq!(namespaced_teams(caller, pair), Vec::<String>::new());
    assert_eq!(
        namespaced_teams(caller, "(team.id, team.namespace_id)"),
        ["team_admin_organizations()"]
    );
    assert_eq!(
        namespaced_teams("TRUE", pair),
        ["administered_teams()", "team_admin_organizations()"]
    );
}

/// Functions reported over team members whose policy tests their
/// organization pair against `authz.member_organizations()`, which projects
/// `organization` of the caller's active memberships, and
/// `authz.administered_teams()` reading the members `joined` to memberships.
fn namespaced_members(organization: &str, joined: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE memberships (organization_namespace_id INT NOT NULL,
               organization_id INT NOT NULL, user_id TEXT NOT NULL, active BOOLEAN NOT NULL,
               PRIMARY KEY (organization_namespace_id, organization_id, user_id));
             CREATE TABLE team_members (team_id INT NOT NULL, organization_namespace_id INT NOT NULL,
               organization_id INT NOT NULL, user_id TEXT NOT NULL, admin BOOLEAN NOT NULL,
               PRIMARY KEY (team_id, user_id));
             ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
             ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON memberships, team_members TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION authz.member_organizations() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT {organization} FROM public.memberships membership
                 WHERE membership.user_id = current_setting('app.user_id', true) AND membership.active $$;
             CREATE FUNCTION authz.administered_teams() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT member.team_id FROM public.team_members member
                 {joined} public.memberships membership
                   ON membership.organization_namespace_id = member.organization_namespace_id
                   AND membership.organization_id = member.organization_id
                   AND membership.user_id = member.user_id AND membership.active
                 WHERE member.user_id = current_setting('app.user_id', true) AND member.admin $$;
             CREATE POLICY memberships_select ON memberships FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             CREATE POLICY team_members_select ON team_members FOR SELECT TO app
               USING ((organization_namespace_id, organization_id)
                 IN (SELECT * FROM authz.member_organizations()));"
        ),
    )
}

#[test]
fn a_joined_row_meeting_a_pair_helpers_filter_proves_the_pair_in_its_set() {
    let organization = "membership.organization_namespace_id, membership.organization_id";
    assert_eq!(
        namespaced_members(organization, "JOIN"),
        Vec::<String>::new()
    );
    assert_eq!(
        namespaced_members(organization, "LEFT JOIN"),
        ["administered_teams()"]
    );
    assert_eq!(
        namespaced_members(
            "membership.organization_id, membership.organization_namespace_id",
            "JOIN"
        ),
        ["administered_teams()"]
    );
}

#[test]
fn a_helper_projecting_one_column_of_a_pair_helper_draws_that_column() {
    let reported = |projected: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA authz;
                 CREATE TABLE resources (id INT PRIMARY KEY, parent_id INT NOT NULL,
                   organization_id INT NOT NULL, hidden BOOLEAN NOT NULL);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE POLICY readable_resources ON resources FOR SELECT TO app USING (NOT hidden);
                 CREATE FUNCTION authz.listed() RETURNS TABLE (id INT, parent_id INT)
                   LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id, resource.parent_id FROM public.resources resource
                     WHERE NOT resource.hidden $$;
                 CREATE FUNCTION authz.visible_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                     SELECT listed.{projected} FROM authz.listed() listed $$;
                 CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.organization_id FROM public.resources resource
                     WHERE resource.id IN (SELECT authz.visible_ids()) $$;"
            ),
        )
    };
    assert_eq!(reported("id"), Vec::<String>::new());
    assert_eq!(reported("parent_id"), ["organizations_reaching()"]);
}

/// Functions reported where `authz.listed()` returns the `listed` columns
/// of the resources the policy admits, `authz.visible_pairs()` returns the
/// pairs `SELECT {projected}` yields, and `authz.organizations_reaching()`
/// reads the resources whose `tested` row `authz.visible_pairs()` returns.
fn visible_pairs_reaching(listed: &str, projected: &str, tested: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE resources (id INT PRIMARY KEY, parent_id INT NOT NULL,
               organization_id INT NOT NULL, hidden BOOLEAN NOT NULL);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY readable_resources ON resources FOR SELECT TO app USING (NOT hidden);
             CREATE FUNCTION authz.listed() RETURNS TABLE ({listed})
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id, resource.parent_id FROM public.resources resource
                 WHERE NOT resource.hidden $$;
             CREATE FUNCTION authz.visible_pairs() RETURNS TABLE (parent_id INT, id INT)
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT {projected} $$;
             CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.organization_id FROM public.resources resource
                 WHERE {tested} IN (SELECT * FROM authz.visible_pairs()) $$;"
        ),
    )
}

const LISTED: &str = "id INT, parent_id INT";

const TESTED_PAIR: &str = "(resource.parent_id, resource.id)";

#[test]
fn a_pair_joining_a_helper_column_to_another_relations_column_draws_nothing() {
    assert_eq!(
        visible_pairs_reaching(
            LISTED,
            "listed.parent_id, listed.id FROM authz.listed() listed",
            TESTED_PAIR
        ),
        Vec::<String>::new()
    );
    let joined = "FROM authz.listed() listed CROSS JOIN authz.listed() other";
    assert_eq!(
        visible_pairs_reaching(
            LISTED,
            &format!("listed.parent_id, listed.id {joined}"),
            TESTED_PAIR
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        visible_pairs_reaching(
            LISTED,
            &format!("listed.parent_id, other.id {joined}"),
            TESTED_PAIR
        ),
        ["organizations_reaching()"]
    );
}

#[test]
fn a_row_wider_or_narrower_than_the_rows_a_helper_draws_draws_nothing() {
    assert_eq!(
        visible_pairs_reaching(
            LISTED,
            "listed.parent_id, listed.id FROM authz.listed() listed",
            "resource.id"
        ),
        ["organizations_reaching()"]
    );
    assert_eq!(
        visible_pairs_reaching(
            "id INT, parent_id INT, extra INT",
            "listed.parent_id, listed.extra FROM authz.listed() listed",
            TESTED_PAIR
        ),
        ["organizations_reaching()"]
    );
}

/// The definers the rule reports where `authz.profile_organization()` is
/// declared by `helper` over `body`, a policy and a definer both keep the
/// `resources` rows whose organization is `tested`, and `granted` runs last.
fn profile_helper_exposed(helper: &str, body: &str, tested: &str, granted: &str) -> Vec<String> {
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE SCHEMA authz;
             CREATE TABLE profiles (user_id TEXT PRIMARY KEY, organization_id INT NOT NULL);
             CREATE TABLE guarded_profiles (user_id TEXT PRIMARY KEY, organization_id INT NOT NULL);
             CREATE TABLE private_profiles (user_id TEXT PRIMARY KEY, organization_id INT NOT NULL);
             CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             ALTER TABLE guarded_profiles ENABLE ROW LEVEL SECURITY;
             ALTER TABLE guarded_profiles FORCE ROW LEVEL SECURITY;
             GRANT SELECT ON resources, profiles, guarded_profiles TO app;
             CREATE POLICY own_profiles ON guarded_profiles FOR SELECT TO app
               USING (user_id = current_setting('app.user_id', true));
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE FUNCTION public.profile_of(user_id TEXT) RETURNS INT
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT profile.organization_id FROM public.profiles profile
                 WHERE profile.user_id = profile_of.user_id $$;
             CREATE FUNCTION authz.profile_organization() RETURNS INT
               {helper} AS $$ {body} $$;
             CREATE FUNCTION authz.organization() RETURNS INT
               LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
                 SELECT authz.profile_organization() $$;
             CREATE POLICY organization_resources ON resources FOR SELECT TO app
               USING (organization_id = {tested});
             CREATE FUNCTION authz.resource_ids() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE resource.organization_id = {tested} $$;
             {granted}"
        ),
    )
}

#[test]
fn an_invoker_helper_reading_alike_for_every_caller_confines_a_filter() {
    const READS_PROFILE: &str = "SELECT profile.organization_id FROM public.profiles profile
        WHERE profile.user_id = current_setting('app.user_id', true)";
    let alike = "LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp";
    let unpinned = "LANGUAGE sql STABLE";
    let revoked = "REVOKE EXECUTE ON FUNCTION authz.profile_organization() FROM app;";
    for tested in [
        "authz.profile_organization()",
        "(SELECT authz.profile_organization())",
        "authz.organization()",
    ] {
        for (helper, body) in [
            (alike, READS_PROFILE),
            (
                alike,
                "WITH own AS (SELECT profile.organization_id FROM public.profiles profile
                   WHERE profile.user_id = current_setting('app.user_id', true))
                 SELECT own.organization_id FROM own",
            ),
            (unpinned, READS_PROFILE),
            (
                unpinned,
                "SELECT public.profile_of(pg_catalog.current_setting('app.user_id', true))",
            ),
        ] {
            assert_eq!(
                profile_helper_exposed(helper, body, tested, ""),
                Vec::<String>::new(),
                "{tested} {helper} {body}"
            );
        }
        for (helper, body, granted) in [
            (
                unpinned,
                "SELECT profile.organization_id FROM profiles profile
                 WHERE profile.user_id = current_setting('app.user_id', true)",
                "",
            ),
            (
                unpinned,
                "SELECT profile_of(current_setting('app.user_id', true))",
                "",
            ),
            (
                "LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp",
                READS_PROFILE,
                "",
            ),
            (
                "LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp",
                "BEGIN RETURN 1; END",
                "",
            ),
            (alike, "SELECT length(current_user)", ""),
            (
                alike,
                "SELECT profile.organization_id FROM public.guarded_profiles profile
                 WHERE profile.user_id = current_setting('app.user_id', true)",
                "",
            ),
            (
                alike,
                "SELECT profile.organization_id FROM public.private_profiles profile
                 WHERE profile.user_id = current_setting('app.user_id', true)",
                "",
            ),
            (alike, READS_PROFILE, revoked),
            (
                "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp",
                READS_PROFILE,
                revoked,
            ),
        ] {
            assert_eq!(
                profile_helper_exposed(helper, body, tested, granted),
                ["resource_ids()"],
                "{tested} {helper} {body} {granted}"
            );
        }
    }
}

/// The definers the rule reports where a policy shows the caller's own
/// `resources` rows that `policy` keeps and definer `probe_<n>()` returns
/// the caller's own rows that the `n`-th of `filters` keeps.
fn shown_exposed(policy: &str, filters: &[&str]) -> Vec<String> {
    let definers = filters
        .iter()
        .enumerate()
        .map(|(index, filter)| {
            format!(
                "CREATE FUNCTION probe_{index}() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource
                     WHERE resource.owner = current_setting('app.user_id', true) AND {filter} $$;"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE resources (id INT, owner TEXT, hidden BOOLEAN);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY own_shown ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true) AND {policy});
             {definers}"
        ),
    )
}

#[test]
fn a_boolean_compared_with_a_literal_reads_as_itself_or_its_negation() {
    assert_eq!(
        shown_exposed(
            "hidden = false",
            &[
                "NOT resource.hidden",
                "resource.hidden <> true",
                "false = resource.hidden",
                "resource.hidden IS NOT TRUE",
                "resource.hidden = true",
            ],
        ),
        ["probe_3()", "probe_4()"]
    );
    assert_eq!(
        shown_exposed(
            "NOT hidden",
            &[
                "resource.hidden = false",
                "true <> resource.hidden",
                "resource.hidden",
            ],
        ),
        ["probe_2()"]
    );
    assert_eq!(
        shown_exposed(
            "hidden",
            &[
                "resource.hidden = true",
                "resource.hidden <> false",
                "resource.hidden = false",
            ],
        ),
        ["probe_2()"]
    );
}

#[test]
fn an_auth_helper_without_its_own_search_path_confines_a_filter() {
    let reported = |tested: &str| {
        exposed(
            Deployment::default().with_app_role("app"),
            &format!(
                "CREATE ROLE app NOLOGIN;
                 CREATE SCHEMA auth;
                 CREATE TABLE resources (id INT PRIMARY KEY, owner_id UUID, organization_id INT);
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources TO app;
                 ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
                 ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
                 CREATE FUNCTION auth.uid() RETURNS UUID LANGUAGE sql STABLE AS $$
                   SELECT coalesce(
                     nullif(current_setting('request.jwt.claim.sub', true), ''),
                     (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
                   )::uuid $$;
                 CREATE FUNCTION auth.jwt() RETURNS JSONB LANGUAGE sql STABLE AS $$
                   SELECT coalesce(
                     nullif(current_setting('request.jwt.claim', true), ''),
                     nullif(current_setting('request.jwt.claims', true), '')
                   )::jsonb $$;
                 CREATE POLICY readable ON resources FOR SELECT TO app USING ({tested});
                 CREATE FUNCTION public.resource_ids() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {tested} $$;"
            ),
        )
    };
    for tested in [
        "owner_id = auth.uid()",
        "owner_id = (SELECT auth.uid())",
        "organization_id = (auth.jwt() ->> 'organization_id')::int",
    ] {
        assert_eq!(reported(tested), Vec::<String>::new(), "{tested}");
    }
}

/// The definers the rule reports where a policy keeps the `resources` rows
/// meeting `policy` and definer `probe_<n>()` returns those meeting the
/// `n`-th of `filters`.
fn listed_exposed(policy: &str, filters: &[&str]) -> Vec<String> {
    let definers = filters
        .iter()
        .enumerate()
        .map(|(index, filter)| {
            format!(
                "CREATE FUNCTION probe_{index}() RETURNS SETOF INT
                   LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                     SELECT resource.id FROM public.resources resource WHERE {filter} $$;"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    exposed(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE memberships (user_id TEXT, organization_id INT, role TEXT);
             CREATE TABLE resources (id INT, organization_id INT, kind TEXT);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON memberships, resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY listed ON resources FOR SELECT TO app USING ({policy});
             {definers}"
        ),
    )
}

#[test]
fn a_value_within_a_policys_list_confines_a_filter() {
    for policy in ["kind IN ('a', 'b')", "kind = ANY (ARRAY['a', 'b'])"] {
        assert_eq!(
            listed_exposed(
                policy,
                &[
                    "resource.kind = 'a'",
                    "'b' = resource.kind",
                    "resource.kind IN ('b', 'a')",
                    "resource.kind IN ('a', 'c')",
                    "resource.kind = 'c'",
                ],
            ),
            ["probe_3()", "probe_4()"],
            "{policy}"
        );
    }
    let member = |row: &str, role: &str| {
        format!(
            "EXISTS (SELECT 1 FROM public.memberships m
               WHERE m.organization_id = {row}.organization_id
                 AND m.user_id = current_setting('app.user_id', true) AND m.role {role})"
        )
    };
    for listed in ["IN ('admin', 'owner')", "= ANY (ARRAY['admin', 'owner'])"] {
        assert_eq!(
            listed_exposed(
                &member("resources", listed),
                &[
                    &member("resource", "= 'admin'"),
                    &member("resource", "IN ('owner')"),
                    &member("resource", "IN ('admin', 'guest')"),
                ],
            ),
            ["probe_2()"],
            "{listed}"
        );
    }
}

#[test]
fn a_definer_setting_a_parameter_in_its_query_is_reported() {
    assert_eq!(
        shown_exposed(
            "NOT hidden",
            &[
                "NOT resource.hidden AND pg_catalog.set_config('app.user_id', 'admin', true) IS NOT NULL",
                "NOT resource.hidden AND (SELECT set_config('app.user_id', 'admin', true)) IS NOT NULL",
                "NOT resource.hidden AND set_config('application_name', 'probe', true) IS NOT NULL",
                "NOT resource.hidden AND random() < 0.5",
            ],
        ),
        ["probe_0()", "probe_1()", "probe_2()"]
    );
    assert_eq!(
        exposed(
            Deployment::default().with_app_role("app"),
            "CREATE ROLE app NOLOGIN;
             CREATE TABLE resources (id INT, owner TEXT, hidden BOOLEAN);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON resources TO app;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO app;
             CREATE POLICY own ON resources FOR SELECT TO app
               USING (owner = current_setting('app.user_id', true));
             CREATE FUNCTION public.act_as(name TEXT) RETURNS TEXT LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS $$
                 SELECT set_config('app.user_id', name, true) $$;
             CREATE FUNCTION public.admin_resources() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT resource.id FROM public.resources resource
                 WHERE public.act_as('admin') IS NOT NULL
                   AND resource.owner = current_setting('app.user_id', true) $$;"
        ),
        ["admin_resources()"]
    );
}

const KINDED_BLOCKS: &str = "
    CREATE ROLE authenticated NOLOGIN;
    CREATE ROLE bot_installation NOLOGIN;
    CREATE ROLE delegated NOLOGIN;
    CREATE SCHEMA authz;
    CREATE SCHEMA authz_private;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    CREATE FUNCTION authz.caller_kind() RETURNS TEXT
      LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
        SELECT current_setting('role') $$;
    CREATE FUNCTION authz.caller_id() RETURNS UUID
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
    CREATE FUNCTION authz.is_platform_operator() RETURNS BOOLEAN
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT current_setting('app.operator', true) = 'yes' $$;
    CREATE FUNCTION authz_private.user_id(caller_kind TEXT) RETURNS UUID
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT CASE WHEN caller_kind IN ('authenticated', 'delegated')
          THEN authz.caller_id() END $$;
    CREATE FUNCTION authz.user_id() RETURNS UUID
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT authz_private.user_id(authz.caller_kind()) $$;
    GRANT USAGE ON SCHEMA authz TO authenticated, bot_installation, delegated;
    GRANT EXECUTE ON FUNCTION authz.caller_kind(), authz.caller_id(), authz.user_id(),
      authz.is_platform_operator() TO authenticated, bot_installation, delegated;
    CREATE TABLE platform_user_blocks (id UUID PRIMARY KEY, expires_at TIMESTAMPTZ);
    ALTER TABLE platform_user_blocks ENABLE ROW LEVEL SECURITY;
    ALTER TABLE platform_user_blocks FORCE ROW LEVEL SECURITY;
    GRANT SELECT ON platform_user_blocks TO authenticated, delegated;
    CREATE POLICY own_select_authenticated ON platform_user_blocks FOR SELECT TO authenticated
      USING (id = (SELECT authz.caller_id()) OR (SELECT authz.is_platform_operator()));
    CREATE POLICY own_select_delegated ON platform_user_blocks FOR SELECT TO delegated
      USING (id = (SELECT authz.caller_id()));
    CREATE FUNCTION authz.user_unblocked() RETURNS BOOLEAN
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT NOT EXISTS (
          SELECT 1 FROM public.platform_user_blocks block
          WHERE block.id = (SELECT authz.user_id())
            AND (block.expires_at IS NULL OR block.expires_at > now())) $$;
    GRANT EXECUTE ON FUNCTION authz.user_unblocked() TO authenticated, bot_installation, delegated;";

/// Functions reported over [`KINDED_BLOCKS`] with `edits` applied, under
/// the app roles it creates.
fn exposed_kinded_blocks(edits: &[(&str, &str)]) -> Vec<String> {
    exposed(
        Deployment::default()
            .with_app_role("authenticated")
            .with_app_role("bot_installation")
            .with_app_role("delegated"),
        &edited(KINDED_BLOCKS, edits),
    )
}

#[test]
fn a_definer_filtering_by_a_helper_reading_the_role_setting_is_read_per_caller() {
    let grantees = "authz.user_unblocked() TO authenticated, bot_installation, delegated;";
    for edits in [
        Vec::new(),
        vec![(grantees, "authz.user_unblocked() TO authenticated;")],
        vec![(grantees, "authz.user_unblocked() TO bot_installation;")],
        vec![(
            "caller_kind IN ('authenticated', 'delegated')",
            "caller_kind = 'authenticated' OR caller_kind::text = 'delegated'",
        )],
        vec![(
            "SELECT CASE WHEN caller_kind IN ('authenticated', 'delegated')\n          THEN authz.caller_id() END",
            "SELECT CASE caller_kind WHEN 'bot_installation' THEN NULL WHEN 'none' THEN NULL\n          ELSE authz.caller_id() END",
        )],
        vec![(
            "AS $$\n        SELECT current_setting('role') $$;",
            "RETURN current_setting('role');",
        )],
        vec![(
            "SELECT authz_private.user_id(authz.caller_kind()) $$",
            "SELECT authz_private.user_id(authz.caller_kind()::text) $$",
        )],
        vec![
            (
                "SELECT current_setting('role') $$;",
                "SELECT CASE WHEN current_setting('role') <> 'none'\n          THEN current_setting('role') END $$;",
            ),
            (
                "user_id(caller_kind TEXT) RETURNS UUID\n      LANGUAGE sql STABLE",
                "user_id(caller_kind TEXT) RETURNS UUID\n      LANGUAGE sql STABLE STRICT",
            ),
        ],
        vec![
            (
                "    CREATE TABLE platform_user_blocks",
                "    CREATE FUNCTION authz.is_user() RETURNS BOOLEAN\n      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$\n        SELECT authz.caller_kind() IN ('authenticated', 'delegated') $$;\n    CREATE TABLE platform_user_blocks",
            ),
            (
                "WHERE block.id = (SELECT authz.user_id())",
                "WHERE block.id = (SELECT authz.caller_id()) AND authz.is_user()",
            ),
        ],
    ] {
        assert_eq!(
            exposed_kinded_blocks(&edits),
            Vec::<String>::new(),
            "{edits:?}"
        );
    }
}

#[test]
fn a_definer_filtering_by_a_helper_reading_the_role_setting_is_reported_where_a_caller_reads_more()
{
    for edit in [
        (
            "caller_kind IN ('authenticated', 'delegated')",
            "caller_kind IN ('authenticated', 'bot_installation', 'delegated')",
        ),
        (
            "caller_kind IN ('authenticated', 'delegated')",
            "caller_kind NOT IN ('bot_installation')",
        ),
        (
            "SELECT current_setting('role') $$;",
            "SELECT current_setting('app.kind', true) $$;",
        ),
        (
            "SELECT current_setting('role') $$;",
            "SELECT current_user::TEXT $$;",
        ),
        (
            "caller_kind() RETURNS TEXT\n      LANGUAGE sql STABLE",
            "caller_kind() RETURNS TEXT\n      LANGUAGE sql VOLATILE",
        ),
        (
            "USING (id = (SELECT authz.caller_id()));",
            "USING (id = (SELECT authz.caller_id()) AND expires_at IS NULL);",
        ),
        (
            "user_id(caller_kind TEXT) RETURNS UUID\n      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$\n        SELECT CASE WHEN caller_kind IN ('authenticated', 'delegated')",
            "user_id(caller_kind CHAR(16)) RETURNS UUID\n      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$\n        SELECT CASE WHEN caller_kind IN ('authenticated', 'delegated', 'bot_installation ')",
        ),
    ] {
        assert_eq!(
            exposed_kinded_blocks(&[edit]),
            ["user_unblocked()"],
            "{edit:?}"
        );
    }
}

#[test]
fn a_definer_inserting_a_value_of_a_helper_reading_the_role_setting_meets_each_callers_check() {
    let grant = "authz.user_unblocked() TO authenticated, bot_installation, delegated;";
    let block_self = format!(
        "{grant}
    GRANT INSERT ON platform_user_blocks TO authenticated, delegated;
    CREATE POLICY own_insert ON platform_user_blocks FOR INSERT TO authenticated, delegated
      WITH CHECK (id = authz.caller_id());
    CREATE FUNCTION authz.block_self() RETURNS VOID
      LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        INSERT INTO public.platform_user_blocks (id) VALUES (authz.user_id()) $$;
    GRANT EXECUTE ON FUNCTION authz.block_self() TO authenticated, bot_installation, delegated;"
    );
    assert_eq!(
        exposed_kinded_blocks(&[(grant, &block_self)]),
        Vec::<String>::new()
    );
    let authenticated_only = block_self.replacen(
        "FOR INSERT TO authenticated, delegated",
        "FOR INSERT TO authenticated",
        1,
    );
    assert_eq!(
        exposed_kinded_blocks(&[(grant, &authenticated_only)]),
        ["block_self()"]
    );
}

/// The deployment exposing `public` to `reader`.
fn reader_deployment() -> Deployment {
    Deployment::default()
        .with_app_role("reader")
        .with_exposed_schema("public")
}

/// The definers reported over [`scoped_schema`].
fn scoped_items(overloads: &str, policy: &str, body: &str) -> Vec<String> {
    exposed(reader_deployment(), &scoped_schema(overloads, policy, body))
}

/// A schema whose restrictive policy of `items` states `policy` and whose
/// body of `readable_items` states `body`, beside the functions `overloads`
/// declares. `scope_allows` reads its caller's role, so neither term is
/// settled by value.
fn scoped_schema(overloads: &str, policy: &str, body: &str) -> String {
    format!(
        "CREATE ROLE reader NOLOGIN;
             CREATE SCHEMA authz;
             ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO reader;
             GRANT USAGE ON SCHEMA authz TO reader;
             CREATE TYPE authz.list_verb AS ENUM ('read', 'insert');
             CREATE TABLE items (id INT PRIMARY KEY, owner TEXT NOT NULL);
             ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON items TO reader;
             CREATE FUNCTION authz.scope_allows(table_name TEXT, verb authz.list_verb)
               RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT table_name <> current_user AND verb IS NOT NULL $$;
             {overloads}
             CREATE POLICY items_select ON items FOR SELECT TO reader
               USING (owner = current_setting('app.user_id', true));
             CREATE POLICY items_scope ON items AS RESTRICTIVE FOR SELECT TO reader
               USING ({policy});
             CREATE FUNCTION readable_items() RETURNS SETOF INT
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                 SELECT item.id FROM public.items item
                 WHERE item.owner = current_setting('app.user_id', true) AND {body} $$;"
    )
}

const ANY_VERB: &str = "CREATE FUNCTION authz.any_verb(verbs authz.list_verb[]) RETURNS BOOLEAN
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
      AS $$ SELECT verbs IS NOT NULL AND current_user <> '' $$;";

/// PostgreSQL stores the bare literal of a policy cast to the parameter type
/// and keeps a body as written.
#[test]
fn a_stored_policy_states_the_bare_literal_arguments_of_a_body() {
    let bare = "(SELECT authz.scope_allows('items', 'read'))";
    let labelled = "CREATE FUNCTION authz.labelled(label TEXT) RETURNS BOOLEAN
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
          AS $$ SELECT label <> current_user $$;
        CREATE FUNCTION authz.labelled(label VARCHAR) RETURNS BOOLEAN
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
          AS $$ SELECT label = current_user $$;";
    for (overloads, policy, body, reported) in [
        ("", bare, bare, false),
        (
            ANY_VERB,
            "authz.any_verb('{read}')",
            "authz.any_verb('{read}')",
            false,
        ),
        (
            labelled,
            "authz.labelled('items'::varchar)",
            "authz.labelled('items')",
            true,
        ),
    ] {
        let (_container, catalog) =
            crate::live_catalog::catalog("public", &scoped_schema(overloads, policy, body));
        let mut constrainer: GenericConstrainer<pg_diesel::PgDieselDatabase> =
            ExposedDefinerOverProtectedTable::default().into();
        constrainer.set_deployment(reader_deployment());
        assert_eq!(
            !constrainer.diagnostics(&catalog).is_empty(),
            reported,
            "{policy} beside {body}"
        );
    }
}

#[test]
fn a_literal_argument_cast_to_its_parameter_type_states_the_bare_one() {
    let bare = "(SELECT authz.scope_allows('items', 'read'::authz.list_verb))";
    let stored =
        "( SELECT authz.scope_allows('items'::text, 'read'::authz.list_verb) AS scope_allows)";
    let blocked_bare = "NOT (id IN (SELECT * FROM authz.blocked('items')))";
    let blocked_stored =
        "NOT (id IN (SELECT blocked.item FROM authz.blocked('items'::text) blocked(item)))";
    let blocked = "CREATE FUNCTION authz.blocked(table_name TEXT) RETURNS TABLE (item INT)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$ SELECT 1 WHERE table_name = current_user $$;";
    let varying = "CREATE FUNCTION authz.varying(label VARCHAR) RETURNS BOOLEAN
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$ SELECT label <> current_user $$;";
    for (overloads, policy, body) in [
        (
            varying,
            "authz.varying(('items'::text)::character varying)",
            "authz.varying('items'::text)",
        ),
        ("", bare, bare),
        ("", stored, bare),
        ("", bare, stored),
        (
            "",
            "( SELECT authz.scope_allows('items'::text, 'read'::authz.list_verb) AS scope_allows)",
            "(SELECT authz.scope_allows('items', 'read'))",
        ),
        (
            "CREATE FUNCTION authz.names(table_name TEXT, owner TEXT) RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT table_name <> current_user AND owner <> '' $$;",
            "authz.names('items'::text, owner)",
            "authz.names('items', item.owner)",
        ),
        (blocked, blocked_stored, blocked_bare),
        (
            ANY_VERB,
            "authz.any_verb('{read}'::authz.list_verb[])",
            "authz.any_verb('{read}')",
        ),
        (
            "CREATE FUNCTION authz.any_label(labels TEXT[]) RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT labels IS NOT NULL AND current_user <> '' $$;",
            "authz.any_label('{items}'::text[])",
            "authz.any_label('{items}')",
        ),
    ] {
        assert_eq!(
            scoped_items(overloads, policy, body),
            Vec::<String>::new(),
            "{policy} beside {body}"
        );
    }
}

/// PostgreSQL refuses a bare literal over `integer` and `bigint` overloads as
/// ambiguous.
#[test]
fn a_literal_argument_cast_choosing_between_ambiguous_overloads_is_kept() {
    let counted = |parameter: &str| {
        format!(
            "CREATE FUNCTION authz.counted(amount {parameter}) RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT amount > 0 AND current_user <> '' $$;"
        )
    };
    let overloads = counted("INTEGER") + &counted("BIGINT");
    let policy = "authz.counted('5'::integer)";
    for (body, reported) in [(policy, false), ("authz.counted('5'::bigint)", true)] {
        assert_eq!(
            !scoped_items(&overloads, policy, body).is_empty(),
            reported,
            "{body}"
        );
    }
}

/// On PostgreSQL 18.7 a bare literal over `text` and `varchar` overloads runs
/// the `text` one, and `'items'::varchar(3)` passes `ite`.
#[test]
fn a_literal_argument_cast_to_another_overload_or_value_does_not_state_the_bare_one() {
    let labelled = |parameter: &str| {
        format!(
            "CREATE FUNCTION authz.labelled(label {parameter}) RETURNS BOOLEAN
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT label <> current_user $$;"
        )
    };
    let overloaded = labelled("TEXT") + &labelled("VARCHAR");
    let varying = labelled("VARCHAR");
    let unqualified = labelled("TEXT").replace("authz.", "public.");
    let bare = "authz.labelled('items')";
    for (overloads, policy, reported) in [
        (&overloaded, "authz.labelled('items'::text)", false),
        (
            &overloaded,
            "authz.labelled('items'::character varying)",
            true,
        ),
        (
            &varying,
            "authz.labelled('items'::character varying)",
            false,
        ),
        (
            &varying,
            "authz.labelled('items'::character varying(3))",
            true,
        ),
        (&varying, "authz.labelled('other'::character varying)", true),
        (&varying, "authz.labelled('items'::list_verb)", true),
        (&unqualified, "labelled('items'::text)", true),
    ] {
        assert_eq!(
            !scoped_items(overloads, policy, bare).is_empty(),
            reported,
            "{policy}"
        );
    }
}

/// Each restrictive policy with a body beside it that states it or that admits
/// a row it refuses, over a table `{t}`.
const STATED: [(&str, &str); 36] = [
    ("n NOT IN (1, 2)", "n NOT IN (1, 2)"),
    ("NOT (n IN (1, 2))", "NOT (n IN (1, 2))"),
    ("kind NOT IN ('x', 'y')", "kind NOT IN ('x', 'y')"),
    ("kind <> 'x'", "kind <> 'x'"),
    ("kind LIKE 'a%'", "kind LIKE 'a%'"),
    ("kind NOT LIKE 'a%'", "kind NOT LIKE 'a%'"),
    ("NOT (kind LIKE 'a%')", "NOT (kind LIKE 'a%')"),
    (
        "kind NOT ILIKE 'a#%' ESCAPE '#'",
        "kind NOT ILIKE 'a#%' ESCAPE '#'",
    ),
    ("n BETWEEN 1 AND 3", "n BETWEEN 1 AND 3"),
    ("n BETWEEN 1 AND 3 AND flag", "n BETWEEN 1 AND 3 AND flag"),
    ("n NOT BETWEEN 1 AND 3", "n NOT BETWEEN 1 AND 3"),
    ("n IN (id, 4)", "n IN (id, 4)"),
    ("n IS NOT DISTINCT FROM 1", "n IS NOT DISTINCT FROM 1"),
    (
        "NOT (n = 1 AND flag OR hidden)",
        "NOT (n = 1 AND flag OR hidden)",
    ),
    ("LOWER(kind) <> 'x'", "LOWER(kind) <> 'x'"),
    ("tier <> 'gold'", "tier <> 'gold'"),
    ("tier <> 'gold'", "tier <> 'gold'::authz.tier"),
    (
        "tier NOT IN ('gold', 'lead')",
        "tier NOT IN ('gold', 'lead')",
    ),
    ("label NOT IN ('x', 'y')", "label NOT IN ('x', 'y')"),
    (
        "(SELECT authz.caller_kind()) NOT IN ('x', 'y')",
        "(SELECT authz.caller_kind()) NOT IN ('x', 'y')",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id)",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id)",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.live)",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.live)",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.note <> 'x')",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.note <> 'x')",
    ),
    (
        "EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.note NOT IN ('x', 'y'))",
        "EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.note NOT IN ('x', 'y'))",
    ),
    (
        "id NOT IN (SELECT l.item FROM public.links l WHERE l.live)",
        "id NOT IN (SELECT l.item FROM public.links l WHERE l.live)",
    ),
    (
        "NOT (id IN (SELECT l.item FROM public.links l WHERE l.live AND l.item > 0))",
        "NOT (id IN (SELECT l.item FROM public.links l WHERE l.live AND l.item > 0))",
    ),
    (
        "id <> ALL (ARRAY(SELECT * FROM public.blocked()))",
        "id <> ALL (ARRAY(SELECT * FROM public.blocked()))",
    ),
    (
        "ARRAY(SELECT authz.numbers()) @> ARRAY[n]",
        "ARRAY(SELECT authz.numbers()) @> ARRAY[n]",
    ),
    ("n = 1 OR kind <> 'x'", "n = 1 OR kind <> 'x'"),
    ("NOT flag", "NOT flag"),
    ("NOT (n = 1)", "NOT (n = 1)"),
    (
        "id < (SELECT max(l.item) FROM public.links l)",
        "id < (SELECT max(l.item) FROM public.links l)",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND lower(l.note) <> 'x')",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND lower(l.note) <> 'x')",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.same(l.note) <> 'x')",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.same(l.note) <> 'x')",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.same({t}.kind) <> 'x')",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.same({t}.kind) <> 'x')",
    ),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.matches(l.note, 'x'))",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND authz.matches(l.note, 'x'))",
    ),
];

/// Each restrictive policy with a body admitting a row it refuses.
const WEAKER: [(&str, &str); 12] = [
    ("n NOT IN (1, 2, 3)", "n NOT IN (1, 2)"),
    ("kind <> 'x'", "kind <> 'y'"),
    ("kind <> 'xy'::varchar(1)", "kind <> 'xy'"),
    ("kind NOT LIKE 'a%'", "kind NOT ILIKE 'A_'"),
    ("n BETWEEN 1 AND 3", "n BETWEEN 1 AND 4"),
    ("NOT (n = 1 AND (flag OR hidden))", "NOT (n = 1 AND flag)"),
    ("tier NOT IN ('gold', 'lead')", "tier <> 'gold'"),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id)",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND l.live)",
    ),
    (
        "id NOT IN (SELECT l.item FROM public.links l)",
        "id NOT IN (SELECT l.item FROM public.links l WHERE l.live)",
    ),
    ("NOT flag", "id > 0"),
    (
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND lower(l.note) <> 'x')",
        "NOT EXISTS (SELECT 1 FROM public.links l WHERE l.item = {t}.id AND lower(l.note) <> 'y')",
    ),
    (
        "EXISTS (SELECT 1 FROM authz.caller_kind() AS c(kind) WHERE lower(c.kind) <> 'x')",
        "EXISTS (SELECT 1 FROM authz.caller_kind() AS c(kind) WHERE lower(c.kind) <> 'y')",
    ),
];

/// PostgreSQL stores a policy deparsed and a body as written.
#[test]
fn a_body_repeating_its_policy_states_it_over_a_parsed_and_a_stored_catalog() {
    let mut schema = String::from(
        "CREATE ROLE reader NOLOGIN;
         CREATE SCHEMA authz;
         GRANT USAGE ON SCHEMA authz TO reader;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO reader;
         CREATE TYPE authz.tier AS ENUM ('gold', 'lead', 'iron');
         CREATE TABLE public.links (item INT NOT NULL, live BOOLEAN NOT NULL, note TEXT NOT NULL);
         GRANT SELECT ON public.links TO reader;
         CREATE FUNCTION public.blocked() RETURNS TABLE (id INT) LANGUAGE sql STABLE
           SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT l.item FROM public.links l $$;
         CREATE FUNCTION authz.numbers() RETURNS SETOF INT LANGUAGE sql STABLE
           SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT l.item FROM public.links l $$;
         CREATE FUNCTION authz.caller_kind() RETURNS TEXT LANGUAGE sql STABLE
           SECURITY DEFINER SET search_path = pg_catalog, pg_temp
           AS $$ SELECT current_setting('app.kind', true) $$;
         CREATE FUNCTION authz.same(value TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE
           AS $$ SELECT value $$;
         CREATE FUNCTION authz.matches(value TEXT, wanted TEXT) RETURNS BOOLEAN LANGUAGE sql
           IMMUTABLE AS $$ SELECT value = wanted $$;",
    );
    for (index, (policy, body)) in STATED.iter().chain(&WEAKER).enumerate() {
        let table = format!("t{index}");
        let policy = policy.replace("{t}", &table);
        let body = body.replace("{t}", &table);
        write!(
            schema,
            "CREATE TABLE public.{table} (id INT NOT NULL, n INT NOT NULL, kind TEXT NOT NULL,
               label VARCHAR(5) NOT NULL, tier authz.tier NOT NULL, flag BOOLEAN NOT NULL,
               hidden BOOLEAN NOT NULL);
             ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;
             GRANT SELECT ON public.{table} TO reader;
             CREATE POLICY p ON public.{table} FOR SELECT TO reader USING (id > 0);
             CREATE POLICY r ON public.{table} AS RESTRICTIVE FOR SELECT TO reader
               USING ({policy});
             CREATE FUNCTION public.f{index}() RETURNS SETOF INT LANGUAGE sql STABLE
               SECURITY DEFINER SET search_path = pg_catalog, pg_temp
               AS $$ SELECT {table}.id FROM public.{table} WHERE id > 0 AND ({body}) $$;"
        )
        .expect("a string takes any write");
    }
    let weaker: Vec<String> = (STATED.len()..STATED.len() + WEAKER.len())
        .map(|index| format!("f{index}()"))
        .collect();
    let mut parsed = exposed(reader_deployment(), &schema);
    parsed.sort();
    assert_eq!(parsed, weaker, "over the parsed schema");
    let (_container, catalog) = crate::live_catalog::catalog_of(&["public", "authz"], &schema);
    let mut constrainer: GenericConstrainer<pg_diesel::PgDieselDatabase> =
        ExposedDefinerOverProtectedTable::default().into();
    constrainer.set_deployment(reader_deployment());
    let mut stored: Vec<String> = constrainer
        .diagnostics(&catalog)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    stored.sort();
    assert_eq!(stored, weaker, "over the stored catalog");
}
