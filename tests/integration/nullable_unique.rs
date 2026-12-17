//! Unique constraints over nullable columns, observed through the public
//! constrainer API. On PostgreSQL 17.11 and 18.6, `UNIQUE` stored two rows
//! holding `NULL` and `UNIQUE NULLS NOT DISTINCT` refused the second.

use sqlippy::prelude::*;
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

/// Level and message of every finding of the rule.
fn findings<C: Constrainer<Database = ParserDB>>(
    constrainer: &C,
    sql: &str,
) -> Vec<(Level, String)> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name == "nullable_unique_column" => {
                Some((violation.level(), violation.message().to_owned()))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

#[test]
fn unique_constraints_over_nullable_columns_are_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE t (id INT PRIMARY KEY, email TEXT UNIQUE, a INT NOT NULL, b INT, c TEXT,
           d TEXT UNIQUE NULLS NOT DISTINCT, e TEXT NOT NULL UNIQUE,
           CONSTRAINT pair UNIQUE (a, b));
         CREATE UNIQUE INDEX t_c ON t (c);
         CREATE UNIQUE INDEX t_c_all ON t (c, a) NULLS NOT DISTINCT;
         CREATE INDEX t_c_plain ON t (c);",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint unique ('email') on 't' covers nullable 'email' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'pair' on 't' covers nullable 'b' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 't_c' on 't' covers nullable 'c' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
    assert!(found.iter().all(|(level, _)| *level == Level::Warn));
}

#[test]
fn a_unique_optional_reference_is_not_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE tenants (id UUID PRIMARY KEY);
         CREATE TABLE invitations (id UUID PRIMARY KEY,
           tenant_id UUID NOT NULL REFERENCES tenants (id), UNIQUE (tenant_id, id));
         CREATE TABLE members (tenant_id UUID NOT NULL REFERENCES tenants (id),
           user_id UUID NOT NULL, invitation_id UUID UNIQUE,
           PRIMARY KEY (tenant_id, user_id), UNIQUE (tenant_id, invitation_id),
           FOREIGN KEY (tenant_id, invitation_id) REFERENCES invitations (tenant_id, id));
         CREATE TABLE plain_members (user_id UUID PRIMARY KEY,
           invitation_id UUID UNIQUE REFERENCES invitations (id));
         CREATE TABLE notes (invitation_id UUID REFERENCES invitations (id), note TEXT,
           UNIQUE (invitation_id, note));
         CREATE TABLE loose (tenant_id UUID, invitation_id UUID UNIQUE,
           FOREIGN KEY (tenant_id, invitation_id) REFERENCES invitations (tenant_id, id));",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint unique ('invitation_id') on 'loose' covers nullable 'invitation_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint unique ('note') on 'notes' covers nullable 'note' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
}

#[test]
fn a_unique_reference_a_check_keeps_null_together_is_not_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE invitations (tenant_id INT NOT NULL, namespace_id INT NOT NULL,
           id INT PRIMARY KEY, UNIQUE (tenant_id, namespace_id, id));
         CREATE TABLE tied (tenant_id INT NOT NULL, namespace_id INT, invitation_id INT,
           CHECK ((namespace_id IS NULL) = (invitation_id IS NULL)),
           UNIQUE (namespace_id, invitation_id),
           FOREIGN KEY (tenant_id, namespace_id, invitation_id)
             REFERENCES invitations (tenant_id, namespace_id, id));
         CREATE TABLE untied (tenant_id INT NOT NULL, namespace_id INT, invitation_id INT,
           UNIQUE (namespace_id, invitation_id),
           FOREIGN KEY (tenant_id, namespace_id, invitation_id)
             REFERENCES invitations (tenant_id, namespace_id, id));",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint unique ('namespace_id', 'invitation_id') on 'untied' covers nullable 'namespace_id', 'invitation_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest."
        ]
    );
}

#[test]
fn a_unique_constraint_over_a_unique_key_is_not_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE resources (id UUID PRIMARY KEY, parent_id UUID, UNIQUE (id, parent_id));
         CREATE TABLE pairs (a INT NOT NULL, b INT NOT NULL, c INT, UNIQUE (a, b),
           UNIQUE (a, b, c));
         CREATE TABLE single (a INT UNIQUE NULLS NOT DISTINCT, c INT, UNIQUE (a, c));
         CREATE TABLE loose (a INT UNIQUE, c INT, UNIQUE (a, c));
         CREATE TABLE partial (a INT NOT NULL, c INT, UNIQUE (a, c));
         CREATE UNIQUE INDEX partial_a ON partial (a) WHERE a > 0;
         CREATE TABLE deferred (a INT NOT NULL, c INT, UNIQUE (a, c),
           CONSTRAINT deferred_a UNIQUE (a) DEFERRABLE);",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint unique ('c') on 'deferred' covers nullable 'c' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint unique ('a') on 'loose' covers nullable 'a' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint unique ('a', 'c') on 'loose' covers nullable 'a', 'c' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint unique ('c') on 'partial' covers nullable 'c' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
}

#[test]
fn a_unique_constraint_over_columns_a_check_keeps_set_is_not_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE checked (a INT, CHECK (a IS NOT NULL), UNIQUE (a));
         CREATE TABLE kinded (kind TEXT NOT NULL CHECK (kind IN ('x', 'y')), slug TEXT,
           CHECK (slug IS NOT NULL OR kind = 'z'), UNIQUE (kind, slug));
         CREATE TABLE bounded (a INT CHECK (a > 0), UNIQUE (a));",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint unique ('a') on 'bounded' covers nullable 'a' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
}

#[test]
fn a_column_a_partial_unique_index_keeps_set_is_not_reported() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE direct (a INT);
         CREATE UNIQUE INDEX direct_a ON direct (a) WHERE a IS NOT NULL;
         CREATE TABLE procedures (namespace_id INT NOT NULL, id INT NOT NULL,
           repeat_namespace_id INT, repeat_id INT, status TEXT NOT NULL,
           PRIMARY KEY (namespace_id, id),
           CHECK ((repeat_namespace_id IS NULL) = (repeat_id IS NULL)));
         CREATE UNIQUE INDEX procedures_repeat_once ON procedures
           (repeat_namespace_id, repeat_id)
           WHERE repeat_id IS NOT NULL AND status <> 'aborted';
         CREATE TABLE chained (a INT, b INT, c INT,
           CHECK ((b IS NULL) = (a IS NULL)), CHECK ((c IS NOT NULL) = (b IS NOT NULL)));
         CREATE UNIQUE INDEX chained_abc ON chained (a, b, c) WHERE c IS NOT NULL;
         CREATE TABLE mixed (a INT, b INT, d INT, CHECK ((a IS NULL) = (b IS NULL)));
         CREATE UNIQUE INDEX mixed_abd ON mixed (a, b, d) WHERE NOT (a IS NULL);",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint 'mixed_abd' on 'mixed' covers nullable 'd' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
}

#[test]
fn a_partial_unique_index_excuses_only_columns_its_predicate_keeps_set() {
    let found = findings(
        &GenericConstrainer::from(NullableUniqueColumn::default()),
        "CREATE TABLE untied (namespace_id INT, id INT);
         CREATE UNIQUE INDEX untied_once ON untied (namespace_id, id) WHERE id IS NOT NULL;
         CREATE TABLE whole (namespace_id INT, id INT,
           CHECK ((namespace_id IS NULL) = (id IS NULL)));
         CREATE UNIQUE INDEX whole_once ON whole (namespace_id, id);
         CREATE TABLE either (a INT, flag BOOLEAN NOT NULL);
         CREATE UNIQUE INDEX either_a ON either (a) WHERE a IS NOT NULL OR flag;
         CREATE TABLE unrelated (a INT, status TEXT);
         CREATE UNIQUE INDEX unrelated_a ON unrelated (a) WHERE status <> 'aborted';
         CREATE TABLE equal (namespace_id INT, id INT, CHECK (namespace_id = id));
         CREATE UNIQUE INDEX equal_once ON equal (namespace_id, id) WHERE id IS NOT NULL;
         CREATE TABLE unvalidated (namespace_id INT, id INT);
         ALTER TABLE unvalidated ADD CONSTRAINT tied
           CHECK ((namespace_id IS NULL) = (id IS NULL)) NOT VALID;
         CREATE UNIQUE INDEX unvalidated_once ON unvalidated (namespace_id, id)
           WHERE id IS NOT NULL;
         CREATE TABLE unenforced (namespace_id INT, id INT,
           CONSTRAINT tied CHECK ((namespace_id IS NULL) = (id IS NULL)) NOT ENFORCED);
         CREATE UNIQUE INDEX unenforced_once ON unenforced (namespace_id, id)
           WHERE id IS NOT NULL;",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint 'either_a' on 'either' covers nullable 'a' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'equal_once' on 'equal' covers nullable 'namespace_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'unenforced_once' on 'unenforced' covers nullable 'namespace_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'unrelated_a' on 'unrelated' covers nullable 'a' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'untied_once' on 'untied' covers nullable 'namespace_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'unvalidated_once' on 'unvalidated' covers nullable 'namespace_id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
            "Unique constraint 'whole_once' on 'whole' covers nullable 'namespace_id', 'id' and treats NULLs as distinct, so rows with a NULL there can repeat the rest.",
        ]
    );
}

#[test]
fn the_rule_is_pedantic() {
    let sql = "CREATE TABLE t (email TEXT UNIQUE);";
    let mut constrainer = DefaultConstrainer::<ParserDB>::default();
    assert_eq!(findings(&constrainer, sql), Vec::<(Level, String)>::new());
    constrainer.set_group_level(LintGroup::Pedantic, Level::Warn);
    assert_eq!(findings(&constrainer, sql).len(), 1);
}

const REPLICA: &str = "CREATE TABLE invitations (organization_id BLOB NOT NULL, id BLOB NOT NULL,
    PRIMARY KEY (organization_id, id));
  CREATE TABLE memberships (organization_id BLOB NOT NULL, user_id BLOB NOT NULL,
    invitation_id BLOB UNIQUE, PRIMARY KEY (organization_id, user_id));
  CREATE TABLE loose (organization_id BLOB, invitation_id BLOB UNIQUE);";

/// The deployment declaring that another party checks
/// `table (organization_id, invitation_id)` against
/// `invitations (organization_id, id)`.
fn checked_elsewhere(table: &str) -> Deployment {
    Deployment::default().with_external_foreign_key(
        "main",
        table,
        ["organization_id", "invitation_id"],
        "main",
        "invitations",
        ["organization_id", "id"],
    )
}

/// Every diagnostic of the rule on the SQLite `schema` under `deployment`.
fn replica_diagnostics(deployment: Deployment, schema: &str) -> Vec<Error<ParserDB>> {
    let database = ParserDB::parse(&SQLiteDialect {}, schema).expect("schema parses");
    let mut constrainer = GenericConstrainer::from(NullableUniqueColumn::default());
    constrainer.set_deployment(deployment);
    constrainer.diagnostics(&database)
}

/// The tables the rule reports on the SQLite `REPLICA` under `deployment`,
/// sorted.
fn reported_tables(deployment: Deployment) -> Vec<String> {
    let mut tables: Vec<String> = replica_diagnostics(deployment, REPLICA)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => match violation.location() {
                Location::Table(table) => table.table_name().to_owned(),
                other => panic!("unexpected location: {other:?}"),
            },
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    tables.sort_unstable();
    tables
}

#[test]
fn an_external_optional_reference_is_not_reported() {
    assert_eq!(
        reported_tables(Deployment::default()),
        ["loose", "memberships"]
    );
    assert_eq!(reported_tables(checked_elsewhere("memberships")), ["loose"]);
}

#[test]
fn an_external_key_with_two_nullable_columns_excuses_neither() {
    assert_eq!(
        reported_tables(checked_elsewhere("loose")),
        ["loose", "memberships"]
    );
}

#[test]
fn an_external_key_a_check_keeps_null_together_excuses_both() {
    let tied = "CREATE TABLE invitations (organization_id BLOB NOT NULL, id BLOB NOT NULL,
        PRIMARY KEY (organization_id, id));
      CREATE TABLE loose (organization_id BLOB, invitation_id BLOB UNIQUE,
        CHECK ((organization_id IS NULL) = (invitation_id IS NULL)));";
    assert!(replica_diagnostics(checked_elsewhere("loose"), tied).is_empty());
    assert_eq!(replica_diagnostics(Deployment::default(), tied).len(), 1);
}

#[test]
fn an_external_key_naming_what_the_schema_lacks_is_an_error() {
    let cases = [
        (
            checked_elsewhere("members"),
            "names table 'main.members', which the schema lacks",
        ),
        (
            Deployment::default().with_external_foreign_key(
                "main",
                "memberships",
                ["organization_id", "invite_id"],
                "main",
                "invitations",
                ["organization_id", "id"],
            ),
            "names column 'invite_id', which 'main.memberships' lacks",
        ),
        (
            Deployment::default().with_external_foreign_key(
                "main",
                "memberships",
                ["organization_id", "invitation_id"],
                "main",
                "invitations",
                ["organization_id", "invitation_id"],
            ),
            "names column 'invitation_id', which 'main.invitations' lacks",
        ),
        (
            Deployment::default().with_external_foreign_key(
                "main",
                "memberships",
                ["organization_id", "invitation_id"],
                "main",
                "invitations",
                ["id"],
            ),
            "has 2 columns referencing 1",
        ),
    ];
    for (deployment, problem) in cases {
        let diagnostics = replica_diagnostics(deployment, REPLICA);
        let [Error::UnresolvedForeignKey(unresolved), ..] = diagnostics.as_slice() else {
            panic!("expected an unresolved foreign key first, got {diagnostics:#?}");
        };
        assert!(
            unresolved.to_string().ends_with(problem),
            "{unresolved} does not end with {problem}"
        );
        assert_eq!(unresolved.key().referenced(), ("main", "invitations"));
    }
}
