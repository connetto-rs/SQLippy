//! Function bodies that change the schema when they run.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const TABLE: &str = "CREATE TABLE public.documents (id BIGINT PRIMARY KEY, name TEXT);";

/// The messages the rule reports for `sql` under [`TABLE`].
fn reported(sql: &str) -> Vec<String> {
    let database =
        ParserDB::parse(&PostgreSqlDialect {}, &format!("{TABLE} {sql}")).expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> = SchemaChangeInFunction::default().into();
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected diagnostic {other}"),
        })
        .collect()
}

/// A PL/pgSQL function of `arguments` returning `returns` whose body is
/// `body`.
fn function(arguments: &str, returns: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION public.f({arguments}) RETURNS {returns} LANGUAGE plpgsql VOLATILE \
         SET search_path = pg_catalog, pg_temp AS $$ {body} $$;"
    )
}

/// The message reporting `f` for the `keywords` it runs.
fn message(arguments: &str, keywords: &str) -> String {
    format!(
        "Function 'f({arguments})' runs {keywords} statements that change the schema, so the schema it leaves behind differs from the SQL that declares it."
    )
}

#[test]
fn formatted_and_constant_commands_creating_objects_are_reported() {
    for second in [
        "EXECUTE format('ALTER TABLE public.documents ADD CONSTRAINT %I CHECK (id < 100)', 'documents_upper');",
        "EXECUTE 'ALTER TABLE public.documents ADD CONSTRAINT documents_upper CHECK (id < 100)';",
    ] {
        let body = format!(
            "BEGIN EXECUTE format('CREATE POLICY %I ON public.documents USING (true)', 'documents_read_again'); {second} END;"
        );
        assert_eq!(
            reported(&function("", "void", &body)),
            [message("", "CREATE and ALTER")],
            "{second}"
        );
    }
}

#[test]
fn every_statement_of_a_command_is_judged() {
    for body in [
        "BEGIN EXECUTE 'SELECT 1;; /* grants */ GRANT SELECT ON public.documents TO PUBLIC;'; END",
        "BEGIN EXECUTE '-- grants
            GRANT SELECT ON public.documents TO PUBLIC'; END",
        "BEGIN EXECUTE format('%s ON public.documents TO PUBLIC', 'GRANT SELECT'); END",
        "BEGIN EXECUTE concat_ws(' ', 'GRANT', 'SELECT ON public.documents', 'TO PUBLIC'); END",
    ] {
        assert_eq!(
            reported(&function("", "void", body)),
            [message("", "GRANT")],
            "{body}"
        );
    }
}

#[test]
fn a_command_built_through_branches_and_loops_is_reported() {
    for body in [
        "DECLARE command TEXT; BEGIN
            IF p THEN command := 'DROP TABLE public.documents'; ELSE command := 'SELECT 1'; END IF;
            EXECUTE command; END",
        "DECLARE command TEXT := 'COMMENT ON TABLE public.documents IS '; BEGIN
            FOR i IN 1..3 LOOP command := command || quote_literal(i::TEXT); END LOOP;
            EXECUTE command; END",
        "BEGIN EXECUTE CASE WHEN p THEN 'REVOKE ALL ON public.documents FROM PUBLIC' ELSE 'SELECT 1' END; END",
        "BEGIN IF p THEN LOOP EXECUTE 'DROP TABLE ' || quote_ident('documents'); EXIT; END LOOP; END IF; END",
        "DECLARE command TEXT; BEGIN
            IF p THEN command := 'DROP TABLE public.documents'; END IF;
            EXECUTE command; END",
        "BEGIN EXECUTE coalesce(NULL, 'DROP TABLE public.documents'); END",
        "BEGIN EXECUTE TEXT 'REVOKE ALL ON public.documents FROM PUBLIC'; END",
        "BEGIN EXECUTE CASE WHEN p THEN 'GRANT ALL ON public.documents TO PUBLIC'
            ELSE 'GRANT ALL ON public.documents TO PUBLIC' END; END",
    ] {
        let keyword = ["DROP", "COMMENT", "REVOKE", "GRANT"]
            .into_iter()
            .find(|keyword| body.contains(keyword))
            .unwrap();
        assert_eq!(
            reported(&function("p BOOLEAN", "void", body)),
            [message("BOOLEAN", keyword)],
            "{body}"
        );
    }
}

/// A command choosing among more texts than the rule reads is judged by the
/// texts it reads first.
#[test]
fn a_command_with_many_possible_texts_is_read_in_bounds() {
    let choices = ["(CASE WHEN p THEN 'a' ELSE 'b' END)"; 8].join(" || ");
    let body = format!(
        "BEGIN EXECUTE CASE WHEN p THEN 'DROP TABLE public.documents' ELSE {choices} END; END"
    );
    assert_eq!(
        reported(&function("p BOOLEAN", "void", &body)),
        [message("BOOLEAN", "DROP")]
    );
}

/// A spliced value can close a quote the constant text opens, so the text
/// after it is unknown, and the statement it sits in is judged by the words
/// before it.
#[test]
fn a_command_is_judged_up_to_text_a_spliced_value_leaves_unlexed() {
    for (body, keyword) in [
        ("BEGIN EXECUTE 'DROP TABLE \"' || p; END", "DROP"),
        (
            "BEGIN EXECUTE 'COMMENT ON TABLE public.documents IS ''' || p; END",
            "COMMENT",
        ),
    ] {
        assert_eq!(
            reported(&function("p TEXT", "void", body)),
            [message("TEXT", keyword)],
            "{body}"
        );
    }
}

#[test]
fn statements_written_in_a_body_are_reported() {
    assert_eq!(
        reported(&function(
            "",
            "void",
            "BEGIN CREATE INDEX documents_name ON public.documents (name); END",
        )),
        [message("", "CREATE")]
    );
    assert_eq!(
        reported(
            "CREATE FUNCTION public.f() RETURNS void LANGUAGE sql \
             AS $$ GRANT SELECT ON public.documents TO PUBLIC $$;"
        ),
        [message("", "GRANT")]
    );
}

#[test]
fn queries_data_changes_and_unread_commands_are_not_reported() {
    for (arguments, returns, body) in [
        (
            "relation TEXT, key BIGINT",
            "SETOF public.documents",
            "BEGIN RETURN QUERY EXECUTE format('SELECT %s, %s FROM public.%I WHERE id = $1', 'id', 'name', relation) USING key; END",
        ),
        (
            "key BIGINT",
            "BIGINT",
            "DECLARE r BIGINT; BEGIN EXECUTE 'SELECT count(*) FROM public.documents WHERE id = $1' INTO r USING key; RETURN r; END",
        ),
        (
            "key BIGINT",
            "void",
            "BEGIN EXECUTE 'WITH gone AS (DELETE FROM public.documents WHERE id = $1 RETURNING id) INSERT INTO public.documents (id) SELECT id + 1 FROM gone' USING key; END",
        ),
        ("command TEXT", "void", "BEGIN EXECUTE command; END"),
        (
            "command TEXT",
            "void",
            "BEGIN EXECUTE format(command, 'documents'); END",
        ),
        (
            "command TEXT",
            "void",
            "BEGIN EXECUTE command || ' public.documents'; END",
        ),
        (
            "",
            "void",
            "BEGIN IF false THEN NULL; END IF; RAISE NOTICE 'CREATE TABLE is not run'; END",
        ),
    ] {
        assert_eq!(
            reported(&function(arguments, returns, body)),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn trigger_declarations_and_execute_privileges_are_not_dynamic_execution() {
    assert_eq!(
        reported(
            "CREATE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
            CREATE TRIGGER documents_touch BEFORE UPDATE ON public.documents
                FOR EACH ROW EXECUTE FUNCTION public.touch();
            REVOKE EXECUTE ON FUNCTION public.touch() FROM PUBLIC;"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn temporary_objects_are_not_reported() {
    for body in [
        "BEGIN
            DROP TABLE IF EXISTS scratch;
            CREATE TEMPORARY TABLE scratch (id BIGINT);
            CREATE INDEX ON scratch (id);
            ALTER TABLE scratch ADD COLUMN name TEXT;
            DROP TABLE scratch; END",
        "BEGIN
            CREATE TEMP TABLE IF NOT EXISTS \"Scratch\" (id BIGINT);
            CREATE INDEX IF NOT EXISTS scratch_id ON \"Scratch\" (id);
            ALTER TABLE IF EXISTS \"Scratch\" ADD COLUMN name TEXT;
            DROP TABLE \"Scratch\"; END",
        "BEGIN
            EXECUTE 'CREATE TEMP TABLE scratch AS SELECT id FROM public.documents';
            EXECUTE format('ALTER TABLE %s ADD COLUMN name TEXT', 'scratch');
            EXECUTE 'DROP TABLE pg_temp.other, scratch'; END",
        "BEGIN EXECUTE 'CREATE TABLE pg_temp.scratch (id BIGINT)'; END",
    ] {
        assert_eq!(
            reported(&function("", "void", body)),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_change_reaching_a_persistent_relation_beside_a_temporary_one_is_reported() {
    for body in [
        "BEGIN CREATE TEMP TABLE scratch (id BIGINT); DROP TABLE scratch, public.documents; END",
        "BEGIN EXECUTE format('CREATE TEMP TABLE %I (id BIGINT)', 'scratch'); EXECUTE format('DROP TABLE %I', 'scratch'); END",
        "BEGIN EXECUTE 'CREATE UNLOGGED TABLE scratch (id BIGINT)'; END",
    ] {
        let keyword = if body.contains("UNLOGGED") {
            "CREATE"
        } else {
            "DROP"
        };
        assert_eq!(
            reported(&function("", "void", body)),
            [message("", keyword)],
            "{body}"
        );
    }
}
