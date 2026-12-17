//! Extension foreign keys whose extension deletes its parent row from an
//! `AFTER DELETE` trigger.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
CREATE TABLE grantees (
    namespace_id INT NOT NULL,
    id INT NOT NULL,
    kind TEXT NOT NULL,
    PRIMARY KEY (namespace_id, id),
    UNIQUE (namespace_id, id, kind)
);
CREATE TABLE ledgers (namespace_id INT NOT NULL, id INT NOT NULL);
CREATE TABLE organizations (
    namespace_id INT NOT NULL,
    id INT NOT NULL,
    kind TEXT GENERATED ALWAYS AS ('organization') STORED NOT NULL,
    PRIMARY KEY (namespace_id, id),
    FOREIGN KEY (namespace_id, id, kind) REFERENCES grantees (namespace_id, id, kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE FUNCTION remove_grantee(namespace INT, grantee INT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.grantees WHERE namespace_id = namespace AND id = grantee;
END
$$;
";

const OWNING_DELETE: &str =
    "DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id AND id = OLD.id;";

/// Objects of the findings for `organizations` with a trigger `{trigger}
/// ON organizations ... EXECUTE FUNCTION delete_grantee()`, the function
/// running `body`.
fn findings(trigger: &str, body: &str) -> Vec<String> {
    let sql = format!(
        "{SCHEMA}
CREATE FUNCTION delete_grantee() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
{body}
$$;
CREATE TRIGGER organizations_grantee_removed {trigger} EXECUTE FUNCTION delete_grantee();"
    );
    let database = ParserDB::parse(&PostgreSqlDialect {}, &sql).expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> =
        ExtensionForeignKeyOnDeleteCascade::default().into();
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

const AFTER_DELETE: &str = "AFTER DELETE ON organizations FOR EACH ROW";

#[test]
fn an_extension_deleting_its_parent_after_its_own_delete_is_not_reported() {
    for body in [
        format!("BEGIN {OWNING_DELETE} RETURN NULL; END"),
        "BEGIN DELETE FROM public.grantees AS grantee WHERE grantee.id = OLD.id AND OLD.namespace_id = grantee.namespace_id AND grantee.kind = OLD.kind; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE (namespace_id, id, kind) = (OLD.namespace_id, OLD.id, OLD.kind); RETURN NULL; END".to_owned(),
        format!("DECLARE removed INT; BEGIN removed := 1; PERFORM 1; {OWNING_DELETE} RETURN NULL; END"),
        format!("BEGIN INSERT INTO public.ledgers VALUES (OLD.namespace_id, OLD.id); {OWNING_DELETE} RETURN NULL; END"),
    ] {
        assert_eq!(findings(AFTER_DELETE, &body), Vec::<String>::new(), "{body}");
    }
    for trigger in [
        "AFTER DELETE OR UPDATE ON organizations FOR EACH ROW",
        "AFTER UPDATE OR DELETE ON organizations FOR EACH ROW",
    ] {
        let body = format!("BEGIN {OWNING_DELETE} RETURN NULL; END");
        assert_eq!(findings(trigger, &body), Vec::<String>::new(), "{trigger}");
    }
}

#[test]
fn a_trigger_that_may_leave_the_parent_keeps_the_finding() {
    let reported = vec!["organizations.organizations_namespace_id_id_kind_fkey".to_owned()];
    let owning = format!("BEGIN {OWNING_DELETE} RETURN NULL; END");
    for trigger in [
        "AFTER DELETE ON organizations FOR EACH ROW WHEN (OLD.id > 0)",
        "BEFORE DELETE ON organizations FOR EACH ROW",
        "AFTER DELETE ON organizations FOR EACH STATEMENT",
        "AFTER UPDATE ON organizations FOR EACH ROW",
        "AFTER DELETE ON ledgers FOR EACH ROW",
    ] {
        assert_eq!(findings(trigger, &owning), reported, "{trigger}");
    }
    for body in [
        format!("BEGIN IF OLD.id > 0 THEN {OWNING_DELETE} END IF; RETURN NULL; END"),
        format!("BEGIN IF OLD.id > 0 THEN RETURN NULL; END IF; {OWNING_DELETE} RETURN NULL; END"),
        format!("BEGIN RETURN NULL; {OWNING_DELETE} END"),
        format!("BEGIN BEGIN {OWNING_DELETE} END; RETURN NULL; END"),
        format!("BEGIN {OWNING_DELETE} RETURN NULL; EXCEPTION WHEN OTHERS THEN RETURN NULL; END"),
        format!("BEGIN FOR i IN 1..1 LOOP {OWNING_DELETE} END LOOP; RETURN NULL; END"),
        "BEGIN PERFORM remove_grantee(OLD.namespace_id, OLD.id); RETURN NULL; END".to_owned(),
        "BEGIN EXECUTE 'DELETE FROM public.grantees WHERE namespace_id = $1 AND id = $2' USING OLD.namespace_id, OLD.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id AND id = OLD.namespace_id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id AND id = OLD.id AND kind = 'team'; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id OR id = OLD.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = NEW.namespace_id AND id = NEW.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.ledgers WHERE namespace_id = OLD.namespace_id AND id = OLD.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees USING public.ledgers WHERE grantees.namespace_id = OLD.namespace_id AND grantees.id = OLD.id AND ledgers.id = OLD.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE ledgers.namespace_id = OLD.namespace_id AND ledgers.id = OLD.id; RETURN NULL; END".to_owned(),
        format!("DECLARE old RECORD; BEGIN {OWNING_DELETE} RETURN NULL; END"),
        "BEGIN DELETE FROM grantees WHERE namespace_id = OLD.namespace_id AND id = OLD.id; RETURN NULL; END".to_owned(),
        "BEGIN DELETE FROM public.grantees WHERE namespace_id = OLD.namespace_id AND id = OLD.id AND 'organization' = OLD.kind; RETURN NULL; END".to_owned(),
        format!("BEGIN {OWNING_DELETE} RETURN NULL; END IF; END"),
    ] {
        assert_eq!(findings(AFTER_DELETE, &body), reported, "{body}");
    }
}

#[test]
fn a_disabled_trigger_or_a_builtin_trigger_function_keeps_the_finding() {
    for tail in [
        format!(
            "CREATE FUNCTION delete_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN {OWNING_DELETE} RETURN NULL; END $$;
CREATE TRIGGER organizations_grantee_removed AFTER DELETE ON organizations FOR EACH ROW EXECUTE FUNCTION delete_grantee();
ALTER TABLE organizations DISABLE TRIGGER organizations_grantee_removed;"
        ),
        "CREATE TRIGGER organizations_unchanged AFTER DELETE ON organizations FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger();".to_owned(),
    ] {
        let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA}{tail}"))
            .expect("schema parses");
        let constrainer: GenericConstrainer<ParserDB> =
            ExtensionForeignKeyOnDeleteCascade::default().into();
        assert!(
            matches!(
                constrainer.validate_schema(&database),
                Err(Error::Violation(_))
            ),
            "{tail}"
        );
    }
}
