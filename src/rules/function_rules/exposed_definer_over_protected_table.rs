//! Submodule providing the `ExposedDefinerOverProtectedTable` rule.

use crate::rules::truth_support::Truths;
use sqlparser_expr_eval::predicate::{conjuncts, disjuncts, is_column_reference, unwrapped};
use sqlparser_expr_eval::{
    CallCoercions, CallResolution as ResolvedCall, Coercion, CoercionStep, Context, Evaluation,
    Resolved, Type, builtin_type,
    predicate::{
        Columns, Condition, KEPT, ParameterValues, StoredRelation, Term, clause_implies,
        every_row_of, filters_nothing, is_within, keeps_existence, limits_nothing, membership,
        parameter, parameter_ordinal, renamed, stated, witnessed,
    },
    syntax::unnest,
};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::HashMap,
    convert::Infallible,
    iter, mem,
    ops::ControlFlow,
    ptr,
    rc::Rc,
    slice,
};

use sql_traits::{
    errors::{LookupError, RowSecurityError},
    structs::{
        Assumption, CallResolution, CastHandle, CatalogType, ColumnBinding, ColumnDefinition,
        ExpressionContext, ExpressionScope, ExpressionTruth, FunctionHandle, FunctionResultType,
        IdentifierCase, OperandType, Outcomes, Raising, RowStatement, RowVersion, TargetName,
        TriggerEnablement, TypeCategory, WrittenCall,
    },
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, EnumerationKind, ForeignKeyLike, FunctionLike,
        PolicyLike, Relation, RoleLike, TableLike, TriggerLike, UserDefinedTypeLike, ViewLike,
    },
    utils::walk::{self, walk, walk_expressions, walk_expressions_mut, walk_mut, walk_relations},
    utils::{admits, identifier_resolution::normalize_identifier, normalize_postgres_type},
};
use sql_values::postgres::BuiltinType;
use sqlparser::{
    ast::{
        ArgMode, ArrayElemTypeDef, Assignment, AssignmentTarget, BinaryOperator, CaseWhen,
        CastKind, Cte, DataType, Delete, Expr, FromTable, Function, FunctionArg, FunctionArgExpr,
        FunctionArgumentList, FunctionArguments, FunctionBehavior, FunctionCalledOnNull,
        FunctionSecurity, Ident, InTarget, Insert, IsNullSyntax, JoinConstraint, JoinOperator,
        LockClause, ObjectName, ObjectNamePart, Query, Select, SelectItem,
        SelectItemQualifiedWildcardKind, SetExpr, SetOperator, SetQuantifier, Statement,
        TableAliasColumnDef, TableFactor, TableInheritance, TableObject, TableWithJoins,
        TriggerEvent, TriggerObject, TriggerObjectKind, TriggerPeriod, UnaryOperator, Update,
        UpdateTableFromKind, Value, ValueWithSpan, Values, Visitor, VisitorMut,
        WildcardAdditionalOptions, With, helpers::attached_token::AttachedToken,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use sqlparser_plpgsql::embedded::Block;

use crate::{
    deployment::Deployment,
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        closed_set_support::{
            Fixed, Identity, fixed_by, held_values, identity, kept_literal, pin, same_identity,
            stored_name,
        },
        cte_support::{
            ItemBinding, WithScopes, item_reads, join_constraint, modifies_data, same_name,
            stored_column, stored_relation, stored_table, view_column_names,
        },
        function_body_support::parameter as body_parameter,
        function_reach_support::is_builtin,
        grant_support::{function_callers, granted_callers, opened_to_public, schema_of},
        helper_set_support::HelperSets,
        implication_support::{alternatives, left_to_prove},
        inline_support::{returns_type_of, selected_expression},
        key_support::{binds, equality_keys, key_pairs, no_inheritors},
        ladder_support::{
            called, listed_arguments, plain, positional_arguments, relation_arguments,
        },
        literal_support::{literal, string_value, text_literal},
        not_in_support::{factors, null_extended},
        null_support::may_hold_null,
        plpgsql_flow_support::{Ran, plpgsql_block, ran_statements, rows_query},
        policy_support::{
            acting, client_roles, equated, evaluates_every_term, is_contradiction, is_role_read,
            is_tautology, only_equalities, selects_every_column, selects_every_view_column,
            sets_only_search_path, sql_query_body, sql_statements_body,
        },
        set_call_support::item_expression,
        table_rules::redundant_term::{assumed, guaranteed_checks},
        trigger_support::stored,
        type_support::user_type_named,
        volatility_support::runs_volatile_in,
        walk_support::holds_subquery,
    },
    traits::{Constrainer, FunctionRule, GenericConstrainer, Reporter, reporter::signature},
};

use super::plpgsql_ambiguous_name::collision;

/// Struct defining a rule that reports a `SECURITY DEFINER` function that
/// `PUBLIC` or a declared anonymous or app role can execute while its body
/// reads or writes a table with row-level security.
///
/// Every such caller reads and writes those tables as the function's owner,
/// so a helper returning identifiers, counts or yes-or-no answers discloses
/// rows the caller's own policies hide. A helper a policy calls is reported
/// too, since a caller holding `EXECUTE` can also call it directly.
/// PostgreSQL grants `PUBLIC` `EXECUTE` on every new function, and default
/// privileges such as Supabase's grant it to anonymous roles, so the rule reads
/// the privileges the schema leaves after both, with those a role inherits.
/// A declared role that neither the schema nor its cluster bootstrap creates
/// is not checked. SQL and PL/pgSQL bodies are read for the tables they
/// touch, and so are the bodies of the functions of the schema they call
/// and of those these call, since a callee runs as the owner or
/// as its own owner, never as the caller. A body whose tables cannot be
/// known, such as C code or one running dynamic SQL through `EXECUTE`, is
/// reported as well, since nothing shows it stays away from protected
/// tables, and a call of a function with such a body is held to the tests
/// below.
///
/// A function is not reported when every caller already reads what it
/// returns. Its body is then one `LANGUAGE sql` query, written as a string,
/// in a `BEGIN ATOMIC` block or as a `RETURN` expression read as its
/// `SELECT`, whose names resolve as PostgreSQL bound them, or a PL/pgSQL block
/// that only returns queries, through `RETURN QUERY`, a `FOR` loop over a
/// query whose one statement `RETURN NEXT`s a value of its record, read as
/// the `RETURN QUERY` of that value over the query's rows, a `RETURN` of a
/// scalar subquery or a `SELECT ... INTO` of the variable it returns, maybe past
/// guards `IF condition THEN RAISE EXCEPTION ...` or `IF condition THEN
/// RETURN`, and names no column a variable also answers to. Every other
/// variable it declares holds the default it is declared with or the value
/// one assignment among the guards gives it. A guard's
/// condition evaluates alike for a caller and the owner, each query it holds
/// confining its reads by the test below, so the owner finds there the rows
/// a caller finds, and each argument and `USING` option of its exception
/// evaluates alike and reads no subquery, so whether it raises and what it
/// says tell nothing of what the owner reads. That query writes nothing, the
/// function sets no parameter besides `search_path` and neither it nor a
/// function it calls runs `set_config`, and every read
/// of a table with row-level security in it is filtered, by its `WHERE` and
/// the `ON` of the joins that drop its rows, to rows each caller's own
/// `SELECT` policies on that table admit, while each caller may select every
/// column of the table. A read locking its rows with `FOR UPDATE`, `FOR
/// SHARE` or their key forms locks stored tables only, and the rows it locks
/// of a table with row-level security are those each caller's `UPDATE`
/// policies admit too, each caller holding `UPDATE` on a column of the
/// table, as PostgreSQL requires of a caller locking them directly.
/// The filter has to imply every restrictive policy and one permissive one,
/// stating each condition as written, where a scalar subquery reading no
/// relation such as `(SELECT auth.uid())` stands for its value and a label
/// cast to its schema-qualified enum, such as `'reader'::authz.role`, compared
/// with a column stands for the bare label, or testing
/// the same column against a set within the policy's, as written, declared
/// with [`Deployment::with_set_within`], read off a ladder of the schema, or
/// selected by an arm of the body of a helper the policy's set calls, one
/// the body joins by `UNION` or one seeding the `WITH RECURSIVE` walk the
/// body returns, read with the call's arguments, and the default of each
/// parameter it leaves out, in place of the helper's parameters when each
/// is a literal, `NULL` only for a helper not declared `STRICT`, or reads no
/// column, parameter or subquery, calls no volatile function and yields
/// inside a definer what it yields outside one.
/// A non-negated `EXISTS` or `IN` over stored tables, such as one over a
/// membership table, implies the policy's when its names resolve to the same
/// tables and columns and it finds a row only where the policy's does,
/// reading each of the policy's tables as one of its own and stating every
/// condition of the policy's `ON` and `WHERE` and, for an `IN`, the tested
/// value. Its projection and a positive `LIMIT` of an `EXISTS` find nothing
/// else.
/// A filter whose `OR` arms each imply another permissive policy counts too,
/// since PostgreSQL admits a row any permissive policy admits. So does one
/// whose rows the policies admit case by case, each arm of an `OR` or list
/// it states, or each label of a `NOT NULL` enum column a policy helper's
/// rows are told apart by, meeting a policy alone.
/// A `SELECT` filter implying a condition whose rows the table's permissive
/// `SELECT` policies are declared to admit, with
/// [`Deployment::with_readable_rows`], meets them too.
/// A policy condition naming a generated column, such as `NOT
/// path_has_folder`, holds where the table's validated checks and the
/// expressions its columns are generated as force it, given what the filter
/// states of the row's own columns. That holds of a row the table stores,
/// so the `WITH CHECK` of a row a write rewrites is not read so.
/// A row a helper walks to over a `WITH RECURSIVE` step, through its own
/// table or an edge table, keeps each column foreign keys bind alike at
/// every step, such as the organization of the seed row it walks from, so
/// it meets each condition of its seed row reading only those columns, and
/// meets what the step's `WHERE` states of each row it reaches. A foreign
/// key over a column that may be `NULL` binds a step only where the table's
/// checks rule that `NULL` out while the walked column holds a value. A
/// step's `WHERE` may read the helper's parameters, stated of the arguments
/// each call passes, and subqueries reading no column of the walked rows,
/// such as a cap testing the reached row against `capped_kinds(min_role)`,
/// each evaluating alike for every role. A walk over a self-referencing
/// foreign key reaches only rows meeting a conjunct of a `SELECT` policy
/// when its seed rows meet that conjunct and every row the step reaches
/// does whenever its parent does, given the step's `WHERE` and the columns
/// the key copies from the parent, such as a folder cap holding wherever
/// `path_has_folder` does once the key copies it from the parent. A cast of
/// a session setting the declared requests type, such as
/// `current_setting('app.installation_id', true)::UUID`, never raises
/// there. A
/// condition of the read row carries over to a row joined to it through
/// equal columns, each column the filter fixes to a literal written as that
/// literal.
/// A set read through an input parameter of an enum type, such as
/// `resources_with(min_role)`, has to lie within the policy's for every
/// label of the enum. It has to for `NULL`
/// too, which holds only when the function is `STRICT` or the call returns
/// `NULL` for a `NULL` argument, since no declaration states it. A column of
/// the same name hides the parameter, as in PostgreSQL. Only filter terms
/// that read alike for the caller and the owner count. Such a term reads no
/// role, no privilege and no search path, calls no `VOLATILE` built-in such
/// as `random()`, which the policy evaluates anew, reads only stored tables
/// and views of which every caller may select every column, and calls a function
/// running as its caller only when that function is one `LANGUAGE sql`
/// query, not `VOLATILE`, setting its own `search_path` and no other
/// parameter, whose body reads alike in turn. A policy admits a row only to
/// a caller who may execute every function it calls and select every
/// column of every table it reads, and so for every function running as
/// its caller it calls. A stored table with row-level security reads alike
/// only in a subquery the term holds true for finding a row in, a
/// non-negated `EXISTS` or `IN` reached through `AND` and `OR` over a query
/// inner-joining its
/// relations, which an `IN` does not limit, since its own read is confined,
/// so each caller finds every row the owner finds. A table read under an
/// alias renaming its columns confines nothing. A view reads alike when it
/// runs with its owner's rights, without `security_invoker`, and its query
/// reads alike in turn, calling only functions every caller may execute. Its
/// tables are read as the view's owner, and the policies filtering them for
/// an owner that does not bypass them have to read alike too, since
/// `current_user` stays the role running the query.
/// Every function of the schema the body calls is held to the same test,
/// except a `SECURITY DEFINER` function every caller may execute directly,
/// which this rule judges on its own. PostgreSQL's own functions besides
/// `set_config` are trusted.
/// A `SECURITY DEFINER` function the callers may not execute counts too
/// when neither it nor a function it reaches is `VOLATILE`, so none writes,
/// and the function the callers execute is one whose every value is the
/// column of a row each caller's `SELECT` policies admit for lying in that
/// function's own set. The callers then learn of the rows the helper reads
/// only which of the rows they read the function returns.
///
/// Each declared caller reads the filter, and the values a write assigns,
/// with `current_setting('role')` as its own name, set by `SET ROLE`, and
/// again as `none`, for a session logged in as it, since a `SECURITY
/// DEFINER` function keeps that setting. A call reaching the setting stands
/// for the one expression the `LANGUAGE sql` body of its function selects,
/// with the arguments in place of the parameters and tests of text literals
/// folded, when the function is not `VOLATILE`, sets no parameter besides
/// `search_path`, and that value is `NULL` or of the declared type and
/// calls only `SECURITY DEFINER` functions and built-ins reading neither the
/// role nor the search path. A caller for whom the filter then admits no
/// row, as `id = NULL` does, or the write sets `NULL` in a column refusing
/// it, needs no policy or privilege on the table.
///
/// A function is not reported either when each caller could run what it
/// writes and change the same rows the same way. Its body is then one
/// `DELETE`, `UPDATE` or `INSERT` of one table, in `LANGUAGE sql` or in a
/// PL/pgSQL block past such guards, bare or as its `RETURN QUERY`. A
/// `LANGUAGE sql` body may run several such writes and queries in turn, and
/// a block several such writes, returned queries and queries it `PERFORM`s
/// or selects `INTO` its variable, each held to its own test, since a caller
/// running them in the same order meets the same rows at each. A write, a
/// `PERFORM` or a `SELECT ... INTO` may be followed by a guard `IF NOT FOUND
/// THEN ...`, which raises where the caller's own statement would find no
/// row too,
/// and one write may assign its `RETURNING` `INTO`, or its row count through
/// `GET DIAGNOSTICS ... = ROW_COUNT`, the variable declared without a
/// default, which the block's last `RETURN` returns and no statement reads.
/// A write may also stand in a `WITH` item of a query, read as that write
/// run before the query, the item read as the rows the write writes
/// projecting what its `RETURNING` returns, since PostgreSQL runs both on
/// one snapshot, as it runs the caller's own statement.
/// A `FOR` loop over a query whose statements are such writes, each maybe
/// followed by its guard, is read as the query, held to the read test, and
/// then those writes, each field of the loop record they name read as an
/// input of its own, since the caller's own loop reaches the same rows and
/// a write held alike for every value of a field is held alike for each.
/// A `DELETE` or an `UPDATE` is read as the `SELECT` of the
/// rows it writes joined to the tables its `USING` or `FROM` names,
/// projecting what its `RETURNING` returns. That `SELECT` is held to the
/// test above, the written table to each caller's policies for the command
/// besides the `SELECT` ones, as PostgreSQL holds a write reading a column
/// of its table. An `UPDATE` sets each column, named alone, to a value that
/// evaluates alike for a caller and the owner and names no column of another
/// relation it joins, and the policies judging the updated row, its `WITH
/// CHECK` and the `SELECT` ones, have to hold of the row the filter admits
/// with those values in place. Its `RETURNING` reads each set column as its
/// value. A policy or a `RETURNING` naming a set column inside a subquery
/// fails that. Every caller holds `DELETE` on the table, or `UPDATE` on each
/// column set.
///
/// An `INSERT` of one table naming each column it writes, with no `ON
/// CONFLICT`, is read as the `SELECT` of the values each row of its `VALUES`
/// list or of its one `SELECT` writes, held to the test above and reading at
/// most one table. Each value evaluates alike for a caller and the owner, as
/// a `SET` value does, and every caller holds `INSERT` on each column named.
/// Each other column holds its default, which has to name alike anywhere and
/// call no `VOLATILE` function, or `NULL` without one. The value of an
/// identity or generated column is not followed, so a policy naming one
/// fails. The `WITH CHECK` of each caller's `INSERT` policies, and the
/// `SELECT` ones with a `RETURNING`, have to hold of the new row with those
/// values in place, for each row the read rows admit.
///
/// A policy comparing a value a write writes with that same value holds when
/// the value cannot be `NULL`, as for a literal, a `current_setting` without
/// `missing_ok`, or a value of a `NOT NULL` column, whose write of `NULL`
/// fails for the owner too.
///
/// A trigger runs as the owner inside the function, so each one that may
/// fire on the write, enabled and declared for its command, and for an
/// `UPDATE OF` naming a column the `SET` names, has to act alike for a
/// caller. An `AFTER` trigger whose function is `SECURITY DEFINER` runs as
/// its owner either way. A `BEFORE ROW` trigger of an `UPDATE` or an
/// `INSERT` whose PL/pgSQL body only assigns fields of `NEW` and returns it
/// writes those columns too, in the order of the trigger names, and its
/// values are held to the written values' test, the row the policies judge
/// holding them. A column it writes needs no `UPDATE` or `INSERT` grant. Any
/// other trigger keeps the function reported.
///
/// A call `f(a)` passing a label of an enum lies within `f(b)` passing a
/// lower label of the same enum, all other arguments alike, when `f` is a
/// `LANGUAGE sql` function that is not `VOLATILE`, sets no parameter besides
/// `search_path` and returns a set whose rows only drop as the parameter
/// grows. Its body passes that when every use of the parameter compares a
/// column of the enum's type with `>=` or `>` to it, or passes it as it
/// stands to such a function, from `WITH` items, `UNION` and `INTERSECT`
/// arms, the left arm of `EXCEPT`, inner and cross joins, and `AND`, `OR`,
/// `IN`, `= ANY (ARRAY(…))` and `EXISTS` conditions that are not negated,
/// with nothing grouping or limiting rows. Such a ladder holds for the
/// existence oracle rules too, and composes with declared sets.
///
/// A condition on a column also counts for a column the same filters hold
/// equal to it with `=`, when both are columns of stored tables whose types
/// hold `=` only between identical values. These are integers, `uuid`,
/// `boolean`, dates, timestamps, one enum type, and `text` or `varchar` with
/// no collation. A `USING` join holds the column it merges equal to that
/// column of each table it merges whose row is present, and the first join
/// merging a name holds its two sides equal wherever an `ON` with that
/// equality would. An `EXISTS` or `IN` of a `WHERE` over a query that
/// neither aggregates nor combines rows adds that query's `WHERE` to the
/// outer filters, since a row passing it exists, and `x IN (SELECT y …)`
/// holds `x` equal to `y`. A query nested in a condition of a `WHERE` is
/// filtered by the other conditions of that `WHERE` too, since its outcome
/// reaches the result only for outer rows passing them. The read of the
/// query a condition of a `WHERE` tests `x IN` or `x NOT IN` holds `x`
/// equal to the `y` it projects too, each field of a row with the column at
/// its position, when the query is one `SELECT` limiting no row and both
/// are columns of stored tables no row holds `NULL` in that no outer join
/// extends with nulls, since only the rows whose `y` equals `x` decide the
/// test. A column the filters fix with `=` to a literal stands for that
/// literal in a row tested with `IN` against a set, and the literal for
/// the column.
///
/// A read whose columns reach, unchanged and in order, the result of a
/// function that is not `VOLATILE` and returns a set, through `UNION` arms
/// and `WITH` items read whole with nothing grouping, filtering or limiting
/// it on the way, also tests those columns against the function's own
/// call, written schema-qualified with its arguments, several of them as a
/// row against `SELECT *` from the call. A policy testing the same columns,
/// in the same order, against that call, or against a set declared to hold
/// it, is then implied.
///
/// A column tested with `IN` or `= ANY` against the set of a function that
/// is not `VOLATILE`, sets no parameter besides `search_path` and returns
/// columns of rows of stored tables, through `UNION` arms, `WITH` items
/// and calls of such functions, also meets what the function's filters
/// state of the row it draws the value from, and so does a row of columns
/// tested with `IN` against `SELECT *` from the call. A filter of the
/// function reading one of its parameters states it of the argument the
/// tested call passes, when that call passes each positionally as a literal
/// or as a parameter of the calling function. A filter of a function the
/// body reads whole in its `FROM` states the same of the argument that call
/// passes, for the columns of the call the body projects, and states
/// nothing otherwise. The values drawn through a `SECURITY DEFINER`
/// function also lie in the set of its own call, with the arguments the
/// call passes. A column held equal with `=` to the only column a call of
/// such a function returns in a `FROM` item lies in the set of that call,
/// written schema-qualified, when the call passes each argument
/// positionally as a literal or a parameter. Of an `OR` of such tests and
/// other conditions, what every arm states holds.
/// A row a `SELECT` of the body yields unchanged into the result of a
/// `SECURITY DEFINER` function that is not `VOLATILE` lies in the set of its
/// own call, with its own parameters, and so meets what that set tells too.
/// Each row of a `WITH` item whose columns reach that result unchanged and
/// in order, such as the walk's own item read in its recursive step, lies
/// in that set too, and so does a row the filters hold equal to it with `=`,
/// column by column in the item's order. The rows the recursive step of a
/// walk the function returns reads then meet what the walk tells of them,
/// so a step reading only rows a policy's walk reaches is confined by that
/// policy, as is one reading only rows of a table whose policy tests them
/// against the function's own set.
/// When the function draws the values from the tested columns themselves,
/// in their order and holding a unique key of their table, the row drawn is
/// the tested row and every condition holds of it. Otherwise a condition on
/// the returned columns holds of the tested columns when `=` compares each
/// returned column and the tested column in its position by the same
/// identity. A condition on another column holds of the tested row when a
/// foreign key that is `NOT DEFERRABLE`, validated and checking every row
/// holding a value maps each returned column onto the tested column in its
/// position, the tested columns holding a unique key of their table, and
/// maps that other column onto one compared by the same identity.
/// A row the keys keep apart from the tested one in some position is left
/// out first.
/// Following such keys from a column, each table on which the value is
/// unique pins its columns generated as one value, its `NOT NULL` columns a
/// validated check holds `=` one value or `IN` a list of values as a
/// top-level conjunct, the columns a key fills from a column pinned before
/// and those the filter pins, and a value whose row pins a column to none of
/// the values the tested value's row may hold is never the tested value.
/// Keys of a table another table inherits from count for nothing, since
/// that table's rows escape them.
///
/// A column, or a row of columns, also lies in the set of a `SECURITY
/// DEFINER` function a policy of the table tests it against, when that
/// function runs as the owner the body runs as and, if `STRICT`, the policy
/// passes a literal other than `NULL` for every parameter. An arm of it has
/// to read one table alone, every row and with no sample, and return the
/// columns of every row of it meeting its filter, where a condition reading
/// a parameter states it of the literal the policy passes, and of no other
/// argument. A row of that table the `SELECT` reads, or a query an `EXISTS`
/// or `IN` of its `WHERE` finds, not filled with `NULL`s by an outer join,
/// has to meet every condition of the filter, and the body's filters hold
/// each column the arm returns of that row equal to the tested column in
/// its position.
///
/// The rule does not run on SQLite, which has no stored functions.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = ExposedDefinerOverProtectedTable::default().into();
///
/// let exposed = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE docs (id INT, owner TEXT);
///      ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
///      CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
///        SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&exposed).is_err());
///
/// let revoked = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE docs (id INT, owner TEXT);
///      ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
///      CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
///        SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';
///      REVOKE EXECUTE ON FUNCTION doc_count() FROM PUBLIC;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&revoked).is_ok());
/// ```
pub struct ExposedDefinerOverProtectedTable<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for ExposedDefinerOverProtectedTable<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<ExposedDefinerOverProtectedTable<DB>>
    for GenericConstrainer<DB>
{
    fn from(rule: ExposedDefinerOverProtectedTable<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_function_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for ExposedDefinerOverProtectedTable<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(ExposedDefinerOverProtectedTable),
            group: LintGroup::Suspicious,
            rationale: "A `SECURITY DEFINER` function reads and writes with its owner's rights, so letting `PUBLIC` or an anonymous or app role execute it hands every such caller the owner's view of the row-level-security tables its body touches.",
            source: Some("https://supabase.com/docs/guides/database/database-advisors"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE docs (id INT, owner TEXT);\n\
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';",
                good: "CREATE TABLE docs (id INT, owner TEXT);\n\
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
CREATE FUNCTION doc_count() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM public.docs';\n\
REVOKE EXECUTE ON FUNCTION doc_count() FROM PUBLIC;",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

impl<DB: DatabaseLike> FunctionRule for ExposedDefinerOverProtectedTable<DB> {
    type Database = DB;

    fn check_function(
        &self,
        database: &Self::Database,
        function: &<Self::Database as DatabaseLike>::Function,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let truths = reporter.truths();
        if function.security_mode() != FunctionSecurity::Definer {
            return Ok(());
        }
        let callers = function_callers(database, reporter.deployment(), function)?;
        if callers.is_empty() {
            return Ok(());
        }
        let touched = match function
            .referenced_tables(database)
            .and_then(|tables| Ok((tables, function.referenced_functions(database)?)))
        {
            Ok((tables, called_functions)) => {
                let mut protected = Vec::new();
                for table in tables {
                    if table.has_row_level_security(database)? {
                        protected.push(table);
                    }
                }
                let itself = !protected.is_empty();
                let mut through = Vec::new();
                let mut unreadable = None;
                for callee in called_functions {
                    let mut walked = vec![ptr::from_ref(function)];
                    let mut error = None;
                    if protected_reach(database, callee, &mut walked, &mut protected, &mut error)? {
                        through.push(format!("'{}'", signature(callee, database)));
                    }
                    if let Some(error) = error {
                        unreadable.get_or_insert((callee, error));
                    }
                }
                if (protected.is_empty() && unreadable.is_none())
                    || Confinement::new(truths, reporter.deployment(), function)?
                        .confines(function)?
                {
                    return Ok(());
                }
                match unreadable {
                    Some((callee, error)) if protected.is_empty() => format!(
                        "calls '{}', whose tables cannot be checked ({error}), so it may read or write tables with row-level security",
                        signature(callee, database)
                    ),
                    _ => {
                        let reach = match (itself, through.is_empty()) {
                            (_, true) => String::new(),
                            (false, false) => format!(" through {}", through.join(", ")),
                            (true, false) => format!(" itself and through {}", through.join(", ")),
                        };
                        let protected: Vec<_> = protected
                            .iter()
                            .map(|table| format!("'{}'", table.table_name()))
                            .collect();
                        format!(
                            "reads or writes {}, which has row-level security,{reach}",
                            protected.join(", ")
                        )
                    }
                }
            }
            Err(error) if super::unreadable_body(&error) => format!(
                "has a body whose tables cannot be checked ({error}), so it may read or write tables with row-level security"
            ),
            Err(error) => return Err(error.into()),
        };
        let signature = signature(function, database);
        let callers = callers.join(", ");
        reporter.function_privilege(
            function,
            format!(
                "`SECURITY DEFINER` function '{signature}' {touched} as its owner, and {callers} can execute it."
            ),
            format!(
                "REVOKE EXECUTE ON FUNCTION {signature} FROM {}; and grant it only to the roles that need it, or have its body limit each caller to the rows that caller may see.",
                callers.replace('\'', "")
            ),
        )
    }
}

/// Adds to `protected` each table with row-level security that `function`, or
/// a function of the schema it reaches, reads or writes, skipping the
/// functions in `walked`, and answers whether it reaches any. The first body
/// whose tables cannot be read goes to `unreadable`.
fn protected_reach<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
    walked: &mut Vec<*const DB::Function>,
    protected: &mut Vec<&'db DB::Table>,
    unreadable: &mut Option<LookupError>,
) -> Result<bool, LookupError> {
    let address = ptr::from_ref(function);
    if is_builtin(database, function) || walked.contains(&address) {
        return Ok(false);
    }
    walked.push(address);
    let (tables, callees) = match function
        .referenced_tables(database)
        .and_then(|tables| Ok((tables, function.referenced_functions(database)?)))
    {
        Ok(found) => found,
        Err(error) if super::unreadable_body(&error) => {
            unreadable.get_or_insert(error);
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let mut reaches = false;
    for table in tables {
        if table.has_row_level_security(database)? {
            reaches = true;
            if !protected.iter().any(|known| ptr::eq(*known, table)) {
                protected.push(table);
            }
        }
    }
    for callee in callees {
        reaches |= protected_reach(database, callee, walked, protected, unreadable)?;
    }
    Ok(reaches)
}

/// Decides whether a function shows its callers only rows of tables with
/// row-level security that their own `SELECT` policies show them.
struct Confinement<'a, DB: DatabaseLike> {
    database: &'a DB,
    truths: Truths<'a, DB>,
    deployment: &'a Deployment,
    /// The roles the function runs for, `None` standing for `PUBLIC`.
    callers: Vec<Option<&'a DB::Role>>,
    /// The functions whose proof is under way, so a cycle proves nothing.
    proving: Vec<*const DB::Function>,
    /// The functions proved.
    proved: Vec<*const DB::Function>,
    /// The rows each function read so far draws the values it returns from,
    /// by the function's address.
    arms: RefCell<Vec<ReadArms<'a, DB>>>,
    /// The functions whose rows are being read, so a cycle reads none.
    drawing: RefCell<Vec<*const DB::Function>>,
    /// Which sets lie within which.
    sets: HelperSets<'a, DB>,
    /// The function the callers execute.
    exposed: &'a DB::Function,
    /// Whether every value `exposed` returns lies in a set a `SELECT` policy
    /// of the table it is drawn from tests, once read.
    released: Cell<Option<bool>>,
    /// What [`Body::entails`] answered, by the table, the condition and the
    /// hypotheses it read.
    entailed: RefCell<HashMap<Entailment<DB>, bool>>,
    /// What a test [`Body::entails`] reads evaluates to, by the table and
    /// the test.
    tests: RefCell<HashMap<(*const DB::Table, Expr), ExpressionTruth>>,
    /// Whether one set lies within another, by the two sets.
    within: RefCell<HashMap<(Expr, Expr), bool>>,
    /// Whether a policy term admits every row, by the table and the term.
    tautologies: RefCell<HashMap<(*const DB::Table, Expr), bool>>,
    /// Whether a column may hold `NULL`, by the column.
    nullable: RefCell<HashMap<*const DB::Column, bool>>,
    /// What [`Self::pinned`] gave, by the column.
    pinned: RefCell<HashMap<*const DB::Column, Option<Fixed<'a, DB>>>>,
    /// Whether a foreign key binds a column, by the two.
    bound: RefCell<HashMap<KeyColumn<DB>, bool>>,
    /// What [`UnderRole::read`] gave.
    under_role: RefCell<RoleReadings<DB::Table>>,
}

/// What [`UnderRole::read`] gives, by the `role` setting, the table whose
/// columns the expression names and the expression.
type RoleReadings<Table> = HashMap<(String, *const Table, Expr), Option<Expr>>;

/// A question [`Body::entails`] answers: the table, the condition and the
/// hypotheses, as it reads them.
type Entailment<DB> = (*const <DB as DatabaseLike>::Table, Expr, Vec<Expr>);

impl<'a, DB: DatabaseLike> Confinement<'a, DB> {
    /// The proof for the callers of `function`, which are every client role
    /// and `PUBLIC` while it is [opened to it](opened_to_public), else the
    /// declared roles granted `EXECUTE`.
    fn new(
        truths: Truths<'a, DB>,
        deployment: &'a Deployment,
        function: &'a DB::Function,
    ) -> Result<Self, LookupError> {
        let database = truths.database();
        let callers = if opened_to_public(database, function)? {
            client_roles(database, deployment)
                .into_iter()
                .map(|(_, role)| role)
                .collect()
        } else {
            granted_callers(database, deployment, function)?
                .into_iter()
                .map(Some)
                .collect()
        };
        Ok(Self {
            database,
            truths,
            deployment,
            callers,
            proving: Vec::new(),
            proved: Vec::new(),
            arms: RefCell::default(),
            drawing: RefCell::default(),
            sets: HelperSets::new(truths),
            exposed: function,
            released: Cell::new(None),
            tests: RefCell::default(),
            within: RefCell::default(),
            tautologies: RefCell::default(),
            nullable: RefCell::default(),
            pinned: RefCell::default(),
            bound: RefCell::default(),
            under_role: RefCell::default(),
            entailed: RefCell::default(),
        })
    }

    /// Whether `column` may hold `NULL`, as [`may_hold_null`] reads it.
    fn may_hold_null(&self, column: &DB::Column) -> Result<bool, LookupError> {
        let key = ptr::from_ref(column);
        if let Some(&nullable) = self.nullable.borrow().get(&key) {
            return Ok(nullable);
        }
        let nullable = may_hold_null(self.truths, column)?;
        self.nullable.borrow_mut().insert(key, nullable);
        Ok(nullable)
    }

    /// Whether `foreign_key` binds `column`, as [`binds`] reads it.
    fn binds(
        &self,
        foreign_key: &'a DB::ForeignKey,
        column: &'a DB::Column,
    ) -> Result<bool, LookupError> {
        let key = (ptr::from_ref(foreign_key), ptr::from_ref(column));
        if let Some(&bound) = self.bound.borrow().get(&key) {
            return Ok(bound);
        }
        let bound = binds(self.truths, foreign_key, column)?;
        self.bound.borrow_mut().insert(key, bound);
        Ok(bound)
    }

    /// The texts every row of its table holds `column` to, those [`pin`]
    /// reads of [`held_values`].
    fn pinned(&self, column: &'a DB::Column) -> Result<Option<Fixed<'a, DB>>, LookupError> {
        let key = ptr::from_ref(column);
        if let Some(pinned) = self.pinned.borrow().get(&key) {
            return Ok(pinned.clone());
        }
        let pinned = match held_values(self.truths, column)? {
            Some(values) => pin(self.database, column, &values)?,
            None => None,
        };
        self.pinned.borrow_mut().insert(key, pinned.clone());
        Ok(pinned)
    }

    /// Whether every row of a table with row-level security that `function`
    /// reads, itself or through the functions it calls, is one each caller's
    /// `SELECT` policies admit.
    fn confines(&mut self, function: &'a DB::Function) -> Result<bool, LookupError> {
        let address = ptr::from_ref(function);
        if self.proved.contains(&address) {
            return Ok(true);
        }
        if self.proving.contains(&address) {
            return Ok(false);
        }
        self.proving.push(address);
        let confined = self.confines_body(function);
        self.proving.pop();
        if matches!(confined, Ok(true)) {
            self.proved.push(address);
        }
        confined
    }

    /// Whether each function `function` calls confines its reads or returns
    /// keys `function` tests only of rows it reads, none is `set_config`,
    /// whose setting a filter may then read in place of the caller's, and
    /// its own body reads no table with row-level security or confines each
    /// read.
    fn confines_body(&mut self, function: &'a DB::Function) -> Result<bool, LookupError> {
        let (tables, callees) = match function
            .referenced_tables(self.database)
            .and_then(|tables| Ok((tables, function.referenced_functions(self.database)?)))
        {
            Ok(found) => found,
            Err(error) if super::unreadable_body(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        for callee in callees {
            let confined = if is_builtin(self.database, callee) {
                callee.target_name().name() != "set_config"
            } else {
                self.runs_for_every_caller(callee)?
                    || self.confines(callee)?
                    || self.releases_through_policy_sets(callee)?
                    || self.keys_tested_alone(function, callee)?
            };
            if !confined {
                return Ok(false);
            }
        }
        let mut protected = false;
        for table in tables {
            protected |= table.has_row_level_security(self.database)?;
        }
        if !protected {
            return Ok(true);
        }
        if !sets_only_search_path(function) {
            return Ok(false);
        }
        self.read_body(
            function,
            |query| Lineage::of(function, query),
            |reads, query| reads.confines_query(query, &[], &[], &[]),
        )
        .map(|confined| confined.is_some_and(|confined| confined.iter().all(|read| *read)))
    }

    /// Whether `callee`, a `SECURITY DEFINER` function that neither writes
    /// nor calls a function that may, reaches the callers only through the
    /// values the exposed function returns, each of which a `SELECT` policy
    /// of the table it is drawn from admits through the exposed function's
    /// own set. The callers then learn which of the rows they read it
    /// returns, and nothing of a row they cannot read.
    fn releases_through_policy_sets(&self, callee: &'a DB::Function) -> Result<bool, LookupError> {
        if callee.security_mode() != FunctionSecurity::Definer
            || !self.reads_only(callee, &mut Vec::new())?
        {
            return Ok(false);
        }
        if let Some(released) = self.released.get() {
            return Ok(released);
        }
        let released = self.releases_policy_sets()?;
        self.released.set(Some(released));
        Ok(released)
    }

    /// Whether `callee` returns keys of rows of one table, as
    /// [`Self::keyed_set`] reads it, and `function` tests no value against
    /// its set but the whole key of a row of that table it reads, as
    /// [`Reads::tests_keys_alone`] reads each statement, calling it nowhere
    /// else. A row `function` reads is then in the set exactly when the
    /// conditions `callee` reads its rows under hold of that row, or its key
    /// lies in the set of a function `callee` returns whole, which each
    /// caller could evaluate itself. A view may yield the key of a row of a
    /// table with row-level security no caller reads, so `function` reads
    /// none when that table has it.
    fn keys_tested_alone(
        &mut self,
        function: &'a DB::Function,
        callee: &'a DB::Function,
    ) -> Result<bool, LookupError> {
        let Some(keyed) = self.keyed_set(callee)? else {
            return Ok(false);
        };
        if keyed.table.has_row_level_security(self.database)?
            && function
                .referenced_relations(self.database)?
                .iter()
                .any(|relation| matches!(relation, Relation::View(_)))
        {
            return Ok(false);
        }
        if let Some(block) = plpgsql_block(function) {
            let Some(ran) = ran_statements(block, input_count(function)) else {
                return Ok(false);
            };
            for value in ran.guards.iter().chain(&ran.raised) {
                if !calls_of(value, callee).is_empty() {
                    return Ok(false);
                }
            }
        }
        Ok(self
            .read_body(
                function,
                |_| Lineage::default(),
                |reads, query| reads.tests_keys_alone(query, callee, &keyed),
            )?
            .is_some_and(|tested| tested.iter().all(|tested| *tested)))
    }

    /// The table and the columns of it `function` returns the values of, as
    /// [`Reads::keyed_rows`] reads each statement, when those columns
    /// together are a unique key whose columns hold no `NULL`, `function` is
    /// not `VOLATILE`, sets no parameter but `search_path`, and every
    /// function it calls is a built-in other than `set_config`, runs for
    /// every caller or confines its reads. Every row it returns is then the
    /// key of one row, which it returns under conditions on that row alone,
    /// or a row of such a function it returns whole.
    fn keyed_set(
        &mut self,
        function: &'a DB::Function,
    ) -> Result<Option<Keyed<'a, DB>>, LookupError> {
        let database = self.database;
        if function.volatility() == FunctionBehavior::Volatile
            || !function.returns_set()
            || !sets_only_search_path(function)
        {
            return Ok(None);
        }
        #[expect(
            clippy::redundant_closure_for_method_calls,
            reason = "the method path fixes the lifetimes of `Reads` its impl declares, \
                      while `read_body` passes the closure borrows of any lifetime"
        )]
        let Some(statements) = self.read_body(
            function,
            |_| Lineage::default(),
            |reads, query| reads.keyed_rows(query),
        )?
        else {
            return Ok(None);
        };
        let mut statements = statements.into_iter();
        let Some(Some(keyed)) = statements.next() else {
            return Ok(None);
        };
        for other in statements {
            if !other.is_some_and(|other| other.same(&keyed)) {
                return Ok(None);
            }
        }
        for column in &keyed.columns {
            if may_hold_null(self.truths, column)? {
                return Ok(None);
            }
        }
        if !unique_within(self.truths, keyed.table, &keyed.columns)? {
            return Ok(None);
        }
        let callees = match function.referenced_functions(database) {
            Ok(callees) => callees,
            Err(error) if super::unreadable_body(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        for callee in callees {
            let confined = if is_builtin(database, callee) {
                callee.target_name().name() != "set_config"
            } else {
                self.runs_for_every_caller(callee)? || self.confines(callee)?
            };
            if !confined {
                return Ok(None);
            }
        }
        Ok(Some(keyed))
    }

    /// Whether neither `function` nor a function it reaches is `VOLATILE`,
    /// so none writes, with `seen` holding the functions already read.
    fn reads_only(
        &self,
        function: &'a DB::Function,
        seen: &mut Vec<*const DB::Function>,
    ) -> Result<bool, LookupError> {
        let address = ptr::from_ref(function);
        if seen.contains(&address) {
            return Ok(true);
        }
        seen.push(address);
        if function.volatility() == FunctionBehavior::Volatile {
            return Ok(false);
        }
        if is_builtin(self.database, function) {
            return Ok(true);
        }
        let callees = match function.referenced_functions(self.database) {
            Ok(callees) => callees,
            Err(error) if super::unreadable_body(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        for callee in callees {
            if !self.reads_only(callee, seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every value the exposed function returns is the column of a
    /// row each caller's `SELECT` policies admit by testing that column
    /// against the function's own set.
    fn releases_policy_sets(&self) -> Result<bool, LookupError> {
        let function = self.exposed;
        let Some(member) = member(function) else {
            return Ok(false);
        };
        let arms = self.arms(function)?;
        if !arms.complete || arms.arms.is_empty() {
            return Ok(false);
        }
        let body = Body {
            parameters: self.parameter_values(function)?,
            confinement: self,
            function,
        };
        for arm in &arms.arms {
            let tested = in_set(&arm.drawn.column_names(), &member);
            if !body.admits_every_caller(
                arm.drawn.table,
                &tested,
                RowStatement::Select,
                &[],
                Privilege::Select,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What `walk` finds reading each statement of the body of `function`,
    /// in order, the `LANGUAGE sql` statements, the `SELECT` of a `RETURN`
    /// expression or those [`Self::block_statements`] reads, each read as
    /// [`Self::read_statement`] does with the lineage `lineage` gives it. A
    /// body PostgreSQL bound when the function was created resolves its
    /// names on the database's own path, as they were bound, and any other
    /// on the function's. `None` when the body is no such statements or a
    /// statement reads as `None`.
    fn read_body<T>(
        &self,
        function: &'a DB::Function,
        lineage: impl Fn(&Query) -> Lineage,
        mut walk: impl FnMut(&mut Reads<'_, '_, 'a, DB>, &Query) -> Result<T, LookupError>,
    ) -> Result<Option<Vec<T>>, LookupError> {
        let path = match function.written_body() {
            Some(body) if body.is_bound() => None,
            _ => function.search_path(self.database)?,
        };
        let statements = match plpgsql_block(function) {
            Some(block) => match self.block_statements(function, block, path.as_deref())? {
                Some(statements) => statements,
                None => return Ok(None),
            },
            None => match sql_statements_body(self.database, function)? {
                Some(statements) if !statements.is_empty() => statements.into_owned(),
                _ => match function.body_expression(self.database)?.map(|expression| {
                    rows_query(
                        vec![SelectItem::UnnamedExpr(expression.into_owned())],
                        Vec::new(),
                        None,
                    )
                }) {
                    Some(query) => vec![Statement::Query(Box::new(query))],
                    None => return Ok(None),
                },
            },
        };
        let mut found = Vec::with_capacity(statements.len());
        for statement in statements {
            let Some(ran) = self.written_in_turn(statement, path.as_deref())? else {
                return Ok(None);
            };
            for statement in ran {
                let Some(read) =
                    self.read_statement(function, statement, path.as_deref(), &lineage, &mut walk)?
                else {
                    return Ok(None);
                };
                found.push(read);
            }
        }
        Ok(Some(found))
    }

    /// The statements the `plpgsql` block `block` of `function` runs, as
    /// [`ran_statements`] reads them, its names resolving on `path`. `None`
    /// when it runs others, a name of the block may read a variable where a
    /// statement reads a column, a guard of the block may evaluate otherwise
    /// for a caller than for the owner, as [`Self::guard_reads_alike`] tells,
    /// so that whether it raises tells what the owner reads, or a value an
    /// exception carries reads a subquery or may evaluate otherwise.
    fn block_statements(
        &self,
        function: &'a DB::Function,
        block: Block,
        path: Option<&[(Cow<'_, str>, bool)]>,
    ) -> Result<Option<Vec<Statement>>, LookupError> {
        let Some(Ran {
            statements,
            guards,
            raised,
        }) = ran_statements(block, input_count(function))
        else {
            return Ok(None);
        };
        if collision(self.database, function)?.is_some() {
            return Ok(None);
        }
        for guard in &guards {
            if !self.guard_reads_alike(function, guard, path)? {
                return Ok(None);
            }
        }
        for value in &raised {
            if holds_subquery(value) || !CallerBound::new(self, path, None).reads_alike(value)? {
                return Ok(None);
            }
        }
        Ok(Some(statements))
    }

    /// Whether the guard condition `guard` of `function` evaluates alike for
    /// a caller and for the owner, its names resolving on `path`. Each query
    /// it holds has to confine its reads, as [`Reads::confines_query`] reads
    /// them, so the owner finds the very rows a caller finds there, and its
    /// terms have to read alike otherwise.
    fn guard_reads_alike(
        &self,
        function: &'a DB::Function,
        guard: &Expr,
        path: Option<&[(Cow<'_, str>, bool)]>,
    ) -> Result<bool, LookupError> {
        let mut bound = CallerBound::new(self, path, None);
        if holds_subquery(guard) {
            let query = rows_query(
                vec![SelectItem::UnnamedExpr(guard.clone())],
                Vec::new(),
                None,
            );
            let confined = self.read_statement(
                function,
                Statement::Query(Box::new(query)),
                path,
                &|_| Lineage::default(),
                &mut |reads, query| reads.confines_query(query, &[], &[], &[]),
            )?;
            if confined != Some(true) {
                return Ok(false);
            }
            relations_within(guard, &mut bound.positive);
        }
        bound.reads_alike(guard)
    }

    /// What `walk` finds reading `statement` of the body of `function`, its
    /// names resolving on `path`, with the lineage `lineage` gives it, read as
    /// [`Self::queried`] reads it. `None` when its names do not resolve.
    fn read_statement<T>(
        &self,
        function: &'a DB::Function,
        statement: Statement,
        path: Option<&[(Cow<'_, str>, bool)]>,
        lineage: &impl Fn(&Query) -> Lineage,
        walk: &mut impl FnMut(&mut Reads<'_, '_, 'a, DB>, &Query) -> Result<T, LookupError>,
    ) -> Result<Option<T>, LookupError> {
        let Some((statement, write, insertion)) = self.queried(statement, path)? else {
            return Ok(None);
        };
        let scope = ExpressionScope::FunctionBody(function);
        let (Statement::Query(query), Ok(context)) = (
            &statement,
            ExpressionContext::for_statement(
                &statement,
                &scope,
                self.database,
                IdentifierCase::AsWritten,
            ),
        ) else {
            return Ok(None);
        };
        let written = match write {
            Some(write) => {
                let select = query.body.as_select().expect("writes select their target");
                let from = select.from.first().expect("writes have a target");
                Some((ptr::from_ref(&from.relation), write))
            }
            None => None,
        };
        let inserted = insertion.map(|mut insertion| {
            selects(&query.body, &mut insertion.rows);
            insertion
        });
        let lineage = lineage(query);
        let mut reads = Reads {
            body: Body {
                parameters: self.parameter_values(function)?,
                confinement: self,
                function,
            },
            context: &context,
            path,
            items: WithScopes::default(),
            item_bindings: item_reads(query),
            lineage: &lineage,
            written,
            inserted,
            witness_draws: RefCell::default(),
        };
        walk(&mut reads, query).map(Some)
    }

    /// `statement`, a query as it stands, a `DELETE` as [`deleted_rows`]
    /// gives it, an `UPDATE` as [`Updated::rows`] and an `INSERT` as
    /// [`Inserted::rows`] do, with how it writes the rows its query yields,
    /// its names resolving on `path`. `None` for another statement or a
    /// write whose triggers may act otherwise for a caller.
    fn queried(
        &self,
        statement: Statement,
        path: Option<&[(Cow<'_, str>, bool)]>,
    ) -> Result<Option<Queried<'a, DB>>, LookupError> {
        Ok(Some(match statement {
            query @ Statement::Query(_) => (query, None, None),
            Statement::Delete(delete) => {
                let Some((query, target)) = deleted_rows(delete) else {
                    return Ok(None);
                };
                if self.triggered(&target, path, Fired::Delete)?.is_none() {
                    return Ok(None);
                }
                (Statement::Query(Box::new(query)), Some(Write::Delete), None)
            }
            Statement::Update(update) => {
                let Some(mut updated) = Updated::new(update) else {
                    return Ok(None);
                };
                let Some(maintained) =
                    self.triggered(&updated.target, path, Fired::Update(updated.set()))?
                else {
                    return Ok(None);
                };
                for maintenance in &maintained {
                    if updated.maintain(maintenance).is_none() {
                        return Ok(None);
                    }
                }
                let Some((query, write)) = updated.rows() else {
                    return Ok(None);
                };
                (Statement::Query(Box::new(query)), Some(write), None)
            }
            Statement::Insert(insert) => {
                let Some(inserted) = Inserted::new(insert) else {
                    return Ok(None);
                };
                let (Some(table), Some(maintained)) = (
                    stored_table(self.database, &inserted.target, path)?,
                    self.triggered(&inserted.target, path, Fired::Insert)?,
                ) else {
                    return Ok(None);
                };
                let Some((query, insertion)) =
                    inserted.rows(table, self.filled(table)?, &maintained)
                else {
                    return Ok(None);
                };
                (Statement::Query(Box::new(query)), None, Some(insertion))
            }
            _ => return Ok(None),
        }))
    }

    /// `statement`, or, for a query whose `WITH` items `DELETE`, `UPDATE` or
    /// `INSERT`, each of those writes in turn and then the query, each such
    /// item reading as the rows its write writes, projecting what its
    /// `RETURNING` returns. PostgreSQL runs the writes and the query on one
    /// snapshot, so the query reads each table as the caller's own statement
    /// would. `None` when such a query is `WITH RECURSIVE`, an item `MERGE`s
    /// or returns a wildcard, or its write reads as `None` in
    /// [`Self::queried`].
    fn written_in_turn(
        &self,
        statement: Statement,
        path: Option<&[(Cow<'_, str>, bool)]>,
    ) -> Result<Option<Vec<Statement>>, LookupError> {
        let Statement::Query(mut query) = statement else {
            return Ok(Some(vec![statement]));
        };
        let mut ran = Vec::new();
        if let Some(with) = &mut query.with {
            let recursive = with.recursive;
            for item in &mut with.cte_tables {
                if !modifies_data(item) {
                    continue;
                }
                let (
                    false,
                    None,
                    SetExpr::Delete(write @ Statement::Delete(Delete { returning, .. }))
                    | SetExpr::Update(write @ Statement::Update(Update { returning, .. }))
                    | SetExpr::Insert(write @ Statement::Insert(Insert { returning, .. })),
                ) = (recursive, &item.query.with, item.query.body.as_ref())
                else {
                    return Ok(None);
                };
                let Some(names) = returned_names(returning.as_deref().unwrap_or_default()) else {
                    return Ok(None);
                };
                let Some((Statement::Query(mut rows), ..)) = self.queried(write.clone(), path)?
                else {
                    return Ok(None);
                };
                returned_only(&mut rows.body, &names);
                ran.push(write.clone());
                item.query = rows;
            }
        }
        ran.push(Statement::Query(query));
        Ok(Some(ran))
    }

    /// The values each input parameter of `function` may hold, in the order
    /// `$n` counts them. A parameter of an enum type holds its labels, one of
    /// a boolean type `true` and `false`, either also `NULL` unless the
    /// function is `STRICT`, and one of another type `None`.
    fn parameter_values(
        &self,
        function: &'a DB::Function,
    ) -> Result<Vec<Option<ParameterValues>>, LookupError> {
        let null = !matches!(
            function.null_input_behavior(),
            FunctionCalledOnNull::Strict | FunctionCalledOnNull::ReturnsNullOnNullInput
        );
        let scope = ExpressionScope::FunctionBody(function);
        let inputs = input_count(function);
        let mut values = Vec::with_capacity(inputs);
        for ordinal in 0..inputs {
            let placeholder = parameter(ordinal);
            let context = ExpressionContext::for_expression(
                &placeholder,
                &scope,
                self.database,
                IdentifierCase::AsWritten,
            )?;
            let OperandType::Known { type_name, .. } = context.type_of(&placeholder)? else {
                values.push(None);
                continue;
            };
            let literals = if self
                .database
                .type_facts(type_name.clone())
                .is_some_and(|facts| facts.category() == TypeCategory::BOOLEAN)
            {
                Some(vec![
                    Expr::Value(Value::Boolean(true).into()),
                    Expr::Value(Value::Boolean(false).into()),
                ])
            } else {
                user_type_named(self.database, &type_name)
                    .and_then(UserDefinedTypeLike::enumeration)
                    .map(|enumeration| {
                        enumeration
                            .into_members()
                            .map(|member| {
                                Expr::Value(
                                    Value::SingleQuotedString(member.label().to_owned()).into(),
                                )
                            })
                            .collect()
                    })
            };
            values.push(literals.map(|literals| ParameterValues { literals, null }));
        }
        Ok(values)
    }

    /// Whether `callee` runs as its owner and every caller may execute it
    /// directly, so calling it discloses nothing a direct call does not.
    fn runs_for_every_caller(&self, callee: &DB::Function) -> Result<bool, LookupError> {
        Ok(callee.security_mode() == FunctionSecurity::Definer
            && self.executable_by_every_caller(callee)?)
    }

    /// Whether every caller may execute `function`.
    fn executable_by_every_caller(&self, function: &DB::Function) -> Result<bool, LookupError> {
        for caller in &self.callers {
            let executes = match *caller {
                Some(role) => function.can_execute(role, self.database)?,
                None => function.is_executable_by_public(self.database)?,
            };
            if !executes {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every caller may select every column of `table`.
    fn selectable_by_every_caller(&self, table: &DB::Table) -> Result<bool, LookupError> {
        for caller in &self.callers {
            if !selects_every_column(self.database, table, *caller)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every caller may select every column of `view`.
    fn view_selectable_by_every_caller(&self, view: &'a DB::View) -> Result<bool, LookupError> {
        for caller in &self.callers {
            if !selects_every_view_column(self.database, view, *caller)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `filter` and the values of `assigned`, naming the columns of `table`,
    /// as a session of `caller` evaluates them, once for each value its
    /// `role` setting may hold, `caller`'s own name after `SET ROLE` or
    /// `none` when logged in as it, read by [`UnderRole`]. A
    /// `SECURITY DEFINER` function keeps that setting. `PUBLIC` reads them
    /// as written.
    fn readings<'e>(
        &self,
        caller: Option<&DB::Role>,
        table: &DB::Table,
        filter: &'e Expr,
        assigned: &'e [(String, Expr)],
    ) -> Vec<Reading<'e>> {
        let as_written = Reading {
            filter: Cow::Borrowed(filter),
            assigned: Cow::Borrowed(assigned),
            read: false,
        };
        let Some(role) = caller else {
            return vec![as_written];
        };
        let mut readings: Vec<Reading<'e>> = Vec::with_capacity(2);
        for setting in [role.name(), "none"] {
            let read_filter = self.read_under(setting, table, filter);
            let mut read_values = Vec::with_capacity(assigned.len());
            for (_, value) in assigned {
                read_values.push(self.read_under(setting, table, value));
            }
            let reading = if read_filter.is_none() && read_values.iter().all(Option::is_none) {
                as_written.clone()
            } else {
                Reading {
                    filter: read_filter.map_or(Cow::Borrowed(filter), Cow::Owned),
                    assigned: Cow::Owned(
                        assigned
                            .iter()
                            .zip(read_values)
                            .map(|((column, value), read)| {
                                (column.clone(), read.unwrap_or_else(|| value.clone()))
                            })
                            .collect(),
                    ),
                    read: true,
                }
            };
            if !readings.contains(&reading) {
                readings.push(reading);
            }
        }
        readings
    }

    /// What [`UnderRole::read`] gives of `expression`, naming the columns of
    /// `table`, under `setting`, cached by the three.
    fn read_under(&self, setting: &str, table: &DB::Table, expression: &Expr) -> Option<Expr> {
        let key = (setting.to_owned(), ptr::from_ref(table), expression.clone());
        if let Some(read) = self.under_role.borrow().get(&key) {
            return read.clone();
        }
        let read = UnderRole::new(self.database, setting, table).read(expression);
        self.under_role.borrow_mut().insert(key, read.clone());
        read
    }

    /// The `BEFORE ROW` maintenance triggers, as `sql-traits` reads one, the
    /// write `fired` of the table `name` names runs, in the order they fire,
    /// when every other trigger that may fire on it is an `AFTER` trigger
    /// whose function runs as its owner, as it does called from the caller
    /// too. `None` when `name` names no table or another trigger may fire,
    /// since a trigger runs as the owner inside the function and one running
    /// `BEFORE` may change the row past the caller's policies.
    fn triggered(
        &self,
        name: &ObjectName,
        path: Option<&[(Cow<'_, str>, bool)]>,
        fired: Fired<'_>,
    ) -> Result<Option<Vec<Maintenance>>, LookupError> {
        let database = self.database;
        let Some(table) = stored_table(database, name, path)? else {
            return Ok(None);
        };
        let mut triggers: Vec<&DB::Trigger> = table.triggers(database)?.collect();
        triggers.sort_by(|left, right| left.name().cmp(right.name()));
        let mut maintained = Vec::new();
        for trigger in triggers {
            if trigger.enablement(database)? == TriggerEnablement::Disabled
                || !trigger.events().iter().any(|event| fires_on(event, fired))
            {
                continue;
            }
            let row = matches!(
                trigger.orientation(),
                Some(
                    TriggerObjectKind::For(TriggerObject::Row)
                        | TriggerObjectKind::ForEach(TriggerObject::Row)
                )
            );
            match trigger.timing() {
                Some(TriggerPeriod::After)
                    if trigger.function(database).is_some_and(|function| {
                        function.security_mode() == FunctionSecurity::Definer
                    }) => {}
                Some(TriggerPeriod::Before)
                    if row
                        && !matches!(fired, Fired::Delete)
                        && trigger.is_maintenance_trigger(database)? =>
                {
                    maintained.push(Maintenance {
                        assignments: trigger
                            .maintenance_assignments(database)?
                            .map(|(column, value)| (column.column_name().to_owned(), value))
                            .collect(),
                        condition: trigger.condition().cloned(),
                    });
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(maintained))
    }

    /// Whether `caller` holds what `privilege` needs on `table`.
    fn holds(
        &self,
        table: &DB::Table,
        privilege: Privilege<'_>,
        caller: Option<&DB::Role>,
    ) -> Result<bool, LookupError> {
        let database = self.database;
        let granted = match privilege {
            Privilege::Select => true,
            Privilege::Lock => table
                .privileges(acting(caller), database)?
                .update
                .on_any_column(),
            Privilege::Write(Write::Delete) => table.privileges(acting(caller), database)?.delete,
            Privilege::Write(Write::Update { columns, set }) => {
                let held = table.privileges(acting(caller), database)?;
                for name in &columns[..*set] {
                    if !column_named(database, table, name)?
                        .is_some_and(|column| held.update.on_column(column))
                    {
                        return Ok(false);
                    }
                }
                true
            }
            Privilege::Insert { named, .. } => {
                let held = table.privileges(acting(caller), database)?;
                for name in named {
                    let column = column_named(database, table, name)?
                        .expect("inserted columns belong to their table");
                    if !held.insert.on_column(column) {
                        return Ok(false);
                    }
                }
                true
            }
        };
        Ok(granted
            && (matches!(
                privilege,
                Privilege::Insert {
                    returning: false,
                    ..
                }
            ) || selects_every_column(database, table, caller)?))
    }

    /// What an `INSERT` into `table` not naming a column writes it, for each
    /// column by its stored name.
    fn filled(&self, table: &DB::Table) -> Result<Vec<(String, Fill)>, LookupError> {
        let database = self.database;
        let mut filled = Vec::new();
        for column in table.columns(database)? {
            let fill = if column.identity_generation(database).is_some()
                || column.is_generated(database)
            {
                Fill::Opaque
            } else {
                match column.default_expression() {
                    None => Fill::Value(Box::new(Expr::Value(Value::Null.into()))),
                    Some(default)
                        if reads_alike_anywhere(database, default)
                            && !calls_volatile(database, default) =>
                    {
                        Fill::Value(Box::new(default.clone()))
                    }
                    Some(_) => Fill::Otherwise,
                }
            };
            filled.push((column.stored_column_name().into_owned(), fill));
        }
        Ok(filled)
    }

    /// The rows `function` draws the values it returns from, read once.
    fn arms(&self, function: &'a DB::Function) -> Result<Rc<Arms<'a, DB>>, LookupError> {
        let address = ptr::from_ref(function);
        if let Some((_, arms)) = self.arms.borrow().iter().find(|(read, _)| *read == address) {
            return Ok(Rc::clone(arms));
        }
        if self.drawing.borrow().contains(&address) {
            return Ok(Rc::new(Arms::default()));
        }
        self.drawing.borrow_mut().push(address);
        let arms = self.read_arms(function);
        self.drawing.borrow_mut().pop();
        let arms = Rc::new(arms?);
        self.arms.borrow_mut().push((address, Rc::clone(&arms)));
        Ok(arms)
    }

    /// [`Self::arms`] read from the body of `function`, which runs one
    /// statement. A `VOLATILE` function may read rows of a later snapshot,
    /// and a parameter it sets may change what its filters compute, so
    /// either draws from rows the rule cannot tell.
    fn read_arms(&self, function: &'a DB::Function) -> Result<Arms<'a, DB>, LookupError> {
        if function.volatility() == FunctionBehavior::Volatile
            || !function.returns_set()
            || !sets_only_search_path(function)
        {
            return Ok(Arms::default());
        }
        self.read_body(
            function,
            |_| Lineage::default(),
            |reads, query| {
                let mut carried = Carried::new();
                carried.query(query);
                let mut drawing = Drawing {
                    leaves: carried.leaves(),
                    arms: Arms {
                        complete: carried.complete,
                        ..Arms::default()
                    },
                    member: (function.security_mode() == FunctionSecurity::Definer)
                        .then(|| member(function))
                        .flatten(),
                    function,
                };
                reads.draw_query(query, &[], &mut drawing)?;
                drawing.arms.complete &= drawing.leaves.is_empty();
                Ok(drawing.arms)
            },
        )
        .map(|arms| match arms.map(<[_; 1]>::try_from) {
            Some(Ok([arms])) => arms,
            _ => Arms::default(),
        })
    }
}

/// The rows the values a set-returning function returns are drawn from.
#[expect(
    clippy::struct_field_names,
    reason = "`arms` is the list the type names, and `complete` and `walks` qualify it"
)]
struct Arms<'a, DB: DatabaseLike> {
    arms: Vec<Arm<'a, DB>>,
    /// Whether every value the function returns is the column of a row of
    /// `arms`.
    complete: bool,
    /// The walks whose seed and step `arms` hold.
    walks: Vec<Walk<'a, DB>>,
}

impl<DB: DatabaseLike> Default for Arms<'_, DB> {
    fn default() -> Self {
        Self {
            arms: Vec::new(),
            complete: false,
            walks: Vec::new(),
        }
    }
}

impl<'a, DB: DatabaseLike> Arms<'a, DB> {
    /// Records the `walks` of a callee whose arm at index `i` is carried
    /// as the arm `moved[i]`, dropping a walk with an arm not carried or
    /// whose step reads a parameter `passed`, the arguments of the call in
    /// order, does not give.
    fn carry(
        &mut self,
        walks: &[Walk<'a, DB>],
        moved: &[Option<usize>],
        whole_rows: bool,
        passed: Option<&[&Expr]>,
    ) {
        self.walks.extend(walks.iter().filter_map(|walk| {
            let step = moved[walk.step]?;
            let seeds: Option<Vec<usize>> = walk.seeds.iter().map(|&seed| moved[seed]).collect();
            let filter = walk.filter_under(passed)?.into_owned();
            seeds.map(|seeds| Walk {
                seeds,
                step,
                edge: walk.edge,
                from: walk.from,
                to: walk.to,
                filter: filter.into(),
                exhaustive: whole_rows && walk.exhaustive,
            })
        }));
    }
}

/// One way a function draws a row it returns from a row.
struct Arm<'a, DB: DatabaseLike> {
    drawn: Rc<Drawn<'a, DB>>,
    /// Whether the function returns the columns of every row of the table
    /// meeting the conditions, those reading a parameter for the values the
    /// call passes.
    exhaustive: bool,
}

/// A recursive `WITH` item whose values a function returns, holding the
/// values of its seed and, for each value it holds, the `to` column of
/// every row of `edge` meeting `filter` whose `from` column holds that
/// value.
struct Walk<'a, DB: DatabaseLike> {
    /// The positions in [`Arms::arms`] of the arms of the seed, which draw
    /// every value the seed yields.
    seeds: Vec<usize>,
    /// The position in [`Arms::arms`] of the arm of the step.
    step: usize,
    edge: &'a DB::Table,
    from: &'a DB::Column,
    to: &'a DB::Column,
    /// The conditions a step states of the edge row, each column by its
    /// stored name and each input parameter of the function as `$n`, every
    /// conjunct of the step's `WHERE` among them.
    filter: Rc<[Expr]>,
    /// Whether the function returns every value of the item.
    exhaustive: bool,
}

impl<DB: DatabaseLike> Walk<'_, DB> {
    /// [`Self::filter`] for a call passing `arguments` for the input
    /// parameters in order, or `None` when a condition reads a parameter
    /// and the call's values are not known.
    fn filter_under(&self, arguments: Option<&[&Expr]>) -> Option<Cow<'_, [Expr]>> {
        if !self.filter.iter().any(reads_parameter) {
            return Some(Cow::Borrowed(&self.filter));
        }
        let arguments = arguments?;
        self.filter
            .iter()
            .map(|condition| bound_to(condition, arguments))
            .collect::<Option<Vec<_>>>()
            .map(Cow::Owned)
    }
}

/// A row of a stored table that a function returns columns of.
struct Drawn<'a, DB: DatabaseLike> {
    table: &'a DB::Table,
    /// The columns returned, in the order the function returns them.
    columns: Vec<&'a DB::Column>,
    /// Conditions the row meets, over the stored names of the columns of
    /// `table`, each evaluating alike for every role.
    conditions: Vec<Expr>,
    /// Further such conditions reading the function's input parameters as
    /// `$n`, which the row meets for the values a call passes.
    bound: Vec<Expr>,
    /// The columns in the set of the function, a `SECURITY DEFINER` one,
    /// that returns them, as [`in_set`] tests them against `f($1, …)`. The
    /// row meets it once drawn, though the function need not return the
    /// columns of a row only for meeting it.
    member: Option<Expr>,
}

impl<DB: DatabaseLike> Drawn<'_, DB> {
    /// The stored names of the columns returned.
    fn column_names(&self) -> Vec<&str> {
        self.columns
            .iter()
            .copied()
            .map(ColumnLike::column_name)
            .collect()
    }

    /// The conditions the row meets for a call passing `arguments` for the
    /// input parameters in order, or `None` when one reads a parameter and
    /// the call's values are not known.
    fn under(&self, arguments: Option<&[&Expr]>) -> Option<Cow<'_, [Expr]>> {
        if self.bound.is_empty() {
            return Some(Cow::Borrowed(&self.conditions));
        }
        let arguments = arguments?;
        let mut conditions = Vec::with_capacity(self.conditions.len() + self.bound.len());
        conditions.extend_from_slice(&self.conditions);
        for condition in &self.bound {
            conditions.push(bound_to(condition, arguments)?);
        }
        Some(Cow::Owned(conditions))
    }

    /// What the row is known to meet once drawn by a call passing
    /// `arguments`, [`Self::under`] those, or the conditions reading no
    /// parameter, and the membership.
    fn known(&self, arguments: Option<&[&Expr]>) -> Cow<'_, [Expr]> {
        let mut known = self
            .under(arguments)
            .unwrap_or(Cow::Borrowed(&self.conditions));
        let member = self.member.as_ref().and_then(|member| match arguments {
            Some(arguments) => bound_to(member, arguments),
            None => (!reads_parameter(member)).then(|| member.clone()),
        });
        if let Some(member) = member {
            known.to_mut().push(member);
        }
        known
    }
}

/// The leaf `SELECT`s of a function body not read yet, and the rows read.
struct Drawing<'a, DB: DatabaseLike> {
    /// Each leaf not read yet. Every row of a leaf reaches the result.
    leaves: Vec<*const Select>,
    arms: Arms<'a, DB>,
    /// `f($1, …)` calling the function, a `SECURITY DEFINER` one, with its
    /// own arguments. A policy calling it with the same arguments gets the
    /// same set, which holds the columns of each row drawn.
    member: Option<Function>,
    /// The function drawn.
    function: &'a DB::Function,
}

impl<'a, DB: DatabaseLike> Drawing<'a, DB> {
    /// Adds the row of `table` whose `columns` the function returns, meeting
    /// `conditions`, with its membership in the function's own set.
    fn push(
        &mut self,
        table: &'a DB::Table,
        columns: Vec<&'a DB::Column>,
        conditions: Vec<Expr>,
        exhaustive: bool,
    ) {
        let (bound, conditions) = conditions.into_iter().partition(reads_parameter);
        let member = self.member.as_ref().map(|member| {
            let names: Vec<&str> = columns
                .iter()
                .copied()
                .map(ColumnLike::column_name)
                .collect();
            in_set(&names, member)
        });
        self.arms.arms.push(Arm {
            drawn: Rc::new(Drawn {
                table,
                columns,
                conditions,
                bound,
                member,
            }),
            exhaustive,
        });
    }
}

/// The proof of one function body, whose filters name its input parameters
/// as `$n`.
struct Body<'c, 'a, DB: DatabaseLike> {
    confinement: &'c Confinement<'a, DB>,
    /// The values each input parameter may hold, in the order `$n` counts
    /// them.
    parameters: Vec<Option<ParameterValues>>,
    function: &'a DB::Function,
}

impl<DB: DatabaseLike> Body<'_, '_, DB> {
    /// Whether `filter`, stating conditions of the columns of `table` by
    /// their stored names, admits only rows every caller's policies for
    /// `statement` admit, every caller holding what `privilege` needs.
    /// The written row is the row the filter tests with each column of
    /// `assigned` set to its value, over the stored names too.
    fn admits_every_caller(
        &self,
        table: &DB::Table,
        filter: &Expr,
        statement: RowStatement,
        assigned: &[(String, Expr)],
        privilege: Privilege<'_>,
    ) -> Result<bool, LookupError> {
        self.gates_admit(table, filter, statement, assigned, &[], privilege)
    }

    /// Whether every caller's policies admit inserting into `table` the row
    /// `row` writes, each column by its stored name, its values stating
    /// columns of the row `filter` tests as [`Self::admits_every_caller`]
    /// reads them, and the columns of `opaque` holding values the rule does
    /// not follow. Every caller has to hold `INSERT` on each column `named`
    /// holds, and to be allowed to select one that `returning` reads back.
    fn admits_inserted(
        &self,
        table: &DB::Table,
        filter: &Expr,
        named: &[String],
        returning: bool,
        row: &[(String, Expr)],
        opaque: &[String],
    ) -> Result<bool, LookupError> {
        self.gates_admit(
            table,
            filter,
            RowStatement::Insert { returning },
            row,
            opaque,
            Privilege::Insert { named, returning },
        )
    }

    /// Whether the gates of every caller's policies for `statement` on
    /// `table` admit the rows `filter` admits, a condition on the written
    /// row tested with each column of `assigned` set to its value and none
    /// naming a column of `opaque`, each caller holding what `privilege`
    /// needs on `table`. A conjunct comparing a written value
    /// with itself holds as [`left_to_prove`] reads it, the value not `NULL`
    /// where its column is `NOT NULL`. A `SELECT` also passes the permissive
    /// policies with a row the deployment declares readable. Each caller
    /// reads `filter` and `assigned` as [`Confinement::readings`] gives
    /// them, and a reading admitting no row, or setting `NULL` in a column
    /// refusing it, needs nothing of it.
    fn gates_admit(
        &self,
        table: &DB::Table,
        filter: &Expr,
        statement: RowStatement,
        assigned: &[(String, Expr)],
        opaque: &[String],
        privilege: Privilege<'_>,
    ) -> Result<bool, LookupError> {
        let database = self.confinement.database;
        let mut refused = Vec::with_capacity(assigned.len());
        for (name, _) in assigned {
            let Some(column) = column_named(database, table, name)? else {
                return Ok(false);
            };
            refused.push(!may_hold_null(self.confinement.truths, column)?);
        }
        let existing_row = RowOf {
            body: self,
            table,
            stored: true,
        };
        let written_row = RowOf {
            stored: false,
            ..existing_row
        };
        let readable: Vec<&Expr> = if matches!(statement, RowStatement::Select) {
            self.confinement
                .deployment
                .readable_rows(
                    &schema_of(database, table.stored_table_schema()),
                    &table.stored_table_name(),
                )
                .collect()
        } else {
            Vec::new()
        };
        for caller in &self.confinement.callers {
            let mut open = Vec::new();
            for reading in self.confinement.readings(*caller, table, filter, assigned) {
                let writes_no_row =
                    reading.read
                        && (is_contradiction(self.confinement.truths, table, &reading.filter)?
                            || reading.assigned.iter().zip(&refused).any(
                                |((_, value), refused)| {
                                    *refused && matches!(literal(value), Some(Value::Null))
                                },
                            ));
                if !writes_no_row {
                    open.push(reading);
                }
            }
            if open.is_empty() {
                continue;
            }
            if !self.confinement.holds(table, privilege, *caller)? {
                return Ok(false);
            }
            let security = match table.row_security(statement, acting(*caller), database) {
                Ok(security) => security,
                Err(RowSecurityError::Lookup(error)) => return Err(error),
                Err(_) => return Ok(false),
            };
            for reading in open {
                let filter = reading.filter.as_ref();
                let assigned = reading.assigned.as_ref();
                let written: Vec<(&Expr, bool)> = assigned
                    .iter()
                    .zip(&refused)
                    .map(|((_, value), refused)| (value, *refused))
                    .collect();
                let admitted = match security.gates() {
                    Some(gates) if !evaluates_every_term(database, *caller, gates)? => false,
                    Some(gates) => {
                        let (existing, rewritten): (Vec<_>, Vec<_>) = gates
                            .iter()
                            .partition(|gate| gate.row() == RowVersion::Existing);
                        let tautology = |condition: &Expr| self.is_tautology(table, condition);
                        admits(existing, &existing_row, &readable, tautology, |condition| {
                            clause_implies(&existing_row, filter, condition, &[])
                        })?
                        .is_none()
                            && admits(rewritten, &written_row, &[], tautology, |condition| {
                                if names_any(condition.original, opaque) {
                                    return Ok(false);
                                }
                                match new_row(condition.original, assigned) {
                                    Some(new) => match left_to_prove(&new, &written) {
                                        Some(left) => clause_implies(
                                            &written_row,
                                            filter,
                                            &Condition::new(&written_row, &left),
                                            &[],
                                        ),
                                        None => Ok(true),
                                    },
                                    None => Ok(false),
                                }
                            })?
                            .is_none()
                    }
                    None => security.exemption().is_some(),
                };
                if !admitted {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Whether `condition`, a term of a policy of `table`, admits every row
    /// of it, as [`is_tautology`] reads it.
    fn is_tautology(&self, table: &DB::Table, condition: &Expr) -> Result<bool, LookupError> {
        let key = (ptr::from_ref(table), condition.clone());
        if let Some(&tautology) = self.confinement.tautologies.borrow().get(&key) {
            return Ok(tautology);
        }
        let tautology = is_tautology(self.confinement.truths, table, condition)?;
        self.confinement
            .tautologies
            .borrow_mut()
            .insert(key, tautology);
        Ok(tautology)
    }

    /// Whether every stored row of `table` meeting each of `hypotheses`
    /// meets `condition`, by what the table's validated checks and generated
    /// columns hold of its columns, all stated of the row's columns by their
    /// stored names and of the input parameters as `$n`. A test of a row
    /// against a set within one `condition` tests the same row against
    /// counts as a test against that set, outside any `NOT`. The row is read
    /// for each label of each enum column a test of a row against a subquery
    /// holds, and `NULL` where the column may hold it, the column written as
    /// that label in each such row, unless a hypothesis fixes it, so that a
    /// test reads alike wherever its row names that label. Only hypotheses
    /// naming a column `condition` reads, or one a generated column it reads
    /// is generated from, or none at all are read, each without a subquery
    /// reading the row, and no more than [`ENTAILED_CASES`] cases.
    fn entails(
        &self,
        table: &DB::Table,
        hypotheses: &[Expr],
        condition: &Expr,
    ) -> Result<bool, LookupError> {
        let database = self.confinement.database;
        let row = RowOf {
            body: self,
            table,
            stored: true,
        };
        let goal = condition.clone();
        let mut sets = Vec::new();
        tested_sets(&goal, &mut sets);
        let mut read = row_columns(&goal);
        loop {
            let before = read.len();
            for column in table.columns(database)? {
                if let Some(generation) = column.generation_expression()
                    && read.contains(&column.stored_column_name().into_owned())
                {
                    for name in row_columns(generation) {
                        if !read.contains(&name) {
                            read.push(name);
                        }
                    }
                }
            }
            if read.len() == before {
                break;
            }
        }
        let mut held: Vec<Expr> = Vec::new();
        for hypothesis in hypotheses {
            let Some(written) = stated(&row, hypothesis) else {
                continue;
            };
            let widened = widened(&row, written, &sets)?;
            for conjunct in conjuncts(&widened) {
                let named = row_columns(conjunct);
                if !reads_row_in_subquery(conjunct)
                    && (named.is_empty() || named.iter().any(|name| read.contains(name)))
                    && !held.contains(conjunct)
                {
                    held.push(conjunct.clone());
                }
            }
        }
        let key = (ptr::from_ref(table), goal, held);
        if let Some(&entailed) = self.confinement.entailed.borrow().get(&key) {
            return Ok(entailed);
        }
        let entailed = self.entailed_by_cases(table, &key.1, &key.2)?;
        self.confinement.entailed.borrow_mut().insert(key, entailed);
        Ok(entailed)
    }

    /// Whether every stored row of `table` meeting each of `held` meets
    /// `goal`, both stated as [`Self::entails`] states them, read for each
    /// label of each enum column a row they test against a subquery holds.
    fn entailed_by_cases(
        &self,
        table: &DB::Table,
        goal: &Expr,
        held: &[Expr],
    ) -> Result<bool, LookupError> {
        let database = self.confinement.database;
        let mut split: Vec<(String, Vec<Option<String>>)> = Vec::new();
        for name in iter::once(goal).chain(held).flat_map(tuple_columns) {
            if split.iter().any(|(seen, _)| *seen == name) {
                continue;
            }
            let Some((column, labels)) = column_named(database, table, &name)?
                .and_then(|column| Some((column, enum_labels(database, column)?)))
            else {
                continue;
            };
            let fixed = held.iter().flat_map(fixed_by).find_map(|(fixed, values)| {
                match values.as_slice() {
                    [value] if fixed == name => kept_literal(value, true).map(str::to_owned),
                    _ => None,
                }
            });
            let values = if let Some(label) = fixed {
                vec![Some(label)]
            } else {
                let mut values: Vec<Option<String>> = labels.into_iter().map(Some).collect();
                if self.confinement.may_hold_null(column)? {
                    values.push(None);
                }
                values
            };
            split.push((name, values));
        }
        if split
            .iter()
            .try_fold(1_usize, |cases, (_, values)| {
                cases.checked_mul(values.len())
            })
            .is_none_or(|cases| cases > ENTAILED_CASES)
        {
            return Ok(false);
        }
        let checks = guaranteed_checks(database, table)?;
        let mut base = assumed(&checks, None);
        if let Some(requests) = self.confinement.deployment.requests() {
            base.push(Assumption::Deployment(requests));
        }
        let mut choice = vec![0; split.len()];
        loop {
            let fixed: Vec<(&str, &str)> = split
                .iter()
                .zip(&choice)
                .filter_map(|((name, values), &chosen)| {
                    values[chosen]
                        .as_deref()
                        .map(|label| (name.as_str(), label))
                })
                .collect();
            let goal = labelled_rows(goal, &fixed);
            let mut case: Vec<Expr> = held
                .iter()
                .map(|conjunct| labelled_rows(conjunct, &fixed))
                .collect();
            case.extend(split.iter().zip(&choice).map(|((name, values), &chosen)| {
                match &values[chosen] {
                    Some(label) => labelled(name, label.clone()),
                    None => Expr::IsNull {
                        expr: Box::new(Expr::Identifier(Ident::with_quote('"', name))),
                        syntax: IsNullSyntax::IsNull,
                    },
                }
            }));
            if !self.entailed_by_tests(table, &goal, &case, &base)? {
                return Ok(false);
            }
            let mut position = 0;
            loop {
                let Some(chosen) = choice.get_mut(position) else {
                    return Ok(true);
                };
                *chosen += 1;
                if *chosen < split[position].1.len() {
                    break;
                }
                *chosen = 0;
                position += 1;
            }
        }
    }

    /// Whether every stored row of `table` meeting each of `case` meets
    /// `goal`, read under `base` for each value each test they make that
    /// [`opaque_tests`] finds may take, a test written alike taking the same
    /// value wherever it is made. The tests take their values one at a time,
    /// the goal's first, and values that settle the goal or break a
    /// condition of `case` are read no further. A goal that may raise meets
    /// nothing, nor does a goal beside a test that takes no value, nor one
    /// the values leave unsettled more than [`ENTAILED_CASES`] times.
    fn entailed_by_tests(
        &self,
        table: &DB::Table,
        goal: &Expr,
        case: &[Expr],
        base: &[Assumption<'_, DB>],
    ) -> Result<bool, LookupError> {
        let mut tests = Vec::new();
        opaque_tests(goal, &mut tests);
        let in_goal = tests.len();
        for condition in case {
            opaque_tests(condition, &mut tests);
        }
        let mut values: Vec<Vec<Option<bool>>> = Vec::with_capacity(tests.len());
        for (index, test) in tests.iter().enumerate() {
            let truth = self.test_truth(table, test, base)?;
            let outcomes = truth.outcomes;
            let taken: Vec<Option<bool>> = [
                (outcomes.truth, Some(true)),
                (outcomes.falsity, Some(false)),
                (outcomes.null, None),
            ]
            .into_iter()
            .filter_map(|(may, value)| may.then_some(value))
            .collect();
            if (index < in_goal && truth.raising != Raising::Never) || taken.is_empty() {
                return Ok(false);
            }
            values.push(taken);
        }
        let unknown: Vec<(&Expr, Option<bool>)> = tests.iter().map(|test| (test, None)).collect();
        if self
            .confinement
            .truths
            .truth_under(
                table,
                &settled(goal, &unknown),
                IdentifierCase::AsWritten,
                base,
            )?
            .raising
            != Raising::Never
        {
            return Ok(false);
        }
        let mut choice: Vec<usize> = Vec::with_capacity(tests.len());
        let mut unsettled = 0;
        loop {
            let taken: Vec<(&Expr, Option<bool>)> = tests
                .iter()
                .zip(&values)
                .zip(&choice)
                .map(|((test, taken), &chosen)| (test, taken[chosen]))
                .collect();
            let mut held = Vec::new();
            let mut vacuous = false;
            for condition in case {
                let condition = settled(condition, &taken);
                match truth_value(&condition) {
                    Some(Some(true)) => {}
                    Some(_) => {
                        vacuous = true;
                        break;
                    }
                    None => held.push(condition),
                }
            }
            let remaining = settled(goal, &taken);
            let read = vacuous || truth_value(&remaining) == Some(Some(true));
            if !read && choice.len() < tests.len() {
                choice.push(0);
                continue;
            }
            if !read {
                unsettled += 1;
                let mut assumptions = base.to_vec();
                assumptions.extend(held.iter().map(|expression| Assumption::Expression {
                    expression,
                    outcomes: Outcomes::TRUE,
                }));
                let truth = self.confinement.truths.truth_under(
                    table,
                    &remaining,
                    IdentifierCase::AsWritten,
                    &assumptions,
                )?;
                if unsettled > ENTAILED_CASES
                    || truth.raising != Raising::Never
                    || truth.outcomes.falsity
                    || truth.outcomes.null
                {
                    return Ok(false);
                }
            }
            loop {
                let Some(position) = choice.len().checked_sub(1) else {
                    return Ok(true);
                };
                choice[position] += 1;
                if choice[position] < values[position].len() {
                    break;
                }
                choice.pop();
            }
        }
    }

    /// What `test` evaluates to on a stored row of `table` under `base`,
    /// once read.
    fn test_truth(
        &self,
        table: &DB::Table,
        test: &Expr,
        base: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        let key = (ptr::from_ref(table), test.clone());
        if let Some(&truth) = self.confinement.tests.borrow().get(&key) {
            return Ok(truth);
        }
        let truth =
            self.confinement
                .truths
                .truth_under(table, test, IdentifierCase::AsWritten, base)?;
        self.confinement.tests.borrow_mut().insert(key, truth);
        Ok(truth)
    }
}

/// A row of `table` a body's filter states conditions of, read against the
/// policies of `table`.
struct RowOf<'r, 'c, 'a, DB: DatabaseLike> {
    body: &'r Body<'c, 'a, DB>,
    table: &'r DB::Table,
    /// Whether the row is one `table` stores, which meets its checks and
    /// holds each generated column as generated, rather than one a write
    /// rewrites, whose generated columns the written values change.
    stored: bool,
}

/// A policy condition states the columns of its table by their stored names,
/// as a confined filter does once renamed.
impl<DB: DatabaseLike> Columns for RowOf<'_, '_, '_, DB> {
    type Tested = String;
    type Error = LookupError;

    fn is_set_within(&self, narrower: &Expr, wider: &Expr) -> Result<bool, LookupError> {
        let confinement = self.body.confinement;
        let key = (narrower.clone(), wider.clone());
        if let Some(&within) = confinement.within.borrow().get(&key) {
            return Ok(within);
        }
        let within = confinement
            .sets
            .is_set_within(confinement.deployment, narrower, wider)?;
        confinement.within.borrow_mut().insert(key, within);
        Ok(within)
    }

    fn tested(&self, column: &Expr) -> Option<String> {
        stored_name(column).map(Cow::into_owned)
    }

    fn tests(&self, column: &Expr, tested: &String) -> bool {
        stored_name(column).is_some_and(|name| name == *tested)
    }

    /// A policy names a relation as the schema's search path resolves it.
    fn relation(&self, name: &ObjectName) -> Option<StoredRelation> {
        stored_relation_named(self.body.confinement.database, name, None)
    }

    fn inlined(&self, call: &Function) -> Option<Expr> {
        helper_value(self.body.confinement, call)
    }

    fn parameter_values(&self, ordinal: usize) -> Option<&ParameterValues> {
        self.body.parameters.get(ordinal)?.as_ref()
    }

    /// Only a schema-qualified name is read, since an unqualified one may
    /// resolve to a built-in type ahead of the schema's on the search path.
    fn is_enum(&self, data_type: &DataType) -> bool {
        let DataType::Custom(name, modifiers) = data_type else {
            return false;
        };
        let ([schema, name], true) = (name.0.as_slice(), modifiers.is_empty()) else {
            return false;
        };
        schema
            .as_ident()
            .zip(name.as_ident())
            .is_some_and(|(schema, name)| {
                let target = TargetName::new(&name.value, name.quote_style.is_some())
                    .with_schema(&schema.value, schema.quote_style.is_some());
                user_type_named(self.body.confinement.database, &target)
                    .is_some_and(|user_type| user_type.enumeration().is_some())
            })
    }

    fn returns_null_on_null_argument(&self, call: &Function, index: usize) -> bool {
        let database = self.body.confinement.database;
        let Ok(reached) = database.functions_reached_by(call, IdentifierCase::Folded) else {
            return false;
        };
        let mut any = false;
        for function in reached {
            if !function.returns_null_on_null_argument(database, index) {
                return false;
            }
            any = true;
        }
        any
    }

    fn call_context(&self) -> Option<impl Context<Error = Infallible>> {
        Some(CallsOver {
            database: self.body.confinement.database,
            table: self.table,
            ranges: Vec::new(),
        })
    }

    /// A stored row meets the table's validated checks and holds each
    /// generated column as generated, beside what `beside` states of it, as
    /// [`Body::entails`] reads them. Only a condition naming a generated
    /// column, or testing a row holding an enum column against a subquery,
    /// is read, the ones the filter cannot state as written, and never a
    /// conjunction, whose conjuncts are asked one by one.
    fn constrained(
        &self,
        condition: &Expr,
        beside: impl FnOnce() -> Vec<Expr>,
    ) -> Result<bool, LookupError> {
        if !self.stored {
            return Ok(false);
        }
        let database = self.body.confinement.database;
        let mut generated = Vec::new();
        for column in self.table.columns(database)? {
            if column.generation_expression().is_some() {
                generated.push(column.stored_column_name());
            }
        }
        let mut labelled = false;
        for name in tuple_columns(condition) {
            labelled |= column_named(database, self.table, &name)?
                .is_some_and(|column| enum_labels(database, column).is_some());
        }
        if conjuncts(condition).len() > 1 || (!labelled && !names_any(condition, &generated)) {
            return Ok(false);
        }
        self.body.entails(self.table, &beside(), condition)
    }
}

/// The calls and columns a condition on a row of `table`, renamed by
/// [`stated`], names, resolved by the catalog.
struct CallsOver<'a, DB: DatabaseLike> {
    database: &'a DB,
    table: &'a DB::Table,
    /// The stored tables each `SELECT` around the read node ranges over,
    /// under their aliases, innermost last.
    ranges: Vec<Vec<(String, &'a DB::Table)>>,
}

impl<'a, DB: DatabaseLike> CallsOver<'a, DB> {
    /// The table `alias` ranges over, `0` naming the tested row's.
    fn range(&self, alias: &str) -> Option<&'a DB::Table> {
        if alias == "0" {
            return Some(self.table);
        }
        self.ranges
            .iter()
            .rev()
            .flatten()
            .find_map(|(range, table)| (range == alias).then_some(*table))
    }

    /// The type of `expression`, a bare column of `table` or a call over its
    /// columns.
    fn type_name(&self, expression: &Expr, table: &'a DB::Table) -> Option<TargetName<'static>> {
        let scope = ExpressionScope::Table(table);
        let context = ExpressionContext::for_expression(
            expression,
            &scope,
            self.database,
            IdentifierCase::AsWritten,
        )
        .ok()?;
        let OperandType::Known { type_name, .. } = context.type_of(expression).ok()? else {
            return None;
        };
        Some(type_name.into_owned())
    }

    /// The type of the column `reference` names. A bare name is a column of
    /// the tested row outside every subquery, and is written in none by
    /// [`stated`].
    fn column_type(&self, reference: &Expr) -> Option<TargetName<'static>> {
        match reference {
            Expr::Identifier(_) if self.ranges.is_empty() => self.type_name(reference, self.table),
            Expr::CompoundIdentifier(parts) if parts.len() == 2 => {
                let table = self.range(&parts[0].value)?;
                self.type_name(&Expr::Identifier(parts[1].clone()), table)
            }
            _ => None,
        }
    }

    /// `call` with each column a subquery around it reads written as a null of
    /// the column's type, which resolves in the scope of the tested table.
    fn unscoped<'e>(&self, call: &'e Expr) -> Cow<'e, Expr> {
        if self.ranges.is_empty() {
            return Cow::Borrowed(call);
        }
        let mut call = call.clone();
        let _ = walk_expressions_mut(&mut call, |node| {
            if let Some(name) = self.column_type(node) {
                let parts = name.schema().into_iter().chain([name.name()]);
                let parts =
                    parts.map(|part| ObjectNamePart::Identifier(Ident::with_quote('"', part)));
                *node = Expr::Cast {
                    kind: CastKind::DoubleColon,
                    expr: Box::new(Expr::Value(Value::Null.into())),
                    data_type: DataType::Custom(ObjectName(parts.collect()), Vec::new()),
                    format: None,
                };
            }
            ControlFlow::<Infallible>::Continue(())
        });
        Cow::Owned(call)
    }

    /// Whether every name `call` writes means alike on any search path, since
    /// a body may resolve it on another path than a policy.
    fn is_path_free(&self, call: &Expr) -> bool {
        walk_expressions(call, |expression| {
            if named_alike_anywhere(self.database, expression) {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })
        .is_continue()
    }

    /// The function `call` selects and the conversion of each argument, when
    /// [`Self::is_path_free`] accepts it.
    fn resolved(
        &self,
        call: &Expr,
    ) -> Option<CallCoercions<FunctionHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>> {
        if !self.is_path_free(call) {
            return None;
        }
        let call = self.unscoped(call);
        let call = call.as_ref();
        let scope = ExpressionScope::Table(self.table);
        let context = ExpressionContext::for_expression(
            call,
            &scope,
            self.database,
            IdentifierCase::AsWritten,
        )
        .ok()?;
        let application = context.call(call).ok()??;
        let CallResolution::Selected(selected) = application.resolution() else {
            return None;
        };
        let arguments = selected.arguments().iter().map(|argument| {
            let evidence = argument.evidence();
            (!evidence.conversion().is_empty()).then(|| Coercion {
                // An array type answers its `pg_type.typarray` name, which
                // no written type compares equal to.
                target: match evidence.conversion() {
                    [CoercionStep::LiteralInput { type_name }] => type_name.clone(),
                    _ => identity_of(evidence.target()),
                },
                steps: evidence.conversion().to_vec(),
            })
        });
        Some(CallCoercions {
            function: FunctionHandle::new(selected.function()),
            arguments: arguments.collect(),
            parameters: None,
        })
    }
}

impl<'a, DB: DatabaseLike> Context for CallsOver<'a, DB> {
    type Reference = Expr;
    type Type = CatalogType;
    type Operator = Infallible;
    type Function = FunctionHandle<'a, DB>;
    type Cast = CastHandle<'a, DB>;
    type OperatorFamily = Infallible;
    type Error = Infallible;

    fn data_type(&self, data_type: &DataType) -> Option<Type<CatalogType>> {
        builtin_type(data_type)
            .map(Type::Builtin)
            .or_else(|| catalog_type(data_type).map(Type::Catalog))
    }

    fn call_resolution(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<ResolvedCall<Self::Function, Self::Cast, CatalogType>>, Infallible> {
        Ok(self.resolved(expression).map(ResolvedCall::Function))
    }

    fn expression(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, Infallible> {
        Ok(
            if matches!(expression, Expr::Function(_)) && self.is_path_free(expression) {
                self.type_name(&self.unscoped(expression), self.table)
                    .map(|name| Evaluation::unknown(identity_of(&name)))
            } else {
                None
            },
        )
    }

    fn reference(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Resolved<Expr, CatalogType>>, Infallible> {
        Ok(self.column_type(expression).map(|name| Resolved {
            reference: expression.clone(),
            evaluation: Evaluation::unknown(identity_of(&name)),
        }))
    }

    fn enter_select(&mut self, select: &Select) -> Result<bool, Infallible> {
        let ranges = select
            .from
            .iter()
            .flat_map(|from| {
                iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            })
            .filter_map(|factor| match factor {
                TableFactor::Table {
                    name,
                    alias: Some(alias),
                    args: None,
                    ..
                } => {
                    let table = stored_table(self.database, name, None).ok()??;
                    Some((alias.name.value.clone(), table))
                }
                _ => None,
            })
            .collect();
        self.ranges.push(ranges);
        Ok(true)
    }

    fn leave_select(&mut self) {
        self.ranges.pop();
    }
}

/// The catalog type `data_type` names with its schema and no modifier, or the
/// array over one.
fn catalog_type(data_type: &DataType) -> Option<CatalogType> {
    if let DataType::Array(ArrayElemTypeDef::SquareBracket(element, _)) = data_type {
        return catalog_type(element).map(CatalogType::array);
    }
    if let DataType::Custom(ObjectName(parts), modifiers) = data_type
        && let ([schema, name], []) = (parts.as_slice(), modifiers.as_slice())
        && let (Some(schema), Some(name)) = (schema.as_ident(), name.as_ident())
    {
        return Some(CatalogType::new(
            &TargetName::new(&name.value, name.quote_style.is_some())
                .with_schema(&schema.value, schema.quote_style.is_some()),
        ));
    }
    None
}

/// The type `name` names, a built-in one under `pg_catalog`.
fn identity_of(name: &TargetName<'_>) -> Type<CatalogType> {
    name.schema()
        .is_none_or(|schema| schema == "pg_catalog")
        .then(|| BuiltinType::from_catalog_name(name.name()))
        .flatten()
        .map_or_else(|| Type::Catalog(CatalogType::new(name)), Type::Builtin)
}

/// Finds a term that may evaluate otherwise for the caller than for the
/// owner, breaking with `None`, or with the error resolving a call.
struct CallerBound<'r, 'a, DB: DatabaseLike> {
    confinement: &'r Confinement<'a, DB>,
    /// The search path the names of the walked body resolve on.
    path: Option<&'r [(Cow<'r, str>, bool)]>,
    /// The `WITH` items in reach of the walked term, whose bodies it does
    /// not hold.
    around: Option<&'r WithScopes>,
    /// The `WITH` items of the queries the walk stands in.
    items: WithScopes,
    /// The view whose owner PostgreSQL reads the relations of the walked
    /// query as, when the walk stands in the query of a view.
    view: Option<&'a DB::View>,
    /// Whether the walk came through a view, whose calls no other test
    /// reads.
    through_view: bool,
    /// The functions whose bodies and the tables whose policies the walk
    /// stands in.
    reading: Vec<*const ()>,
    /// The relations of subqueries the walked term holds true only for
    /// finding a row in, or of a guard's queries, whose reads of tables with
    /// row-level security every caller's policies admit, so a caller finds
    /// every row the owner does.
    positive: Vec<*const TableFactor>,
}

impl<'r, 'a, DB: DatabaseLike> CallerBound<'r, 'a, DB> {
    /// The walk over a term of a body whose names resolve on `path`, with the
    /// `WITH` items `around` in reach.
    fn new(
        confinement: &'r Confinement<'a, DB>,
        path: Option<&'r [(Cow<'r, str>, bool)]>,
        around: Option<&'r WithScopes>,
    ) -> Self {
        Self {
            confinement,
            path,
            around,
            items: WithScopes::default(),
            view: None,
            through_view: false,
            reading: Vec::new(),
            positive: Vec::new(),
        }
    }

    /// The walk over a query `view` reads, whose names resolve as the schema
    /// binds them.
    fn in_view(confinement: &'r Confinement<'a, DB>, view: &'a DB::View) -> Self {
        Self {
            view: Some(view),
            through_view: true,
            ..Self::new(confinement, None, None)
        }
    }

    /// Whether `node` evaluates alike for a caller and for the owner.
    fn reads_alike<N: walk::Walk + ?Sized>(&mut self, node: &N) -> Result<bool, LookupError> {
        match walk(node, self) {
            ControlFlow::Continue(()) => Ok(true),
            ControlFlow::Break(found) => found.map_or(Ok(false), Err),
        }
    }

    /// Whether `node`, read by `within` inside the function or table at
    /// `entered` or inside a view, evaluates alike. Coming back into what the
    /// walk stands in proves nothing.
    fn reads_alike_within<N: walk::Walk + ?Sized>(
        &mut self,
        mut within: CallerBound<'_, 'a, DB>,
        entered: Option<*const ()>,
        node: &N,
    ) -> Result<bool, LookupError> {
        if entered.is_some_and(|entered| self.reading.contains(&entered)) {
            return Ok(false);
        }
        within.reading = mem::take(&mut self.reading);
        within.reading.extend(entered);
        let alike = within.reads_alike(node);
        self.reading = within.reading;
        if entered.is_some() {
            self.reading.pop();
        }
        alike
    }

    /// Whether `view` yields the same rows to every caller and to the
    /// owner. Read from outside a view, every caller has to be allowed to
    /// select every column of it and it has to run with its owner's rights.
    /// PostgreSQL reads a `security_invoker` view inside another as if its
    /// query stood there, with the rights of the owner of the view around it.
    fn view_reads_alike(&mut self, view: &'a DB::View) -> Result<bool, LookupError> {
        if self.view.is_none()
            && (view.is_security_invoker()
                || !self.confinement.view_selectable_by_every_caller(view)?)
        {
            return Ok(false);
        }
        let read_as = self
            .view
            .filter(|_| view.is_security_invoker())
            .unwrap_or(view);
        let within = CallerBound::in_view(self.confinement, read_as);
        self.reads_alike_within(within, None, view.definition())
    }

    /// Whether the owner of `view` reads the same rows of `table` whoever
    /// reads the view. Row-level security filters them by the policies of
    /// that owner, whose terms still see the role running the query in
    /// `current_user`, so each has to read alike unless the owner is exempt.
    /// An owner the schema does not name is held to the policies of `PUBLIC`.
    fn owner_reads_alike(
        &mut self,
        view: &'a DB::View,
        table: &'a DB::Table,
    ) -> Result<bool, LookupError> {
        let database = self.confinement.database;
        let role = view.owner(database)?.and_then(|owner| database.role(owner));
        let security = match table.row_security(RowStatement::Select, acting(role), database) {
            Ok(security) => security,
            Err(RowSecurityError::Lookup(error)) => return Err(error),
            Err(_) => return Ok(false),
        };
        let Some(gates) = security.gates() else {
            return Ok(security.exemption().is_some());
        };
        let entered = ptr::from_ref(table).cast();
        for term in gates
            .iter()
            .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
        {
            let within = CallerBound::in_view(self.confinement, view);
            if !self.reads_alike_within(within, Some(entered), term.expression().expression())? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `call` may reach a function of the schema that runs as its
    /// caller and may return otherwise for the caller than for the owner, or
    /// a `VOLATILE` built-in such as `random()`, which a policy repeating the
    /// term evaluates anew. PostgreSQL checks `EXECUTE` on the functions a
    /// view calls against the role running the query, so one a caller may
    /// not execute fails for that caller alone.
    fn evaluates_otherwise<'c>(
        &mut self,
        call: impl Into<WrittenCall<'c>>,
    ) -> Result<bool, LookupError> {
        let database = self.confinement.database;
        for function in database.functions_reached_by(call, IdentifierCase::Folded)? {
            let otherwise = if is_builtin(database, function) {
                function.volatility() == FunctionBehavior::Volatile
            } else {
                self.through_view && !self.confinement.executable_by_every_caller(function)?
                    || function.security_mode() != FunctionSecurity::Definer
                        && !self.invoked_alike(function)?
            };
            if otherwise {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `function`, running as its caller, returns alike for the
    /// caller and the owner. It has to be one `LANGUAGE sql` query that is
    /// not `VOLATILE` and sets no parameter but `search_path`, whose body
    /// reads alike in turn. A body without its own `search_path` resolves
    /// its names on the caller's, so each has to mean alike on any path, as
    /// [`names_alike_anywhere`] takes them. A policy calling it admits a
    /// row only to a caller who may execute it, as [`evaluates_every_term`]
    /// requires.
    fn invoked_alike(&mut self, function: &'a DB::Function) -> Result<bool, LookupError> {
        let confinement = self.confinement;
        let database = confinement.database;
        if function.volatility() == FunctionBehavior::Volatile || !sets_only_search_path(function) {
            return Ok(false);
        }
        let Some(query) = sql_query_body(database, function)? else {
            return Ok(false);
        };
        let path = function.search_path(database)?;
        if path.is_none() && !names_alike_anywhere(database, &query) {
            return Ok(false);
        }
        let within = CallerBound {
            through_view: self.through_view,
            ..CallerBound::new(confinement, path.as_deref(), None)
        };
        let entered = ptr::from_ref(function).cast();
        self.reads_alike_within(within, Some(entered), query.as_ref())
    }

    /// Whether the relation `factor` reads under `name` may hold other rows
    /// for the caller than for the owner. A `WITH` item of the walked queries
    /// reads what its walked body reads. A view reads alike as
    /// [`Self::view_reads_alike`] tells and a stored table a view reads as
    /// [`Self::owner_reads_alike`] does. Any other stored table reads alike
    /// when every caller may select every column of it, one with row-level
    /// security only as a relation of `positive`, and nothing else does.
    fn reads_otherwise(
        &mut self,
        factor: &TableFactor,
        name: &ObjectName,
    ) -> Result<bool, LookupError> {
        if self.items.binding(name).is_some() {
            return Ok(false);
        }
        if self
            .around
            .is_some_and(|around| around.binding(name).is_some())
        {
            return Ok(true);
        }
        let database = self.confinement.database;
        Ok(match stored_relation(database, name, self.path)? {
            Some(Relation::Table(table)) => match self.view {
                Some(view) => !self.owner_reads_alike(view, table)?,
                None => {
                    table.has_row_level_security(database)?
                        && !self.positive.contains(&ptr::from_ref(factor))
                        || !self.confinement.selectable_by_every_caller(table)?
                }
            },
            Some(Relation::View(view)) => !self.view_reads_alike(view)?,
            _ => true,
        })
    }

    /// The walk's step for whether a term runs as its caller.
    fn verdict(outcome: Result<bool, LookupError>) -> ControlFlow<Option<LookupError>> {
        match outcome {
            Ok(false) => ControlFlow::Continue(()),
            Ok(true) => ControlFlow::Break(None),
            Err(error) => ControlFlow::Break(Some(error)),
        }
    }
}

impl<DB: DatabaseLike> Visitor for CallerBound<'_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.items.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.items.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(call) = expression else {
            return ControlFlow::Continue(());
        };
        if is_role_read(expression) || reads_session_state(call) {
            return ControlFlow::Break(None);
        }
        Self::verdict(self.evaluates_otherwise(call))
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table {
            name, args: None, ..
        } = factor
        {
            return Self::verdict(self.reads_otherwise(factor, name));
        }
        WrittenCall::relation(factor).map_or(ControlFlow::Continue(()), |call| {
            Self::verdict(self.evaluates_otherwise(call))
        })
    }
}

/// Whether `call` asks what privileges or roles the current role holds, such
/// as `has_table_privilege` or `pg_has_role`, or reads the search path, as
/// `current_schema`, `to_regclass` or `current_setting('search_path')` do,
/// which the function's own `SET search_path` changes.
fn reads_session_state(call: &Function) -> bool {
    call.name
        .0
        .last()
        .and_then(|part| part.as_ident())
        .is_some_and(|name| {
            let name = name.value.to_lowercase();
            (name.starts_with("has_") && name.ends_with("_privilege"))
                || name.starts_with("to_reg")
                || (name.starts_with("pg_") && name.ends_with("_is_visible"))
                || matches!(
                    name.as_str(),
                    "pg_has_role" | "row_security_active" | "current_schema" | "current_schemas"
                )
                || (matches!(name.as_str(), "current_setting" | "set_config")
                    && !names_other_setting_than_search_path(call))
        })
}

/// Whether the first argument of `call` is a literal naming a setting other
/// than `search_path`.
fn names_other_setting_than_search_path(call: &Function) -> bool {
    matches!(
        &call.args,
        FunctionArguments::List(list) if matches!(
            list.args.first(),
            Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(value))))
                if matches!(&value.value, Value::SingleQuotedString(setting)
                    if !setting.eq_ignore_ascii_case("search_path"))
        )
    )
}

/// Pushes onto `found` the relations of each subquery `condition` holds true
/// only for finding a row in, reached through `AND` and `OR`. That is an
/// `EXISTS` or `IN` over a query inner-joining its relations and yielding
/// one row of columns or constants for each row passing its `WHERE`, which
/// an `IN` does not limit and an `EXISTS` limits to no fewer than one, and
/// in turn each such subquery of that `WHERE`. Finding more rows in them
/// never turns `condition` false.
fn positive_relations(condition: &Expr, found: &mut Vec<*const TableFactor>) {
    let subquery = match unnest(condition) {
        Expr::Exists {
            subquery,
            negated: false,
        } if keeps_existence(subquery) => subquery,
        Expr::In {
            target: InTarget::Subquery(subquery),
            negated: false,
            ..
        } if subquery.limit_clause.is_none() => subquery,
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And | BinaryOperator::Or,
            right,
        } => {
            positive_relations(left, found);
            positive_relations(right, found);
            return;
        }
        _ => return,
    };
    let Some(select) = witnessed(subquery) else {
        return;
    };
    let inner = select.from.iter().flat_map(|from| &from.joins).all(|join| {
        matches!(
            join.join_operator,
            JoinOperator::Join(_) | JoinOperator::Inner(_) | JoinOperator::CrossJoin(_)
        )
    });
    if !inner || subquery.fetch.is_some() || !subquery.pipe_operators.is_empty() {
        return;
    }
    found.extend(select.from.iter().flat_map(relations).map(ptr::from_ref));
    if let Some(selection) = &select.selection {
        positive_relations(selection, found);
    }
}

/// Pushes onto `found` every relation of the queries `expression` holds.
fn relations_within(expression: &Expr, found: &mut Vec<*const TableFactor>) {
    struct Relations<'f>(&'f mut Vec<*const TableFactor>);
    impl Visitor for Relations<'_> {
        type Break = Infallible;

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Infallible> {
            self.0.push(ptr::from_ref(factor));
            ControlFlow::Continue(())
        }
    }
    let ControlFlow::Continue(()) = walk(expression, &mut Relations(found));
}

/// What a relation of a `FROM` item holds under a column name.
enum Side<'c, DB: DatabaseLike> {
    /// Something other than a stored table or a source projecting a stored
    /// column under the name, whose columns are not read.
    Unknown,
    /// A stored table with no column of the name.
    Absent,
    /// The stored column the name reaches.
    Column(&'c DB::Column),
}

/// A relation reading a `WITH` item or a subquery whose body yields each
/// of its rows from a row passing the body's `WHERE`.
#[derive(Clone, Copy)]
struct Source<'s> {
    relation: &'s TableFactor,
    body: &'s Select,
    /// The names the alias of the relation gives its columns.
    aliased: &'s [TableAliasColumnDef],
    /// The names the `WITH` item gives its columns, which `aliased`
    /// overrides.
    renamed: &'s [TableAliasColumnDef],
    /// Whether the body's query holds a `WITH` of its own, whose items may
    /// stand where its names read stored tables.
    scoped: bool,
}

impl Source<'_> {
    /// The position of the first output column named `name`, normalized,
    /// unless the body projects a `*`, which may shift or hold it.
    /// PostgreSQL refuses a `USING` name a side holds twice.
    fn ordinal(&self, name: &str) -> Option<usize> {
        let mut found = None;
        for (ordinal, item) in self.body.projection.iter().enumerate() {
            let projected = match item {
                SelectItem::ExprWithAlias { alias, .. } => Some(alias),
                SelectItem::UnnamedExpr(Expr::Identifier(name)) => Some(name),
                SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts.last(),
                SelectItem::UnnamedExpr(_) => None,
                _ => return None,
            };
            let output = self
                .aliased
                .get(ordinal)
                .or_else(|| self.renamed.get(ordinal))
                .map(|column| &column.name)
                .or(projected);
            if found.is_none()
                && output.is_some_and(|output| {
                    normalize_identifier(&output.value, output.quote_style.is_some()) == name
                })
            {
                found = Some(ordinal);
            }
        }
        found
    }

    /// The definition and binding of the column the body projects as its
    /// output column named `name`, normalized.
    fn column<'c, 'q, 'a, DB: DatabaseLike>(
        &self,
        context: &'c ExpressionContext<'q, 'a, DB>,
        name: &str,
    ) -> Option<(ColumnDefinition<'c, 'q, 'a, DB>, ColumnBinding<'c>)> {
        let projected = projection_at(self.body, self.ordinal(name)?)?;
        context.reference(projected).ok().flatten()
    }
}

/// What a relation of a `FROM` item reads.
enum Read<'a, DB: DatabaseLike> {
    /// No table with row-level security.
    Open,
    /// The table with row-level security.
    Protected(&'a DB::Table),
    /// Something no filter confines, such as a view that may yield other
    /// rows for a caller than for the owner.
    Unconfined,
}

/// Walks a body for a read the filters around it leave unconfined.
struct Reads<'c, 'q, 'a, DB: DatabaseLike> {
    body: Body<'c, 'a, DB>,
    context: &'c ExpressionContext<'q, 'a, DB>,
    path: Option<&'c [(Cow<'c, str>, bool)]>,
    items: WithScopes,
    /// The `WITH` item each relation name of the statement reads, by the
    /// address of the name.
    item_bindings: HashMap<*const ObjectName, ItemBinding>,
    lineage: &'c Lineage,
    /// The relation the body writes and how, read as a `SELECT` of the rows
    /// it writes, which each caller has to be allowed to write alike.
    written: Option<(*const TableFactor, Write)>,
    /// The `INSERT` the body runs, read as the `SELECT`s of the rows it
    /// inserts, which each caller has to be allowed to insert alike.
    inserted: Option<Insertion<'a, DB>>,
    /// What [`Self::drawn_witness`] draws of a joined row from the sets its
    /// own conditions test, by its table and those conditions.
    witness_draws: RefCell<HashMap<WitnessRow<DB>, Vec<Expr>>>,
}

/// A joined row [`Reads::joined_in_sets`] draws: its table and its own
/// conditions.
type WitnessRow<DB> = (*const <DB as DatabaseLike>::Table, Vec<Expr>);

/// A foreign key and a column [`Confinement::binds`] reads it of.
type KeyColumn<DB> = (
    *const <DB as DatabaseLike>::ForeignKey,
    *const <DB as DatabaseLike>::Column,
);

/// The cases [`Reads::admits_case`] judges of one read, each naming its
/// conditions by their position in `conditions`.
#[derive(Default)]
struct Cases {
    /// Each distinct condition of a case.
    conditions: Vec<Rc<Expr>>,
    positions: HashMap<Rc<Expr>, usize>,
    /// What each case answered, by the sorted positions of its distinct
    /// conditions.
    judged: HashMap<Vec<usize>, Judged>,
}

impl Cases {
    /// The position of `condition`.
    fn position(&mut self, condition: Expr) -> usize {
        if let Some(&position) = self.positions.get(&condition) {
            return position;
        }
        let position = self.conditions.len();
        let condition = Rc::new(condition);
        self.conditions.push(Rc::clone(&condition));
        self.positions.insert(condition, position);
        position
    }

    /// The conditions of `case`, in its order.
    fn stated(&self, case: &[usize]) -> impl Iterator<Item = &Expr> {
        case.iter()
            .map(|&position| self.conditions[position].as_ref())
    }
}

/// What [`Reads::admits_case`] answered for a case.
enum Judged {
    Admitted,
    /// Refused with up to `splits` splits of the case in turn.
    Refused {
        splits: usize,
    },
}

/// A relation reading a `WITH` item [`Reads::item_members`] places rows by,
/// with the call of the set holding the item, its number of columns and the
/// columns of the read row bound to the item's column at each position.
type BoundItem<'f> = (
    *const TableFactor,
    &'f Function,
    usize,
    Vec<(usize, String)>,
);

/// How a body writes the rows of the relation it reads them from.
enum Write {
    /// A `DELETE`.
    Delete,
    /// An `UPDATE` writing each column of `columns`, by its stored name, as
    /// the expression the `SELECT` projects at the same position. The first
    /// `set` are those its `SET` names, the others those its triggers do.
    Update { columns: Vec<String>, set: usize },
}

/// What a caller needs on a table, besides passing its policies, to run a
/// statement on it directly.
#[derive(Clone, Copy)]
enum Privilege<'w> {
    /// Selecting every column.
    Select,
    /// Updating a column, which PostgreSQL requires of a caller locking
    /// rows, and selecting every column.
    Lock,
    /// The privileges the write needs, and selecting every column.
    Write(&'w Write),
    /// Inserting each column of `named`, and selecting every column where
    /// `returning` reads the row back.
    Insert {
        named: &'w [String],
        returning: bool,
    },
}

/// The columns a `BEFORE ROW` maintenance trigger assigns.
struct Maintenance {
    /// Each column it assigns, by its stored name, with what it assigns it,
    /// reading `NEW` as the row before the trigger runs.
    assignments: Vec<(String, Expr)>,
    /// The `WHEN` condition it fires under.
    condition: Option<Expr>,
}

impl<'c, 'q, 'a, DB: DatabaseLike> Reads<'c, 'q, 'a, DB> {
    /// Whether `query` and every query nested in it confine their reads,
    /// where `held` holds for every outer row the result of `query` reaches
    /// the function's result through, each pair of `tested` holds a value
    /// tested `IN` `query` equal to the column `query` projects for it, and
    /// `owners` are the queries around it whose `WITH` holds items in reach.
    fn confines_query(
        &mut self,
        query: &Query,
        held: &[&Expr],
        tested: &[(&Expr, &Expr)],
        owners: &[&Query],
    ) -> Result<bool, LookupError> {
        let mut owners = owners.to_vec();
        if query.with.is_some() {
            owners.push(query);
        }
        self.items.enter(query);
        let confined = match self.confines_nested(query, held, &owners) {
            Ok(true) => self.confines(&query.body, held, tested, &owners, &query.locks),
            other => other,
        };
        self.items.leave(query);
        confined
    }

    /// Whether each query nested directly in `query` confines its reads. One
    /// in a condition of a `WHERE` also holds the other conditions of that
    /// `WHERE`, since the outer row passes them whenever its outcome counts,
    /// and one an `IN` of a `WHERE` tests a value against the pairs
    /// [`Self::tested_pairs`] finds.
    fn confines_nested(
        &mut self,
        query: &Query,
        held: &[&Expr],
        owners: &[&Query],
    ) -> Result<bool, LookupError> {
        let mut beside = Vec::new();
        conditions_beside(&query.body, &mut beside);
        let mut tests = Vec::new();
        in_tests(&query.body, &mut tests);
        let outcome = nested_queries(query, 1, |nested| {
            let mut within = held.to_vec();
            if let Some((_, others)) = beside.iter().find(|(at, _)| ptr::eq(*at, nested)) {
                within.extend_from_slice(others);
            }
            let tested = match self.tested_pairs(&tests, nested) {
                Ok(tested) => tested,
                Err(error) => return ControlFlow::Break(Some(error)),
            };
            match self.confines_query(nested, &within, &tested, owners) {
                Ok(true) => ControlFlow::Continue(()),
                Ok(false) => ControlFlow::Break(None),
                Err(error) => ControlFlow::Break(Some(error)),
            }
        });
        match outcome {
            ControlFlow::Continue(()) => Ok(true),
            ControlFlow::Break(None) => Ok(false),
            ControlFlow::Break(Some(error)) => Err(error),
        }
    }

    /// Each value and the column `nested` projects for it that the `IN` of
    /// `tests` over `nested` compares, when `nested` is one `SELECT` limiting
    /// no row and the value is a column holding a value on every row of the
    /// `SELECT` testing it, as [`Self::holds_value`] reads it. For such a
    /// value only the rows of `nested` projecting a column equal to it can
    /// decide the test, whether it holds or is negated, once the column
    /// holds a value too, so the read of `nested` holds the two equal.
    fn tested_pairs<'t>(
        &self,
        tests: &[(&'t Select, &'t Expr)],
        nested: &Query,
    ) -> Result<Vec<(&'t Expr, &'t Expr)>, LookupError> {
        let Some((select, test, found)) = tests.iter().find_map(|&(select, test)| match test {
            Expr::In {
                target: InTarget::Subquery(set),
                ..
            } if ptr::eq(set.as_ref(), nested) && limits_nothing(set) => match set.body.as_ref() {
                SetExpr::Select(found) => Some((select, test, found.as_ref())),
                _ => None,
            },
            _ => None,
        }) else {
            return Ok(Vec::new());
        };
        let mut pairs = Vec::new();
        for (value, column) in carried_pairs(test, found) {
            if self.holds_value(&select.from, value)? {
                pairs.push((value, column));
            }
        }
        Ok(pairs)
    }

    /// Whether the column `reference` names holds a value on every row the
    /// `FROM` items `from` yield, as a column of a stored table among them
    /// that no row holds `NULL` in, as [`may_hold_null`] reads it, and that
    /// no outer join among them extends with nulls.
    fn holds_value(&self, from: &[TableWithJoins], reference: &Expr) -> Result<bool, LookupError> {
        let Some((ColumnDefinition::Base { column, .. }, binding)) =
            self.context.reference(reference).ok().flatten()
        else {
            return Ok(false);
        };
        let Some(entry) = binding.entry() else {
            return Ok(false);
        };
        let factor = entry.factor();
        let Some(joined) = from.iter().find(|joined| {
            factors(joined)
                .into_iter()
                .any(|found| ptr::eq(found, factor))
        }) else {
            return Ok(false);
        };
        Ok(self.stored(factor)?.is_some()
            && !null_extended(joined, factor, false)
            && !self.body.confinement.may_hold_null(column)?)
    }

    /// Whether every `SELECT` of `body`, outside nested queries, confines its
    /// reads and the locks `locks` takes on its rows, a body that writes or
    /// reads `TABLE` never, nor one locking the rows of a set operation, a
    /// parenthesized query or a `VALUES` list. The pairs of `tested` hold for
    /// a `SELECT` body.
    fn confines(
        &self,
        body: &SetExpr,
        held: &[&Expr],
        tested: &[(&Expr, &Expr)],
        owners: &[&Query],
        locks: &[LockClause],
    ) -> Result<bool, LookupError> {
        match body {
            SetExpr::Select(select) => self.confines_select(select, held, tested, owners, locks),
            _ if !locks.is_empty() => Ok(false),
            SetExpr::SetOperation { left, right, .. } => {
                Ok(self.confines(left, held, &[], owners, &[])?
                    && self.confines(right, held, &[], owners, &[])?)
            }
            SetExpr::Query(_) | SetExpr::Values(_) => Ok(true),
            _ => Ok(false),
        }
    }

    /// Whether each relation with row-level security a `SELECT` reads is
    /// confined by the filters that drop its rows, the conditions `held` of
    /// the outer rows, the values `tested` holds equal to its columns, and
    /// what the sets they test its columns against tell.
    /// A relation `locks` locks has to be a stored table, and one with
    /// row-level security has its rows admitted by each caller's gates for
    /// a locking `SELECT`, which every caller holds `UPDATE` on a column of,
    /// as PostgreSQL requires of a caller locking those rows directly.
    fn confines_select(
        &self,
        select: &Select,
        held: &[&Expr],
        tested: &[(&Expr, &Expr)],
        owners: &[&Query],
        locks: &[LockClause],
    ) -> Result<bool, LookupError> {
        let filters = self.filters(select, held, tested, owners)?;
        let inserted = self
            .inserted
            .as_ref()
            .filter(|insertion| insertion.rows.iter().any(|row| ptr::eq(*row, select)));
        if let Some(insertion) = inserted
            && let Some(admitted) = self.admits_inserted_alone(insertion, select)?
        {
            return Ok(admitted);
        }
        for from in &select.from {
            for (position, relation) in relations(from).enumerate() {
                let locked = locks.iter().any(|lock| locks_relation(lock, relation));
                if locked && !self.locks_table(relation)? {
                    return Ok(false);
                }
                let table = match self.read(relation)? {
                    Read::Open if inserted.is_none() => continue,
                    Read::Open | Read::Unconfined => return Ok(false),
                    Read::Protected(table) => table,
                };
                let Stated {
                    resolver,
                    equalities,
                    mut conditions,
                    caller_bound,
                    members,
                    ..
                } = self.stated(&filters, from, position)?;
                let membership: Vec<Expr> = self
                    .lineage
                    .membership(select, |column| {
                        match term(&resolver, column, relation, &equalities)? {
                            Term::Column(column) => Some(column),
                            Term::Parameter(_) => None,
                        }
                    })
                    .into_iter()
                    .chain(members)
                    .collect();
                let mut drawn = Vec::new();
                for condition in conditions.iter().chain(&membership) {
                    drawn.extend(self.drawn_condition(
                        table,
                        condition,
                        &conditions,
                        &mut Vec::new(),
                    )?);
                }
                for condition in &caller_bound {
                    drawn.extend(self.implied(table, condition, &conditions)?);
                }
                for condition in drawn {
                    split_conjuncts(condition, &mut conditions);
                }
                let admits = |mut conditions: Vec<Expr>| -> Result<bool, LookupError> {
                    let witnessed = self.witnessed_sets(
                        &filters,
                        owners,
                        table,
                        relation,
                        &equalities,
                        &conditions,
                    )?;
                    conditions.extend(witnessed);
                    conditions.extend(membership.iter().cloned());
                    let filter = conjunction(conditions);
                    let rename =
                        |reference: &Expr| term(&resolver, reference, relation, &equalities);
                    Ok(
                        self.admits_relation(select, table, relation, &filter, locked, rename)?
                            && match inserted {
                                Some(insertion) => {
                                    self.admits_inserted(insertion, select, &filter, rename)?
                                }
                                None => true,
                            },
                    )
                };
                let mut cases = Cases::default();
                let whole: Vec<usize> = conditions
                    .into_iter()
                    .map(|condition| cases.position(condition))
                    .collect();
                if !self.admits_case(table, &whole, &admits, CASE_SPLITS, &mut cases)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Whether `admits` holds of the rows of `table` meeting the conditions
    /// of `case`, or of the cases [`Self::admits_by_cases`] splits them into
    /// while `splits` allows it. A case several orders of the same splits
    /// reach is judged once.
    fn admits_case(
        &self,
        table: &'a DB::Table,
        case: &[usize],
        admits: &impl Fn(Vec<Expr>) -> Result<bool, LookupError>,
        splits: usize,
        cases: &mut Cases,
    ) -> Result<bool, LookupError> {
        let mut met = case.to_vec();
        met.sort_unstable();
        met.dedup();
        let admitted = match cases.judged.get(&met) {
            Some(Judged::Admitted) => return Ok(true),
            Some(Judged::Refused { splits: read }) if *read >= splits => return Ok(false),
            Some(Judged::Refused { .. }) => false,
            None => admits(cases.stated(case).cloned().collect())?,
        } || (splits > 0
            && self.admits_by_cases(table, case, admits, splits - 1, cases)?);
        let judged = if admitted {
            Judged::Admitted
        } else {
            Judged::Refused { splits }
        };
        cases.judged.insert(met, judged);
        Ok(admitted)
    }

    /// Whether [`Self::admits_case`] holds of every case of one split of the
    /// rows of `table` meeting the conditions of `case`, the cases together
    /// holding every such row, each split again as often as `splits` allows.
    /// One split takes the arms of an `OR` or list among the conditions,
    /// another the labels of a `NOT NULL` enum column an exhaustive arm of a
    /// policy helper over `table` fixes, so that a row meets the arm for its
    /// own label.
    fn admits_by_cases(
        &self,
        table: &'a DB::Table,
        case: &[usize],
        admits: &impl Fn(Vec<Expr>) -> Result<bool, LookupError>,
        splits: usize,
        cases: &mut Cases,
    ) -> Result<bool, LookupError> {
        let labels = self.label_columns(table, &cases.stated(case).collect::<Vec<_>>())?;
        for index in 0..case.len() {
            let Some(arms) = alternatives(&cases.conditions[case[index]]) else {
                continue;
            };
            let mut others = case.to_vec();
            others.remove(index);
            let arms = arms
                .iter()
                .map(|arm| conjuncts(arm).into_iter().cloned().collect());
            if self.admits_split(table, &others, arms, admits, splits, cases)? {
                return Ok(true);
            }
        }
        for (column, labels) in labels {
            let arms = labels
                .into_iter()
                .map(|label| vec![labelled(&column, label)]);
            if self.admits_split(table, case, arms, admits, splits, cases)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether [`Self::admits_case`] holds of the conditions of `others`
    /// beside those of each of `arms`.
    fn admits_split(
        &self,
        table: &'a DB::Table,
        others: &[usize],
        arms: impl Iterator<Item = Vec<Expr>>,
        admits: &impl Fn(Vec<Expr>) -> Result<bool, LookupError>,
        splits: usize,
        cases: &mut Cases,
    ) -> Result<bool, LookupError> {
        for arm in arms {
            let mut case = others.to_vec();
            case.extend(arm.into_iter().map(|condition| cases.position(condition)));
            if !self.admits_case(table, &case, admits, splits, cases)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Each `NOT NULL` column of `table`, of an enum type, that a condition
    /// of an exhaustive arm of a policy helper over `table` fixes and none of
    /// `conditions` does, with the labels of its type.
    fn label_columns(
        &self,
        table: &'a DB::Table,
        conditions: &[&Expr],
    ) -> Result<Vec<(String, Vec<String>)>, LookupError> {
        let database = self.body.confinement.database;
        let mut columns: Vec<(String, Vec<String>)> = Vec::new();
        for set in self.policy_sets(table)? {
            for arm in &set.arms.arms {
                if !arm.exhaustive || arm.drawn.table != table {
                    continue;
                }
                let fixed = arm.drawn.conditions.iter().chain(&arm.drawn.bound);
                for (name, _) in fixed.flat_map(fixed_by) {
                    if columns.iter().any(|(held, _)| *held == name)
                        || conditions
                            .iter()
                            .flat_map(|condition| fixed_by(condition))
                            .any(|(stated, _)| stated == name)
                    {
                        continue;
                    }
                    for column in table.columns(database)? {
                        if column.stored_column_name() != name
                            || self.body.confinement.may_hold_null(column)?
                        {
                            continue;
                        }
                        if let Some(labels) = enum_labels(database, column) {
                            columns.push((name.clone().into_owned(), labels));
                        }
                    }
                }
            }
        }
        Ok(columns)
    }

    /// Whether every caller may read, alike, the rows of `table`, read as
    /// `relation` of `select`, that `filter` admits, writing them as the body
    /// does, or locking them where `locked`, `rename` naming each column the
    /// `SELECT` projects as a column of the rows.
    fn admits_relation(
        &self,
        select: &Select,
        table: &DB::Table,
        relation: &TableFactor,
        filter: &Expr,
        locked: bool,
        rename: impl Fn(&Expr) -> Option<Term>,
    ) -> Result<bool, LookupError> {
        let body = &self.body;
        Ok(match &self.written {
            Some((written, write)) if ptr::eq(*written, relation) => match write {
                Write::Delete => body.admits_every_caller(
                    table,
                    filter,
                    RowStatement::Delete { reads: true },
                    &[],
                    Privilege::Write(write),
                )?,
                Write::Update { columns, .. } => match self.assigned(select, columns, rename)? {
                    Some(assigned) => body.admits_every_caller(
                        table,
                        filter,
                        RowStatement::Update { reads: true },
                        &assigned,
                        Privilege::Write(write),
                    )?,
                    None => false,
                },
            },
            _ if locked => body.admits_every_caller(
                table,
                filter,
                RowStatement::SelectLocking,
                &[],
                Privilege::Lock,
            )?,
            _ => body.admits_every_caller(
                table,
                filter,
                RowStatement::Select,
                &[],
                Privilege::Select,
            )?,
        })
    }

    /// Whether every caller may insert, alike, the rows `select` projects as
    /// `insertion` writes them, when `select` reads no relation, or `false`
    /// when it reads more than one. `None` when it reads one, whose filters
    /// the rows meet.
    fn admits_inserted_alone(
        &self,
        insertion: &Insertion<'a, DB>,
        select: &Select,
    ) -> Result<Option<bool>, LookupError> {
        match select.from.as_slice() {
            [] => {
                self.admits_inserted(insertion, select, &conjunction(Vec::new()), |reference| {
                    match self.context.reference(reference) {
                        Ok(Some((ColumnDefinition::Parameter { ordinal, .. }, _))) => {
                            Some(Term::Parameter(ordinal))
                        }
                        _ => None,
                    }
                })
                .map(Some)
            }
            [from] if from.joins.is_empty() => Ok(None),
            _ => Ok(Some(false)),
        }
    }

    /// Whether every caller may insert, alike, the rows `select` projects as
    /// `insertion` writes them. Those rows meet `filter`, stated over the
    /// stored names of the columns of the row they are drawn from, and
    /// `rename` resolves each column and parameter they read.
    fn admits_inserted(
        &self,
        insertion: &Insertion<'a, DB>,
        select: &Select,
        filter: &Expr,
        rename: impl Fn(&Expr) -> Option<Term>,
    ) -> Result<bool, LookupError> {
        let Some(mut row) = self.assigned(select, &insertion.columns, rename)? else {
            return Ok(false);
        };
        row.extend(insertion.defaults.iter().cloned());
        self.body.admits_inserted(
            insertion.table,
            filter,
            &insertion.columns[..insertion.named],
            insertion.returning,
            &row,
            &insertion.opaque,
        )
    }

    /// The value each column of `columns` a write writes takes, the
    /// expression `select` projects at its position, with each column and
    /// parameter it reads named as `rename` resolves it, or `None` when one
    /// may evaluate otherwise for a caller than for the owner or `rename`
    /// resolves none for a name it reads.
    fn assigned(
        &self,
        select: &Select,
        columns: &[String],
        rename: impl Fn(&Expr) -> Option<Term>,
    ) -> Result<Option<Vec<(String, Expr)>>, LookupError> {
        let mut assigned = Vec::with_capacity(columns.len());
        for (column, item) in columns.iter().zip(&select.projection) {
            let value = match item {
                SelectItem::UnnamedExpr(value) if self.reads_alike(value)? => value,
                _ => return Ok(None),
            };
            let Some(value) = renamed(
                value,
                &rename,
                |name| self.subquery_relation(name),
                |_| None,
                |call| helper_value(self.body.confinement, call),
            ) else {
                return Ok(None);
            };
            assigned.push((column.clone(), value));
        }
        Ok(Some(assigned))
    }

    /// The filters of `select`, with the conditions `held` of the outer rows,
    /// the pairs of `tested` whose column holds a value on every row of
    /// `select`, as [`Self::holds_value`] reads it, and the queries `owners`
    /// around it whose `WITH` holds items in reach.
    fn filters<'e>(
        &self,
        select: &'e Select,
        held: &'e [&'e Expr],
        tested: &[(&'e Expr, &'e Expr)],
        owners: &[&'e Query],
    ) -> Result<Filters<'e>, LookupError> {
        let mut kept = Vec::with_capacity(tested.len());
        for &(value, column) in tested {
            if self.holds_value(&select.from, column)? {
                kept.push((value, column));
            }
        }
        let filter: Vec<&Expr> = select.selection.iter().flat_map(conjuncts).collect();
        let mut sources = self.sources(select, owners);
        let found: Vec<&Select> = filter
            .iter()
            .filter_map(|condition| self.found_select(condition, owners, true))
            .collect();
        let nested: Vec<Source<'_>> = filter
            .iter()
            .filter_map(|condition| self.found_select(condition, owners, false))
            .flat_map(|found| self.sources(found, owners))
            .collect();
        let merges = self.merges(select, &sources)?;
        let once: Vec<Source<'_>> = nested
            .iter()
            .filter(|source| {
                sources
                    .iter()
                    .chain(&nested)
                    .filter(|other| ptr::eq(other.body, source.body))
                    .count()
                    == 1
            })
            .copied()
            .collect();
        sources.extend(once);
        let witnessed = found
            .into_iter()
            .chain(sources.iter().map(|source| source.body))
            .flat_map(|found| found.selection.iter().flat_map(conjuncts))
            .collect();
        let mut rejected = Vec::with_capacity(select.from.len());
        for from in &select.from {
            rejected.push(self.rejected(from, &filter)?);
        }
        Ok(Filters {
            held,
            tested: kept,
            filter,
            witnessed,
            sources,
            from: &select.from,
            rejected,
            merges,
            owners: owners.to_vec(),
        })
    }

    /// Each relation of the `FROM` items of `filters` and of the queries
    /// its `WHERE` finds a row of that reads every row of a stored table
    /// under its own column names, with that table.
    fn stored_relations<'f>(
        &self,
        filters: &Filters<'f>,
    ) -> Result<Vec<(&'f TableFactor, &'a DB::Table)>, LookupError> {
        let found = filters
            .filter
            .iter()
            .filter_map(|condition| self.found_select(condition, &filters.owners, false));
        let mut stored = Vec::new();
        for from in filters
            .from
            .iter()
            .chain(found.flat_map(|select| &select.from))
        {
            for factor in relations(from) {
                if let Some(table) = self.stored(factor)? {
                    stored.push((factor, table));
                }
            }
        }
        Ok(stored)
    }

    /// What the filters of the relation at `position` of `from` state of it.
    fn stated<'r>(
        &'r self,
        filters: &'r Filters<'_>,
        from: &'r TableWithJoins,
        position: usize,
    ) -> Result<Stated<'r, 'q, 'a, DB>, LookupError> {
        let relation = relation_at(from, position);
        let item = filters
            .from
            .iter()
            .position(|item| ptr::eq(item, from))
            .expect("the relation is of a `FROM` item of the filtered `SELECT`");
        let resolver = Resolver {
            context: self.context,
            merges: &filters.merges,
            from,
            rejected: &filters.rejected[item],
            sources: &filters.sources,
        };
        let dropping = filters.dropping(&resolver, position);
        let mut equalities = Equalities::of(
            &resolver,
            &dropping,
            &filters.tested,
            position,
            |condition| self.found_select(condition, &filters.owners, true),
        )?;
        equalities.follow_keys(
            self.body.confinement.truths,
            &self.stored_relations(filters)?,
        )?;
        let mut conditions = Vec::new();
        let mut caller_bound = Vec::new();
        let mut whole = true;
        for &(clause, conjunct) in &dropping {
            let stated = renamed(
                conjunct,
                |reference| term(&resolver, reference, relation, &equalities),
                |name| self.subquery_relation(name),
                |name| self.item_body(name, &filters.owners),
                |call| helper_value(self.body.confinement, call),
            );
            match stated {
                Some(stated) if self.reads_alike(conjunct)? || self.reads_alike(&stated)? => {
                    conditions.push(stated);
                }
                Some(stated) => {
                    caller_bound.push(stated);
                    whole &= !matches!(clause, Clause::Where);
                }
                None => whole &= !matches!(clause, Clause::Where),
            }
            for membership in self.joined_sets(&resolver, &equalities, relation, conjunct) {
                if self.reads_alike(&membership)? {
                    conditions.push(membership);
                } else {
                    caller_bound.push(membership);
                }
            }
        }
        if let Some(found) = self.joined_rows(filters, &resolver, &equalities, relation, &dropping)
        {
            if self.reads_alike(&found)? {
                conditions.push(found);
            } else {
                caller_bound.push(found);
            }
        }
        let members = self.item_members(&resolver, &equalities, relation, &dropping, filters);
        Ok(Stated {
            resolver,
            equalities,
            conditions,
            caller_bound,
            members,
            whole,
        })
    }

    /// Whether `expression`, a term of the walked body, evaluates alike for
    /// a caller and for the owner. Every query nested in the body has its
    /// reads confined by now, so a subquery the term holds true only for
    /// finding a row in finds, for the owner, only rows each caller finds.
    fn reads_alike(&self, expression: &Expr) -> Result<bool, LookupError> {
        let mut caller_bound =
            CallerBound::new(self.body.confinement, self.path, Some(&self.items));
        positive_relations(expression, &mut caller_bound.positive);
        caller_bound.reads_alike(expression)
    }

    /// `EXISTS`, written as [`renamed`] writes a subquery, over the stored
    /// tables besides `relation` holding a row on every row the `SELECT`
    /// yields, of its `FROM`, its sources and the queries its `WHERE` finds
    /// a row of, under the conjuncts and `IN` equalities that read them. A
    /// conjunct testing them `IN` a subquery that reads no column from
    /// outside itself holds there with the subquery as [`renamed`] writes it.
    fn joined_rows<'r>(
        &self,
        filters: &Filters<'_>,
        resolver: &Resolver<'r, '_, 'a, DB>,
        equalities: &Equalities<'r>,
        relation: &TableFactor,
        dropping: &[(Clause, &Expr)],
    ) -> Option<Expr> {
        let mut joined = Vec::new();
        let mut read = Vec::new();
        let found = filters
            .filter
            .iter()
            .filter_map(|condition| self.found_select(condition, &filters.owners, false));
        for select in iter::once(filters.from).chain(found.map(|select| select.from.as_slice())) {
            self.found_tables(select, &filters.sources, relation, &mut joined, &mut read);
        }
        let write =
            |expression| written_over_joined(resolver, equalities, relation, &joined, expression);
        let mut conditions: Vec<String> = dropping
            .iter()
            .filter(|(clause, _)| !matches!(clause, Clause::Held))
            .filter_map(|(_, conjunct)| {
                self.written_tested(filters, resolver, equalities, relation, &joined, conjunct)
            })
            .filter(|(_, reads_joined)| *reads_joined)
            .map(|(conjunct, _)| format!("({})", written(&conjunct)))
            .collect();
        for conjunct in &filters.filter {
            let Some(found) = self.found_select(conjunct, &filters.owners, true) else {
                continue;
            };
            for (tested, projected) in carried_pairs(conjunct, found) {
                if let Some((tested, tested_joined)) = write(tested)
                    && let Some((projected, projected_joined)) = write(projected)
                    && (tested_joined || projected_joined)
                {
                    conditions.push(format!("{tested} = {projected}"));
                }
            }
        }
        if conditions.is_empty() {
            return None;
        }
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(&format!(
                "EXISTS (SELECT 1 FROM {} WHERE {})",
                read.join(", "),
                conditions.join(" AND ")
            ))
            .and_then(|mut parser| parser.parse_expr())
            .ok()
            .and_then(|found| {
                renamed(
                    &found,
                    |reference| match reference {
                        Expr::CompoundIdentifier(parts) => parts
                            .last()
                            .map(|column| Term::Column(column.value.clone())),
                        _ => None,
                    },
                    |name| self.subquery_relation(name),
                    |_| None,
                    |call| helper_value(self.body.confinement, call),
                )
            })
    }

    /// `conjunct` as [`written_over_joined`] writes it, or, testing a value
    /// `IN` a subquery, with the value written so and the subquery as
    /// [`renamed`] writes it, reading no column from outside itself but the
    /// input parameters.
    fn written_tested(
        &self,
        filters: &Filters<'_>,
        resolver: &Resolver<'_, '_, 'a, DB>,
        equalities: &Equalities<'_>,
        relation: &TableFactor,
        joined: &[*const TableFactor],
        conjunct: &Expr,
    ) -> Option<(Expr, bool)> {
        let Expr::In {
            expr,
            target: InTarget::Subquery(set),
            negated,
            global,
        } = unnest(conjunct)
        else {
            return written_over_joined(resolver, equalities, relation, joined, conjunct);
        };
        let (tested, reads_joined) =
            written_over_joined(resolver, equalities, relation, joined, expr)?;
        let set = renamed(
            set.as_ref(),
            |reference| match term(resolver, reference, relation, equalities)? {
                Term::Parameter(ordinal) => Some(Term::Parameter(ordinal)),
                Term::Column(_) => None,
            },
            |name| self.subquery_relation(name),
            |name| self.item_body(name, &filters.owners),
            |call| helper_value(self.body.confinement, call),
        )?;
        Some((
            Expr::In {
                expr: Box::new(tested),
                target: InTarget::Subquery(Box::new(set)),
                negated: *negated,
                global: *global,
            },
            reads_joined,
        ))
    }

    /// Adds to `joined` each stored table but `relation` that holds a row on
    /// every row `from` yields, of `from` itself or of the body of one of
    /// `sources` that does, and to `read` the `FROM` item reading it under
    /// the alias `"1.i"` of its index `i` in `joined`.
    fn found_tables(
        &self,
        from: &[TableWithJoins],
        sources: &[Source<'_>],
        relation: &TableFactor,
        joined: &mut Vec<*const TableFactor>,
        read: &mut Vec<String>,
    ) {
        for item in from {
            for (position, factor) in relations(item).enumerate() {
                if !present(item, position) || ptr::eq(factor, relation) {
                    continue;
                }
                if let Some(source) = sources
                    .iter()
                    .find(|source| ptr::eq(source.relation, factor))
                {
                    if !source.scoped {
                        self.found_tables(&source.body.from, &[], relation, joined, read);
                    }
                } else if let TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                } = factor
                    && alias.as_ref().is_none_or(|alias| alias.columns.is_empty())
                    && let Some(stored) = self.subquery_relation(name)
                {
                    read.push(format!("{} AS \"1.{}\"", stored.name, joined.len()));
                    joined.push(ptr::from_ref(factor));
                }
            }
        }
    }

    /// `column IN (SELECT schema.f(…))` for each `column` of `relation` that
    /// `conjunct` holds equal, alone or as a field of a row value, to the
    /// only column a call `f(…)` in a `FROM` item returns, passing each
    /// argument as a literal or a parameter. A row an outer join fills with
    /// `NULL`s never holds it equal.
    fn joined_sets<'r>(
        &self,
        resolver: &Resolver<'r, '_, 'a, DB>,
        equalities: &Equalities<'r>,
        relation: &TableFactor,
        conjunct: &Expr,
    ) -> Vec<Expr> {
        let pairs = match unnest(conjunct) {
            Expr::In { expr, .. } => match semi_join(conjunct).and_then(carried_column) {
                Some((drawn, ..)) => vec![(expr.as_ref(), drawn)],
                None => return Vec::new(),
            },
            equality => equated(equality),
        };
        pairs
            .into_iter()
            .filter_map(|(left, right)| {
                [(left, right), (right, left)]
                    .into_iter()
                    .find_map(|(tested, drawn)| {
                        let Term::Column(column) = term(resolver, tested, relation, equalities)?
                        else {
                            return None;
                        };
                        let (
                            ColumnDefinition::FunctionResult {
                                function,
                                data_type: FunctionResultType::Scalar { .. },
                            },
                            binding,
                        ) = resolver.reference(unnest(drawn))?
                        else {
                            return None;
                        };
                        let arguments = self.passed(binding.entry()?.factor(), function)?;
                        Some(in_set(&[column], &call_of(function, arguments)))
                    })
            })
            .collect()
    }

    /// `(column, …) IN (SELECT * FROM f($1, …))`, as [`in_set`] writes it,
    /// for each relation reading a `WITH` item whose every row is a row of
    /// the function's own set, such as the walk's own item in its recursive
    /// step, when the conjuncts `dropping` hold each column of the item, with
    /// `=`, alone or as a field of a row value, equal to a column of
    /// `relation`, in the order of the item's columns. `IN` compares by `=`
    /// too, so the row of the item is a row of the set holding those values.
    fn item_members<'r>(
        &self,
        resolver: &Resolver<'r, '_, 'a, DB>,
        equalities: &Equalities<'r>,
        relation: &TableFactor,
        dropping: &[(Clause, &Expr)],
        filters: &Filters<'_>,
    ) -> Vec<Expr> {
        if self.lineage.items.is_empty() {
            return Vec::new();
        }
        let mut rows: Vec<BoundItem<'_>> = Vec::new();
        let pairs = dropping
            .iter()
            .flat_map(|(_, conjunct)| equated(conjunct))
            .flat_map(|(left, right)| [(left, right), (right, left)]);
        for (tested, item_column) in pairs {
            let Some(entry) = self
                .context
                .reference(unnest(item_column))
                .ok()
                .flatten()
                .filter(|(_, binding)| binding.merge().is_none())
                .and_then(|(_, binding)| binding.entry())
            else {
                continue;
            };
            let factor = entry.factor();
            let Some((call, width)) = self.held_item(factor, &filters.owners) else {
                continue;
            };
            let Some(Term::Column(column)) = term(resolver, tested, relation, equalities) else {
                continue;
            };
            match rows.iter_mut().find(|(read, ..)| ptr::eq(*read, factor)) {
                Some((.., bound)) => bound.push((entry.ordinal(), column)),
                None => rows.push((factor, call, width, vec![(entry.ordinal(), column)])),
            }
        }
        rows.into_iter()
            .filter_map(|(_, call, width, bound)| {
                let columns = (0..width)
                    .map(|ordinal| {
                        bound
                            .iter()
                            .find_map(|(at, column)| (*at == ordinal).then_some(column))
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(in_set(&columns, call))
            })
            .collect()
    }

    /// `f($1, …)`, with the number of columns of the item, when `factor`
    /// reads a `WITH` item among those of `owners` whose every row is a row
    /// of the set the call returns.
    fn held_item(&self, factor: &TableFactor, owners: &[&Query]) -> Option<(&Function, usize)> {
        let TableFactor::Table {
            name, args: None, ..
        } = factor
        else {
            return None;
        };
        let binding = self.item_bindings.get(&ptr::from_ref(name))?;
        let owner = owners
            .iter()
            .find(|owner| ptr::eq(**owner, binding.owner))?;
        let item = owner.with.as_ref()?.cte_tables.get(binding.item)?;
        let call = self.lineage.holding(&item.query)?;
        Some((call, output_names(&item.query)?.len()))
    }

    /// What `condition`, stated of the columns of `table` besides its
    /// `conditions`, implies of the row through the sets it tests columns
    /// against. A term reading alike implies itself, a test against a set
    /// the conditions [`Self::drawn_condition`] carries over, `AND` what
    /// either side implies and `OR` what each side does.
    fn implied(
        &self,
        table: &'a DB::Table,
        condition: &Expr,
        conditions: &[Expr],
    ) -> Result<Option<Expr>, LookupError> {
        if let Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } = unnest(condition)
        {
            let left = self.implied(table, left, conditions)?;
            let right = self.implied(table, right, conditions)?;
            return Ok(match (left, right) {
                (Some(left), Some(right)) => Some(Expr::BinaryOp {
                    left: Box::new(left),
                    op: op.clone(),
                    right: Box::new(right),
                }),
                (left, right) if *op == BinaryOperator::And => left.or(right),
                _ => None,
            });
        }
        if self.reads_alike(condition)? {
            return Ok(Some(condition.clone()));
        }
        self.drawn_condition(table, condition, conditions, &mut Vec::new())
    }

    /// The stored table `name` reads in a subquery of a filter, which no
    /// `WITH` item in reach shadows.
    fn subquery_relation(&self, name: &ObjectName) -> Option<StoredRelation> {
        if self.items.binding(name).is_some() {
            return None;
        }
        stored_relation_named(self.body.confinement.database, name, self.path)
    }

    /// The body of the `WITH` item the relation name `name`, a node of the
    /// walked statement, reads where it stands, outside the item's own body,
    /// among the items of `owners`.
    fn item_body<'o>(&self, name: &ObjectName, owners: &[&'o Query]) -> Option<&'o Query> {
        let binding = self
            .item_bindings
            .get(&ptr::from_ref(name))
            .filter(|binding| !binding.in_own_body)?;
        let owner = owners
            .iter()
            .find(|owner| ptr::eq(**owner, binding.owner))?;
        Some(owner.with.as_ref()?.cte_tables[binding.item].query.as_ref())
    }

    /// The `SELECT` that `condition`, an `EXISTS` or `IN` over a query, finds
    /// a row of that passes its `WHERE` whenever `condition` holds, reading a
    /// query that yields every row of a `WITH` item among those of `owners`
    /// as the item's body. `scoped` admits a query holding a `WITH` of its
    /// own, whose names may not resolve as they do around it.
    fn found_select<'e>(
        &self,
        condition: &'e Expr,
        owners: &[&'e Query],
        scoped: bool,
    ) -> Option<&'e Select> {
        let query = semi_joined(condition)?;
        let query = every_row_of(query)
            .and_then(|name| self.item_body(name, owners))
            .unwrap_or(query);
        if !scoped && query.with.is_some() {
            return None;
        }
        witnessed(query)
    }

    /// The stored table `relation` reads every row of under its own column
    /// names, which a `WITH` item, a call, `ONLY` and a sample never are.
    fn stored(&self, relation: &TableFactor) -> Result<Option<&'a DB::Table>, LookupError> {
        let TableFactor::Table {
            name,
            alias,
            args: None,
            sample: None,
            inheritance: None | Some(TableInheritance::IncludeDescendants),
            ..
        } = relation
        else {
            return Ok(None);
        };
        if self.items.binding(name).is_some()
            || alias
                .as_ref()
                .is_some_and(|alias| !alias.columns.is_empty())
        {
            return Ok(None);
        }
        stored_table(self.body.confinement.database, name, self.path)
    }

    /// What `condition`, stated of the columns of `table`, tells of its row
    /// when it tests a column, or a row of columns, against the set of a
    /// function, besides the `conditions` of the row: one of the rows the
    /// function may draw the values from that the keys do not keep apart
    /// from the row meets its conditions that carry over to the row, those
    /// reading a parameter stated of the argument the call passes when each
    /// is a literal or a parameter. A function running as the body's owner
    /// draws from the rows the body reads, so the row it draws from also
    /// stands in the sets of the policies of `table` that
    /// [`Self::found_in_sets`] finds. A test of the drawn row against the
    /// set of a further function tells in turn what that function draws,
    /// unless the function is among the `visited` ones being read.
    fn drawn_condition(
        &self,
        table: &'a DB::Table,
        condition: &Expr,
        conditions: &[Expr],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Option<Expr>, LookupError> {
        let database = self.body.confinement.database;
        let Some((tested, members)) = membership(condition) else {
            return Ok(None);
        };
        let Expr::Function(call) = members.as_ref() else {
            return Ok(None);
        };
        let mut columns = Vec::with_capacity(tested.len());
        for tested in tested {
            let Some(name) = stored_name(tested) else {
                return Ok(None);
            };
            let Some(column) = column_named(database, table, &name)? else {
                return Ok(None);
            };
            columns.push(column);
        }
        let Some(function) = called(database, call)? else {
            return Ok(None);
        };
        let address = ptr::from_ref(function);
        if visited.contains(&address) {
            return Ok(None);
        }
        visited.push(address);
        let drawn = self.drawn_alternatives(table, &columns, call, function, conditions, visited);
        visited.pop();
        drawn
    }

    /// [`Self::drawn_condition`] for `call`, a call of `function`, testing
    /// `columns` of `table`. The arms of the seed and the step of a walk of
    /// `function` give the alternatives [`Self::walked_alternatives`] gives,
    /// when `function` reads the rows the body reads, and plain alternatives
    /// as other arms do otherwise.
    fn drawn_alternatives(
        &self,
        table: &'a DB::Table,
        columns: &[&'a DB::Column],
        call: &Function,
        function: &'a DB::Function,
        conditions: &[Expr],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Option<Expr>, LookupError> {
        let confinement = self.body.confinement;
        let database = confinement.database;
        let arms = confinement.arms(function)?;
        if !arms.complete {
            return Ok(None);
        }
        let reads_as_body = function.security_mode() != FunctionSecurity::Definer
            || function.owner(database)? == self.body.function.owner(database)?;
        let sets = if reads_as_body {
            self.policy_sets(table)?
        } else {
            Vec::new()
        };
        let arguments = positional_arguments(call, function).filter(|arguments| {
            arguments.iter().all(|argument| {
                literal(argument).is_some() || parameter_ordinal(unwrapped(argument)).is_some()
            })
        });
        let mut tested_kinds = Vec::with_capacity(columns.len());
        for column in columns {
            tested_kinds.push(discriminators(confinement, table, column, conditions)?);
        }
        let mut alternatives = Vec::new();
        let mut walked = Vec::new();
        let tested = <&[&DB::Column; 1]>::try_from(columns)
            .ok()
            .filter(|_| reads_as_body)
            .map(|&[tested]| tested);
        let walks = arms.walks.iter().filter(|walk| {
            walk.seeds
                .iter()
                .all(|&seed| arms.arms[seed].drawn.columns.len() == 1)
        });
        for (tested, walk) in walks.filter_map(|walk| Some((tested?, walk))) {
            let mut seeded = Vec::with_capacity(walk.seeds.len());
            for &seed in &walk.seeds {
                let drawn = arms.arms[seed].drawn.as_ref();
                let met = self.drawn_met(drawn, arguments.as_deref(), &sets, visited)?;
                seeded.push((drawn, met));
            }
            if let Some(filter) = walk.filter_under(arguments.as_deref())
                && let Some(reached) =
                    self.walked_alternatives(table, tested, walk, &filter, &seeded, &sets, visited)?
            {
                alternatives.extend(reached);
                walked.extend(walk.seeds.iter().copied().chain([walk.step]));
            }
        }
        'arms: for (position, arm) in arms.arms.iter().enumerate() {
            if walked.contains(&position) {
                continue;
            }
            let drawn = arm.drawn.as_ref();
            if drawn.columns.len() != columns.len() {
                return Ok(None);
            }
            for (source, tested) in drawn.columns.iter().zip(&tested_kinds) {
                if apart(
                    tested,
                    &discriminators(confinement, drawn.table, source, &drawn.conditions)?,
                ) {
                    continue 'arms;
                }
            }
            let met = self.drawn_met(drawn, arguments.as_deref(), &sets, visited)?;
            let carried = carried_conditions(self.body.confinement, drawn, &met, table, columns)?;
            if carried.is_empty() {
                return Ok(None);
            }
            alternatives.push(conjunction(carried));
        }
        Ok(alternatives
            .into_iter()
            .reduce(|left, right| Expr::BinaryOp {
                left: Box::new(left),
                op: BinaryOperator::Or,
                right: Box::new(right),
            }))
    }

    /// What `drawn` meets once a call passing `arguments` draws it, the
    /// conditions [`Drawn::known`] gives, what [`Self::drawn_condition`]
    /// tells through each and the sets of `sets` [`Self::found_in_sets`]
    /// finds the row in.
    fn drawn_met<'d>(
        &self,
        drawn: &'d Drawn<'a, DB>,
        arguments: Option<&[&Expr]>,
        sets: &[SetCall<'a, DB>],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Cow<'d, [Expr]>, LookupError> {
        let mut met = drawn.known(arguments);
        let mut through = Vec::new();
        for condition in met.iter() {
            through.extend(self.drawn_condition(drawn.table, condition, &met, visited)?);
        }
        met.to_mut().extend(through);
        let found = self.found_in_sets(sets, drawn, &met, visited)?;
        met.to_mut().extend(found);
        Ok(met)
    }

    /// The alternatives [`Self::drawn_alternatives`] gives for the values
    /// `walk` reaches, tested as `columns`, one column of `table` holding
    /// the unique key of a row that [`walked_key`] finds, so that each value
    /// the walk holds is the key of a row of the walked table. Each of
    /// `seeded`, an arm of the seed with what it meets, gives one
    /// alternative for each label of the column [`Self::label_columns`]
    /// splits the rows of the walked table by, its seed rows those of the
    /// walked table meeting what carries over from the arm and holding that
    /// label. The values [`walked_from`] tests a seed's rows walk to hold
    /// the tested column, and the columns each step keeps, as
    /// [`walked_key`] pairs them with columns of `table`, hold those of a
    /// seed row, which [`Self::joined_in_sets`] may find in a set, so each
    /// conjunct of the seed's conditions reading only those columns holds of
    /// the tested row as well. `visited` are the functions being read, as
    /// [`Self::drawn_condition`] keeps them.
    #[expect(
        clippy::too_many_arguments,
        reason = "the walk, its seeds and the sets are read together"
    )]
    fn walked_alternatives(
        &self,
        table: &'a DB::Table,
        tested: &'a DB::Column,
        walk: &Walk<'a, DB>,
        filter: &[Expr],
        seeded: &[(&Drawn<'a, DB>, Cow<'_, [Expr]>)],
        sets: &[SetCall<'a, DB>],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let database = self.body.confinement.database;
        let Some(KeptRow {
            table: walked,
            key,
            kept,
            bound,
            parent,
        }) = walked_key(self.body.confinement, walk, table, tested)?
        else {
            return Ok(None);
        };
        let paired: Vec<_> = bound
            .iter()
            .map(|&(tested, walked)| (walked, tested))
            .collect();
        let carried: Vec<_> = kept
            .iter()
            .map(|&(tested, seeded)| (seeded, tested))
            .collect();
        let mut alternatives = Vec::new();
        for (drawn, met) in seeded {
            let seed = carried_conditions(self.body.confinement, drawn, met, walked, &[key])?;
            let stated: Vec<&Expr> = seed.iter().collect();
            let parts = match self.label_columns(walked, &stated)?.into_iter().next() {
                Some((column, labels)) => labels
                    .into_iter()
                    .map(|label| {
                        let mut part = seed.clone();
                        part.push(labelled(&column, label));
                        part
                    })
                    .collect(),
                None => vec![seed],
            };
            for part in parts {
                let mut alternative: Vec<Expr> =
                    walked_from(database, tested, walked, key, walk, filter, &part)
                        .into_iter()
                        .collect();
                if let Some(row) = self.kept_row(walked, &kept, &part) {
                    self.joined_in_sets(table, sets, &[], &row, &mut alternative, visited)?;
                    alternative.push(row);
                }
                alternative.extend(part.iter().flat_map(conjuncts).filter_map(|condition| {
                    paired_condition::<DB>(condition, &carried)
                        .map(|condition| Expr::Nested(Box::new(condition)))
                }));
                for invariant in self.walk_invariants(walked, &parent, filter, &part)? {
                    alternative.extend(
                        paired_condition::<DB>(&invariant, &paired)
                            .map(|condition| Expr::Nested(Box::new(condition))),
                    );
                }
                alternatives.push(conjunction(alternative));
            }
        }
        Ok(Some(alternatives))
    }

    /// The conditions every row a walk reaches from a row of `table` meeting
    /// `part` meets, stated of its columns by their stored names, when the
    /// walk steps over rows of `table` itself, each column of the row a step
    /// starts from paired in `parent` with the column of the row it reaches
    /// holding the same value. Each is a conjunct of an arm of a policy of
    /// `table` that the rows meeting `part` meet and that each step keeps,
    /// as [`Body::entails`] reads them: a row meeting `filter`, the
    /// conditions of a step, whose parent, the row the step starts from,
    /// meets every condition kept, meets it too. Conditions naming a column
    /// `parent` does not pair are not read. The rows reached then meet each,
    /// by induction over the steps.
    fn walk_invariants(
        &self,
        table: &'a DB::Table,
        parent: &[(&'a DB::Column, &'a DB::Column)],
        filter: &[Expr],
        part: &[Expr],
    ) -> Result<Vec<Expr>, LookupError> {
        if parent.is_empty() {
            return Ok(Vec::new());
        }
        let database = self.body.confinement.database;
        let row = RowOf {
            body: &self.body,
            table,
            stored: true,
        };
        let mut candidates: Vec<Expr> = Vec::new();
        for policy in table.policies(database)? {
            let using = policy.using_clause(database)?;
            for arm in using
                .iter()
                .flat_map(|using| disjuncts(unnest(using.expression())))
            {
                for conjunct in conjuncts(arm) {
                    if let Some(candidate) = stated(&row, conjunct)
                        && !candidates.contains(&candidate)
                        && paired_condition::<DB>(&candidate, parent).is_some()
                    {
                        candidates.push(candidate);
                    }
                }
            }
        }
        let mut kept = Vec::new();
        for candidate in candidates {
            if self.body.entails(table, part, &candidate)? {
                kept.push(candidate);
            }
        }
        loop {
            let mut stepped = filter.to_vec();
            stepped.extend(
                kept.iter()
                    .filter_map(|condition| paired_condition::<DB>(condition, parent)),
            );
            let before = kept.len();
            let mut held = Vec::with_capacity(before);
            for condition in kept {
                if self.body.entails(table, &stepped, &condition)? {
                    held.push(condition);
                }
            }
            kept = held;
            if kept.len() == before {
                return Ok(kept);
            }
        }
    }

    /// `EXISTS` over a row of `table` under the alias [`KEPT`], meeting
    /// `part`, whose second column of each of `kept` holds the value the
    /// first holds in the tested row. The owner finds the row, which a
    /// caller may not, and [`renamed`] refuses the alias, so the row shows
    /// the tested row only in sets of helpers running as the owner.
    fn kept_row(
        &self,
        table: &DB::Table,
        kept: &[(&DB::Column, &DB::Column)],
        part: &[Expr],
    ) -> Option<Expr> {
        if kept.is_empty() {
            return None;
        }
        let alias = Ident::with_quote('"', KEPT);
        let mut conditions: Vec<String> = kept
            .iter()
            .map(|(tested, seeded)| {
                let tested = Ident::with_quote('"', tested.column_name());
                let seeded = Ident::with_quote('"', seeded.column_name());
                format!("{alias}.{seeded} = \"0\".{tested}")
            })
            .collect();
        for condition in part {
            let mut condition = condition.clone();
            let _ = walk_expressions_mut(&mut condition, |expression| {
                let column = match expression {
                    Expr::Identifier(column) => column.clone(),
                    Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                        [row, column] if row.value == "0" => column.clone(),
                        _ => return ControlFlow::<()>::Continue(()),
                    },
                    _ => return ControlFlow::Continue(()),
                };
                *expression = Expr::CompoundIdentifier(vec![alias.clone(), column]);
                ControlFlow::Continue(())
            });
            conditions.push(format!("({})", written(&condition)));
        }
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(&format!(
                "EXISTS (SELECT 1 FROM {} AS {alias} WHERE {})",
                qualified_name(self.body.confinement.database, table),
                conditions.join(" AND ")
            ))
            .and_then(|mut parser| parser.parse_expr())
            .ok()
    }

    /// The columns of the table of `drawn` in the set of a helper, as
    /// [`in_set`] tests them, for each set of `sets` with an exhaustive arm
    /// over that table whose conditions, those reading a parameter stated of
    /// the literal its call passes, `met` implies, the columns that arm
    /// returns, and for each such arm over the table of a row an `EXISTS` of
    /// `met` binds, as [`Self::joined_in_sets`] finds them, with the
    /// functions being read `visited`.
    fn found_in_sets(
        &self,
        sets: &[SetCall<'a, DB>],
        drawn: &Drawn<'_, DB>,
        met: &[Expr],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Vec<Expr>, LookupError> {
        let clause = conjunction(met.to_vec());
        let mut found = Vec::new();
        for set in sets {
            let arguments = set.literals.then(|| listed_arguments(&set.call)).flatten();
            for arm in set
                .arms
                .arms
                .iter()
                .filter(|arm| arm.exhaustive && arm.drawn.table == drawn.table)
            {
                let Some(required) = arm.drawn.under(arguments.as_deref()) else {
                    continue;
                };
                if self.implies_every(&clause, drawn.table, &required, &mut Vec::new())? {
                    add_membership(&mut found, in_set(&arm.drawn.column_names(), &set.call));
                }
            }
        }
        for condition in met {
            self.joined_in_sets(drawn.table, sets, met, condition, &mut found, visited)?;
        }
        Ok(found)
    }

    /// Adds to `found` the columns of a row meeting `met` in the set of a
    /// helper, as [`in_set`] tests them, for each set of `sets` with an
    /// exhaustive arm over the table of a row that `exists`, an `EXISTS` as
    /// [`Self::joined_rows`] writes it, finds through equalities with the
    /// row. The conditions of the found row, those of `met` that read only
    /// columns the equalities bind, and what those tell of the sets the row
    /// is drawn from, as [`Self::drawn_condition`] reads them, have to imply
    /// every condition of the arm, those reading a parameter stated of the
    /// literal its call passes, and the equalities have to bind each column
    /// the arm returns. `visited` are the functions being read, which the
    /// found row's sets are not read through again.
    fn joined_in_sets(
        &self,
        table: &DB::Table,
        sets: &[SetCall<'a, DB>],
        met: &[Expr],
        exists: &Expr,
        found: &mut Vec<Expr>,
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<(), LookupError> {
        let database = self.body.confinement.database;
        let Some(select) = semi_join(exists) else {
            return Ok(());
        };
        let mut fixed: Vec<(Cow<'_, str>, &Expr)> = Vec::new();
        for (column, values) in met.iter().flat_map(fixed_by) {
            if let [value] = values.as_slice()
                && literal(value).is_some()
                && let Some(stored) = column_named(database, table, &column)?
                && identity(stored, database)?.is_some()
            {
                fixed.push((column, *value));
            }
        }
        let filter: Vec<&Expr> = select.selection.iter().flat_map(conjuncts).collect();
        for from in &select.from {
            let table = self.stored(&from.relation)?;
            let joined = alias_name(&from.relation);
            let bound: Vec<(&str, &str)> = filter
                .iter()
                .filter_map(|conjunct| bound_columns(conjunct, joined))
                .collect();
            let rename = |reference: &Expr| {
                let column = stored_name(reference)?;
                let qualifier = match reference {
                    Expr::CompoundIdentifier(parts) => {
                        parts.first().map(|part| part.value.as_str())
                    }
                    _ => None,
                };
                if qualifier.is_some() && qualifier == joined {
                    return Some(Term::Column(column.into_owned()));
                }
                qualifier
                    .is_none_or(|qualifier| qualifier == "0")
                    .then(|| bound.iter().find(|(_, row)| *row == column))
                    .flatten()
                    .map(|(column, _)| Term::Column((*column).to_owned()))
            };
            let fixed: Vec<(Cow<'_, str>, &Expr)> = fixed
                .iter()
                .filter(|(column, _)| !bound.iter().any(|(_, row)| *row == column.as_ref()))
                .cloned()
                .collect();
            let renamed_row = |condition: &Expr| {
                renamed(
                    condition,
                    rename,
                    |name| self.subquery_relation(name),
                    |_| None,
                    |call| helper_value(self.body.confinement, call),
                )
            };
            let own: Vec<Expr> = filter
                .iter()
                .filter_map(|condition| renamed_row(condition))
                .collect();
            let mut row = own.clone();
            row.extend(
                met.iter()
                    .filter_map(|condition| renamed_row(&fixed_in(condition, &fixed))),
            );
            let candidates = joined_arms(sets, table, &bound);
            let Some(found_table) = table.filter(|_| !candidates.is_empty()) else {
                continue;
            };
            let clause = conjunction(row.clone());
            let mut unmet = Vec::new();
            for (call, columns, arm_table, required) in candidates {
                if self.implies_every(&clause, arm_table, &required, &mut Vec::new())? {
                    add_membership(found, in_set(&columns, call));
                } else {
                    unmet.push((call, columns, arm_table, required));
                }
            }
            if unmet.is_empty() || !visited.is_empty() {
                continue;
            }
            let drawn = self.drawn_witness(found_table, own, visited)?;
            if drawn.is_empty() {
                continue;
            }
            for condition in drawn {
                split_conjuncts(condition, &mut row);
            }
            let clause = conjunction(row);
            for (call, columns, arm_table, required) in unmet {
                if self.implies_every(&clause, arm_table, &required, &mut Vec::new())? {
                    add_membership(found, in_set(&columns, call));
                }
            }
        }
        Ok(())
    }

    /// What a joined row of `table` meeting its `own` conditions draws from
    /// the sets those conditions test, as [`Self::drawn_condition`] tells
    /// it, each row once for the whole body.
    fn drawn_witness(
        &self,
        table: &'a DB::Table,
        own: Vec<Expr>,
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<Vec<Expr>, LookupError> {
        let key = (ptr::from_ref(table), own);
        if let Some(drawn) = self.witness_draws.borrow().get(&key) {
            return Ok(drawn.clone());
        }
        let mut drawn = Vec::new();
        for condition in &key.1 {
            drawn.extend(self.drawn_condition(table, condition, &key.1, visited)?);
        }
        self.witness_draws.borrow_mut().insert(key, drawn.clone());
        Ok(drawn)
    }

    /// The columns of `relation`, a read of `table` its filters state
    /// `conditions` of, in the set of a helper, as [`in_set`] tests them,
    /// for each helper a policy of the table tests columns against, when a
    /// row of a table the `SELECT` `filters` filters reads, or a query an
    /// `EXISTS` or `IN` of its `WHERE` finds, meets every condition of an
    /// exhaustive arm of the helper over that table, those reading a
    /// parameter stated of the literal the policy passes, and the filters
    /// hold each column the arm returns equal to a column of `relation`.
    /// `owners` are the queries around whose `WITH` holds items in reach.
    fn witnessed_sets(
        &self,
        filters: &Filters<'_>,
        owners: &[&Query],
        table: &'a DB::Table,
        relation: &TableFactor,
        equalities: &Equalities<'_>,
        conditions: &[Expr],
    ) -> Result<Vec<Expr>, LookupError> {
        let sets = self.policy_sets(table)?;
        let mut witnessed = Vec::new();
        if sets.is_empty() {
            return Ok(witnessed);
        }
        let arguments: Vec<Option<Vec<&Expr>>> = sets
            .iter()
            .map(|set| set.literals.then(|| listed_arguments(&set.call)).flatten())
            .collect();
        let mut found = Vec::new();
        for condition in &filters.filter {
            if let Some(select) = self.found_select(condition, &filters.owners, true) {
                found.push(self.filters(select, &[], &[], owners)?);
            }
        }
        for scope in iter::once(filters).chain(&found) {
            for from in scope.from {
                for (position, joined) in relations(from).enumerate() {
                    let same = ptr::eq(joined, relation);
                    let Some(joined_table) = self.stored(joined)? else {
                        continue;
                    };
                    if !same && !present(from, position) {
                        continue;
                    }
                    let arms: Vec<_> = sets
                        .iter()
                        .zip(&arguments)
                        .flat_map(|(set, arguments)| {
                            set.arms
                                .arms
                                .iter()
                                .filter(|arm| arm.exhaustive && arm.drawn.table == joined_table)
                                .filter_map(move |arm| {
                                    let met = arm.drawn.under(arguments.as_deref())?;
                                    Some((&set.call, arm.drawn.as_ref(), met))
                                })
                        })
                        .collect();
                    if arms.is_empty() {
                        continue;
                    }
                    let stated;
                    let row = if same {
                        conditions
                    } else {
                        stated = self.stated(scope, from, position)?;
                        stated.conditions.as_slice()
                    };
                    let clause = conjunction(row.to_vec());
                    for (members, drawn, met) in arms {
                        if !self.implies_every(&clause, drawn.table, &met, &mut Vec::new())? {
                            continue;
                        }
                        let columns = if same {
                            Some(drawn.column_names())
                        } else {
                            drawn
                                .columns
                                .iter()
                                .map(|column| {
                                    equalities.of_relation(
                                        &Node::Column {
                                            factor: joined,
                                            name: Cow::Borrowed(column.column_name()),
                                        },
                                        relation,
                                    )
                                })
                                .collect()
                        };
                        if let Some(columns) = columns {
                            add_membership(&mut witnessed, in_set(&columns, members));
                        }
                    }
                }
            }
        }
        for condition in conditions {
            self.joined_in_sets(
                table,
                &sets,
                conditions,
                condition,
                &mut witnessed,
                &mut Vec::new(),
            )?;
        }
        Ok(witnessed)
    }

    /// Whether `clause`, stated of a row of `table`, implies each of
    /// `conditions`. A test of columns of the row against the set of a
    /// function is also implied when `clause` implies every condition of an
    /// exhaustive arm of the function over `table` returning those columns,
    /// since the function then returns those of the row. `visited` holds the
    /// functions whose arms are being read.
    fn implies_every(
        &self,
        clause: &Expr,
        table: &DB::Table,
        conditions: &[Expr],
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<bool, LookupError> {
        let row = RowOf {
            body: &self.body,
            table,
            stored: true,
        };
        for condition in conditions {
            if !clause_implies(&row, clause, &Condition::new(&row, condition), &[])?
                && !self.met_through_callee(clause, table, condition, visited)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `clause`, stated of a row of `table`, implies every condition
    /// of an exhaustive arm over `table` of the function `condition` tests
    /// columns of the row against, the arm returning those columns, those
    /// reading a parameter stated of the literal the call passes, or tests
    /// the column against a walk [`Self::walk_contained`] finds within a walk
    /// the function returns every value of. The function has to run as the
    /// body's owner, as `SECURITY INVOKER` or as `SECURITY DEFINER` owned by
    /// that role, so that it draws from the rows the body reads.
    fn met_through_callee(
        &self,
        clause: &Expr,
        table: &DB::Table,
        condition: &Expr,
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<bool, LookupError> {
        let confinement = self.body.confinement;
        let database = confinement.database;
        let owner = self.body.function.owner(database)?;
        let tested_set = membership(condition);
        let Some((call, names, function)) = (match &tested_set {
            Some((tested, members))
                if let Expr::Function(call) = members.as_ref()
                    && let Some(names) =
                        tested.iter().map(stored_name).collect::<Option<Vec<_>>>()
                    && let Some(function) = called(database, call)?
                    && !visited.contains(&ptr::from_ref(function))
                    && (function.security_mode() != FunctionSecurity::Definer
                        || function.owner(database)? == owner) =>
            {
                Some((call, names, function))
            }
            _ => None,
        }) else {
            return Ok(false);
        };
        let address = ptr::from_ref(function);
        let arguments = listed_arguments(call)
            .filter(|arguments| arguments.iter().all(|argument| literal(argument).is_some()));
        let arms = confinement.arms(function)?;
        visited.push(address);
        let mut met = false;
        for arm in &arms.arms {
            if !arm.exhaustive
                || arm.drawn.table != table
                || !arm
                    .drawn
                    .column_names()
                    .into_iter()
                    .eq(names.iter().map(AsRef::as_ref))
            {
                continue;
            }
            if let Some(required) = arm.drawn.under(arguments.as_deref())
                && self.implies_every(clause, table, &required, visited)?
            {
                met = true;
                break;
            }
        }
        if !met && let [name] = names.as_slice() {
            met = self.walk_contained(clause, name, &arms, arguments.as_deref(), visited)?;
        }
        visited.pop();
        Ok(met)
    }

    /// Whether a conjunct of `clause` tests the column `name` as
    /// [`walked_from`] writes the test, against a walk taking the step of a
    /// walk of `arms` the function returns every value of, from the rows of
    /// a table each meeting every condition of an exhaustive arm of that
    /// walk's seed over the table, those reading a parameter stated of
    /// `arguments`, the arm returning the column the test's seed yields.
    /// Every value the tested walk holds is then one the function returns.
    fn walk_contained(
        &self,
        clause: &Expr,
        name: &str,
        arms: &Arms<'a, DB>,
        arguments: Option<&[&Expr]>,
        visited: &mut Vec<*const DB::Function>,
    ) -> Result<bool, LookupError> {
        let database = self.body.confinement.database;
        for walked in conjuncts(clause).into_iter().filter_map(walked_test) {
            let (true, Some(edge), Some(seeds)) = (
                stored(walked.column) == name,
                self.stored(walked.stepped.edge)?,
                self.stored(walked.seeds)?,
            ) else {
                continue;
            };
            let (from, to, key) = (
                column_named(database, edge, &stored(walked.stepped.from))?,
                column_named(database, edge, &stored(walked.stepped.to))?,
                column_named(database, seeds, &stored(walked.key))?,
            );
            let part = walked
                .part
                .cloned()
                .unwrap_or(Expr::Value(Value::Boolean(true).into()));
            let filter = conjunction(walked.filter);
            for walk in &arms.walks {
                let Some(required) = walk.filter_under(arguments) else {
                    continue;
                };
                if !walk.exhaustive
                    || walk.edge != edge
                    || from != Some(walk.from)
                    || to != Some(walk.to)
                    || !(required.is_empty()
                        || self.implies_every(&filter, edge, &required, visited)?)
                {
                    continue;
                }
                for &seed in &walk.seeds {
                    let arm = &arms.arms[seed];
                    if arm.exhaustive
                        && arm.drawn.table == seeds
                        && key.is_some_and(|key| arm.drawn.columns == [key])
                        && let Some(required) = arm.drawn.under(arguments)
                        && self.implies_every(&part, seeds, &required, visited)?
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// The calls of `SECURITY DEFINER` functions the policies of `table` test
    /// a column against, as written, each with the rows it draws from, when
    /// the function runs as the owner this body runs as, so that it sees the
    /// rows the body reads, some arm of it is exhaustive for the literals
    /// the call passes, and a `STRICT` function gets no argument that may be
    /// `NULL`.
    fn policy_sets(&self, table: &'a DB::Table) -> Result<Vec<SetCall<'a, DB>>, LookupError> {
        let confinement = self.body.confinement;
        let database = confinement.database;
        let function = self.body.function;
        let mut sets = Vec::new();
        if function.security_mode() != FunctionSecurity::Definer {
            return Ok(sets);
        }
        let owner = function.owner(database)?;
        let mut calls: Vec<Function> = Vec::new();
        for policy in table.policies(database)? {
            let Some(using) = policy.using_clause(database)? else {
                continue;
            };
            let _ = walk_expressions(using.expression(), |expression| {
                if let Some((_, members)) = membership(expression)
                    && matches!(members.as_ref(), Expr::Function(written) if !calls.contains(written))
                    && let Expr::Function(written) = members.into_owned()
                {
                    calls.push(written);
                }
                ControlFlow::<()>::Continue(())
            });
        }
        for written in calls {
            let Some(helper) = called(database, &written)? else {
                continue;
            };
            if helper.security_mode() != FunctionSecurity::Definer
                || helper.owner(database)? != owner
                || (matches!(
                    helper.null_input_behavior(),
                    FunctionCalledOnNull::Strict | FunctionCalledOnNull::ReturnsNullOnNullInput
                ) && !arguments_set(&written, helper))
            {
                continue;
            }
            let literals = positional_arguments(&written, helper)
                .is_some_and(|passed| passed.iter().all(|argument| literal(argument).is_some()));
            let arms = confinement.arms(helper)?;
            if arms
                .arms
                .iter()
                .any(|arm| arm.exhaustive && (arm.drawn.bound.is_empty() || literals))
            {
                sets.push(SetCall {
                    call: written,
                    literals,
                    arms,
                });
            }
        }
        Ok(sets)
    }

    /// Reads, standing in the `WITH` scopes of each, the rows each leaf of
    /// `drawing` in `query` draws its value from. `owners` are the queries
    /// around `query` whose `WITH` holds items in reach.
    fn draw_query<'w>(
        &mut self,
        query: &'w Query,
        owners: &[&'w Query],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<(), LookupError> {
        let mut owners = owners.to_vec();
        if query.with.is_some() {
            owners.push(query);
        }
        self.items.enter(query);
        let drawn = query
            .with
            .iter()
            .flat_map(|with| {
                with.cte_tables
                    .iter()
                    .map(move |item| (item, with.recursive.then(|| stepped(item)).flatten()))
            })
            .try_for_each(|(item, stepped)| match stepped {
                Some(stepped) => self.draw_walk(&item.query, &stepped, &owners, drawing),
                None => self.draw_query(&item.query, &owners, drawing),
            })
            .and_then(|()| self.draw_body(&query.body, &owners, drawing));
        self.items.leave(query);
        drawn
    }

    /// [`Self::draw_query`] over `query`, the body of a recursive `WITH`
    /// item read as `stepped`, recording its walk when every `SELECT` of its
    /// seed and its step are leaves of `drawing` and each is drawn.
    fn draw_walk<'w>(
        &mut self,
        query: &'w Query,
        stepped: &Stepped<'w>,
        owners: &[&'w Query],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<(), LookupError> {
        let mut seeds = Vec::new();
        let leaves = leaf_selects(stepped.seed, &mut seeds)
            && seeds
                .iter()
                .copied()
                .chain(stepped.step.as_select())
                .all(|select| drawing.leaves.contains(&ptr::from_ref(select)));
        let complete = mem::replace(&mut drawing.arms.complete, true);
        let start = drawing.arms.arms.len();
        self.items.enter(query);
        let drawn = self.draw_body(stepped.seed, owners, drawing);
        let step = drawing.arms.arms.len();
        let drawn = drawn.and_then(|()| self.draw_body(stepped.step, owners, drawing));
        let filter = match drawn {
            Ok(()) => self.step_filter(stepped),
            Err(error) => Err(error),
        };
        self.items.leave(query);
        let filter = filter?;
        let whole = drawing.arms.complete;
        drawing.arms.complete = complete && whole;
        let edge = if leaves && whole && start != step && drawing.arms.arms.len() == step + 1 {
            self.stored(stepped.edge)?
        } else {
            None
        };
        let (Some(edge), Some(filter)) = (edge, filter) else {
            return Ok(());
        };
        let database = self.body.confinement.database;
        let (from, to) = (
            column_named(database, edge, &stored(stepped.from))?,
            column_named(database, edge, &stored(stepped.to))?,
        );
        let reached = &drawing.arms.arms[step].drawn;
        let walk = from
            .zip(to)
            .filter(|&(_, to)| reached.table == edge && reached.columns == [to])
            .map(|(from, to)| Walk {
                seeds: (start..step).collect(),
                step,
                edge,
                from,
                to,
                filter: filter.into(),
                exhaustive: true,
            });
        drawing.arms.walks.extend(walk);
        Ok(())
    }

    /// What the `WHERE` of the step of `stepped` states of the row of its
    /// edge, each column by its stored name and each input parameter as
    /// `$n`, when it states every conjunct, each evaluating alike for every
    /// role.
    fn step_filter(&self, stepped: &Stepped<'_>) -> Result<Option<Vec<Expr>>, LookupError> {
        let SetExpr::Select(select) = stepped.step else {
            return Ok(None);
        };
        let Some((from, position)) = select.from.iter().find_map(|from| {
            relations(from)
                .position(|relation| ptr::eq(relation, stepped.edge))
                .map(|position| (from, position))
        }) else {
            return Ok(None);
        };
        let filters = self.filters(select, &[], &[], &[])?;
        let stated = self.stated(&filters, from, position)?;
        let relation = relation_at(from, position);
        let mut filter = Vec::new();
        for conjunct in select.selection.iter().flat_map(conjuncts) {
            let Some(condition) = renamed(
                conjunct,
                |reference| term(&stated.resolver, reference, relation, &stated.equalities),
                |name| self.subquery_relation(name),
                |_| None,
                |call| helper_value(self.body.confinement, call),
            ) else {
                return Ok(None);
            };
            if !self.reads_alike(conjunct)? {
                return Ok(None);
            }
            filter.push(condition);
        }
        Ok(Some(filter))
    }

    /// [`Self::draw_query`] over the arms of `body`.
    fn draw_body<'w>(
        &mut self,
        body: &'w SetExpr,
        owners: &[&'w Query],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<(), LookupError> {
        match body {
            SetExpr::Select(select) => {
                let address = ptr::from_ref(select.as_ref());
                if let Some(position) = drawing.leaves.iter().position(|leaf| *leaf == address) {
                    drawing.leaves.swap_remove(position);
                    self.draw_select(select, owners, drawing)?;
                }
                Ok(())
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.draw_body(left, owners, drawing)?;
                self.draw_body(right, owners, drawing)
            }
            SetExpr::Query(query) => self.draw_query(query, owners, drawing),
            _ => Ok(()),
        }
    }

    /// Adds to `drawing` the row of a stored table whose columns the leaf
    /// `select` returns, with what its filters state of the row, or the rows
    /// of the function whose call it returns columns of, each returning the
    /// columns of its row at the positions the leaf projects, with what
    /// those state of that function's parameters for the arguments the call
    /// passes, and marks the arms incomplete for any other leaf. `owners`
    /// are the queries around it whose `WITH` holds items in reach.
    fn draw_select<'w>(
        &self,
        select: &'w Select,
        owners: &[&'w Query],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<(), LookupError> {
        if !self.draws_row(select, owners, drawing)? {
            drawing.arms.complete = false;
        }
        Ok(())
    }

    /// [`Self::draw_select`] for a leaf projecting columns of one relation,
    /// whether every row of the leaf is drawn.
    fn draws_row<'w>(
        &self,
        select: &'w Select,
        owners: &[&'w Query],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<bool, LookupError> {
        let projected = carried_row(select).expect("leaves are carried");
        let mut entries = Vec::with_capacity(projected.len());
        for (reference, _) in &projected {
            let Some(entry) = self
                .context
                .reference(reference)
                .ok()
                .flatten()
                .and_then(|(_, binding)| binding.entry())
            else {
                return Ok(false);
            };
            entries.push((ptr::from_ref(entry.factor()), entry.ordinal()));
        }
        let factor = entries[0].0;
        if entries.iter().any(|&(read, _)| read != factor) {
            return Ok(false);
        }
        let Some((from, position)) = select.from.iter().find_map(|from| {
            relations(from)
                .position(|relation| ptr::eq(relation, factor))
                .map(|position| (from, position))
        }) else {
            return Ok(false);
        };
        let relation = relation_at(from, position);
        let database = self.body.confinement.database;
        if let Some(table) = self.stored(relation)? {
            let filters = self.filters(select, &[], &[], owners)?;
            let Stated {
                resolver,
                equalities,
                conditions,
                whole: stated,
                ..
            } = self.stated(&filters, from, position)?;
            let mut columns = Vec::with_capacity(projected.len());
            for (reference, _) in &projected {
                let Some(Term::Column(name)) = term(&resolver, reference, relation, &equalities)
                else {
                    return Ok(false);
                };
                let Some(column) = column_named(database, table, &name)? else {
                    return Ok(false);
                };
                columns.push(column);
            }
            drawing.push(
                table,
                columns,
                conditions,
                stated && select.from.len() == 1 && from.joins.is_empty(),
            );
            return Ok(true);
        }
        let ordinals: Vec<usize> = entries.iter().map(|&(_, ordinal)| ordinal).collect();
        self.draws_call(select, from, relation, &ordinals, drawing)
    }

    /// [`Self::draws_row`] for `relation`, an item of `from` in `select`
    /// reading a call whole, the leaf projecting its columns at `ordinals`,
    /// drawing the rows of each arm of the function, with its walks.
    fn draws_call(
        &self,
        select: &Select,
        from: &TableWithJoins,
        relation: &TableFactor,
        ordinals: &[usize],
        drawing: &mut Drawing<'a, DB>,
    ) -> Result<bool, LookupError> {
        let Some(call) = whole_call(relation) else {
            return Ok(false);
        };
        let Some(function) = called(self.body.confinement.database, call)? else {
            return Ok(false);
        };
        let called = self.body.confinement.arms(function)?;
        let passed = self.passed(relation, function);
        let passed: Option<Vec<&Expr>> = passed.as_ref().map(|passed| passed.iter().collect());
        let passed = passed.as_deref();
        let whole_rows = select.selection.is_none()
            && select.from.len() == 1
            && from.joins.is_empty()
            && self.runs_as_drawing(function, drawing.function)?;
        let mut whole = called.complete;
        let mut moved = Vec::with_capacity(called.arms.len());
        for arm in &called.arms {
            let drawn = &arm.drawn;
            let Some(columns) = ordinals
                .iter()
                .map(|&ordinal| drawn.columns.get(ordinal).copied())
                .collect::<Option<Vec<_>>>()
            else {
                whole = false;
                moved.push(None);
                continue;
            };
            moved.push(Some(drawing.arms.arms.len()));
            let exhaustive = whole_rows && arm.exhaustive;
            if drawing.member.is_none()
                && drawn.bound.is_empty()
                && drawn.member.is_none()
                && columns == drawn.columns
            {
                drawing.arms.arms.push(Arm {
                    drawn: Rc::clone(drawn),
                    exhaustive,
                });
                continue;
            }
            let exhaustive = exhaustive && drawn.under(passed).is_some();
            let conditions = drawn.known(passed).into_owned();
            drawing.push(drawn.table, columns, conditions, exhaustive);
        }
        drawing
            .arms
            .carry(&called.walks, &moved, whole_rows, passed);
        Ok(whole)
    }

    /// Whether `called` runs as the role `drawing` runs as, so that it reads
    /// the rows `drawing` would read in its place.
    fn runs_as_drawing(
        &self,
        called: &DB::Function,
        drawing: &DB::Function,
    ) -> Result<bool, LookupError> {
        let database = self.body.confinement.database;
        Ok(match (called.security_mode(), drawing.security_mode()) {
            (FunctionSecurity::Definer, FunctionSecurity::Definer) => {
                called.owner(database)? == drawing.owner(database)?
            }
            (FunctionSecurity::Definer, _) => false,
            _ => true,
        })
    }

    /// The arguments `relation`, a call to `function`, passes it, each a
    /// literal or an input parameter of the body read as `$n`, or `None`
    /// when one is neither.
    fn passed(&self, relation: &TableFactor, function: &DB::Function) -> Option<Vec<Expr>> {
        relation_arguments(relation, function)?
            .into_iter()
            .map(|argument| {
                if literal(argument).is_some() || parameter_ordinal(argument).is_some() {
                    return Some(argument.clone());
                }
                match self.context.reference(argument).ok().flatten()? {
                    (ColumnDefinition::Parameter { ordinal, .. }, _) => Some(parameter(ordinal)),
                    _ => None,
                }
            })
            .collect()
    }

    /// The table and the columns of it whose values are every row `query`
    /// yields, when `query` writes nothing, locks and limits nothing, and
    /// each `SELECT` whose rows it yields projects those columns alone, in
    /// one order, of a relation reading the table, as [`Self::drawn_keys`]
    /// reads them. Each other relation `query` reads, and every other term,
    /// has to read alike for every caller, as [`CallerBound`] tells, so the
    /// table is read nowhere else and every row is drawn under conditions on
    /// that row and on what each caller may read in full.
    fn keyed_rows(&mut self, query: &Query) -> Result<Option<Keyed<'a, DB>>, LookupError> {
        let mut leaves = Vec::new();
        if self.written.is_some()
            || self.inserted.is_some()
            || !query.locks.is_empty()
            || !limits_nothing(query)
            || !leaf_selects(&query.body, &mut leaves)
        {
            return Ok(None);
        }
        let mut bound = CallerBound::new(self.body.confinement, self.path, None);
        self.items.enter(query);
        let drawn = self.drawn_keys(&leaves, &mut bound.positive);
        self.items.leave(query);
        let Some(keyed) = drawn? else {
            return Ok(None);
        };
        Ok(bound.reads_alike(query)?.then_some(keyed))
    }

    /// The table and columns every one of `leaves` projects alone, in the
    /// same order, pushing onto `drawn` the relation of each it projects the
    /// columns of, when each groups nothing and the relation reads the table
    /// and no outer join of its `FROM` item fills it with `NULL`s. A leaf may
    /// instead return columns of every row of a call of a function of the
    /// schema, read alone, which [`Confinement::keyed_set`] holds to running
    /// for every caller or confining its reads, so that a row's key lies in
    /// that leaf only when it lies in a set each caller could compute too.
    fn drawn_keys(
        &self,
        leaves: &[&Select],
        drawn: &mut Vec<*const TableFactor>,
    ) -> Result<Option<Keyed<'a, DB>>, LookupError> {
        let database = self.body.confinement.database;
        let mut keyed: Option<Keyed<'a, DB>> = None;
        for select in leaves {
            let mut references = Vec::with_capacity(select.projection.len());
            for item in &select.projection {
                let Some(reference) = item_expression(item)
                    .and_then(|projected| self.context.reference(unnest(projected)).ok().flatten())
                else {
                    return Ok(None);
                };
                references.push(reference);
            }
            if select.selection.is_none()
                && plain(select)
                && let [TableWithJoins { relation, joins }] = select.from.as_slice()
                && joins.is_empty()
                && whole_call(relation).is_some()
                && references.iter().all(|(definition, binding)| {
                    matches!(
                        definition,
                        ColumnDefinition::FunctionResult { function, .. }
                            if !is_builtin(database, function)
                    ) && binding
                        .entry()
                        .is_some_and(|entry| ptr::eq(entry.factor(), relation))
                })
            {
                continue;
            }
            let mut relation: Option<&TableFactor> = None;
            let mut names = Vec::with_capacity(references.len());
            for (definition, binding) in &references {
                let (ColumnDefinition::Base { column, .. }, Some(entry)) =
                    (definition, binding.entry())
                else {
                    return Ok(None);
                };
                if relation.is_some_and(|read| !ptr::eq(read, entry.factor())) {
                    return Ok(None);
                }
                relation = Some(entry.factor());
                names.push(column.column_name());
            }
            let Some(relation) = relation else {
                return Ok(None);
            };
            let preserved = select.from.iter().any(|from| {
                relations(from)
                    .position(|read| ptr::eq(read, relation))
                    .is_some_and(|position| present(from, position))
            });
            if !plain(select) || !preserved {
                return Ok(None);
            }
            let leaf = match self.stored(relation)? {
                Some(table) => names
                    .into_iter()
                    .map(|name| column_named(database, table, name))
                    .collect::<Result<Option<Vec<_>>, _>>()
                    .map(|columns| columns.map(|columns| Keyed { table, columns })),
                None => Ok(None),
            };
            let Some(leaf) = leaf? else {
                return Ok(None);
            };
            if keyed.as_ref().is_some_and(|keyed| !keyed.same(&leaf)) {
                return Ok(None);
            }
            keyed = Some(leaf);
            drawn.push(ptr::from_ref(relation));
        }
        Ok(keyed)
    }

    /// Whether every call in `query` that may reach `callee` is the set of
    /// a test of the key `keyed` names, as [`Self::key_test`] reads it.
    fn tests_keys_alone(
        &self,
        query: &Query,
        callee: &'a DB::Function,
        keyed: &Keyed<'a, DB>,
    ) -> Result<bool, LookupError> {
        let calls = calls_of(query, callee);
        if calls.is_empty() {
            return Ok(true);
        }
        let present = present_relations(query);
        let mut tested = Vec::new();
        let walked = walk_expressions(query, |expression| {
            match self.key_test(expression, callee, keyed, &present) {
                Ok(Some(call)) => tested.push(call),
                Ok(None) => {}
                Err(error) => return ControlFlow::Break(error),
            }
            ControlFlow::Continue(())
        });
        if let ControlFlow::Break(error) = walked {
            return Err(error);
        }
        Ok(calls.iter().all(|call| tested.contains(call)))
    }

    /// The call of `callee` whose rows `test` compares the key `keyed` names
    /// of a relation reading its table with, by the address [`calls_of`]
    /// gives it. That is a comparison [`tested_set`] reads of the key, or of
    /// a row of its columns, with a query yielding columns of every row of
    /// the call and nothing else, or `EXISTS` over the call alone filtered
    /// by the equality of each of its columns with a column of the key. Each
    /// column of the call has to meet the column of the key `keyed` names
    /// at its position, as [`Self::tests_key`] reads them. The relation has
    /// to be one of `present`, never filled with `NULL`s, since a `NULL` key
    /// tells an empty set from another.
    fn key_test(
        &self,
        test: &Expr,
        callee: &'a DB::Function,
        keyed: &Keyed<'a, DB>,
        present: &[*const TableFactor],
    ) -> Result<Option<*const ()>, LookupError> {
        if let Some((key, set)) = tested_set(test) {
            let SetExpr::Select(select) = set.body.as_ref() else {
                return Ok(None);
            };
            if set.with.is_some() || !limits_nothing(set) || !filters_nothing(select) {
                return Ok(None);
            }
            let keys = match unnest(key) {
                Expr::Tuple(elements) => elements.iter().collect(),
                key => vec![key],
            };
            if let (
                [SelectItem::UnnamedExpr(value) | SelectItem::ExprWithAlias { expr: value, .. }],
                [],
            ) = (select.projection.as_slice(), select.from.as_slice())
            {
                let call = unnest(value);
                let Expr::Function(written) = call else {
                    return Ok(None);
                };
                if !self.tests_key(&keys, &[0], keyed, present) {
                    return Ok(None);
                }
                let passed = match positional_arguments(written, callee) {
                    Some(arguments) => self.passed_alike(&arguments)?,
                    None => false,
                };
                let reached = called(self.body.confinement.database, written)?
                    .is_some_and(|function| ptr::eq(function, callee));
                return Ok((passed && reached).then(|| ptr::from_ref(call).cast()));
            }
            let [TableWithJoins { relation, joins }] = select.from.as_slice() else {
                return Ok(None);
            };
            let Some(positions) = self.yielded_positions(select, relation, keyed.columns.len())
            else {
                return Ok(None);
            };
            return Ok((joins.is_empty()
                && self.tests_key(&keys, &positions, keyed, present)
                && self.calls_alike(relation, callee)?)
            .then(|| ptr::from_ref(relation).cast()));
        }
        let Expr::Exists { subquery, .. } = test else {
            return Ok(None);
        };
        let SetExpr::Select(select) = subquery.body.as_ref() else {
            return Ok(None);
        };
        let ([TableWithJoins { relation, joins }], Some(selection)) =
            (select.from.as_slice(), &select.selection)
        else {
            return Ok(None);
        };
        if subquery.with.is_some()
            || !limits_nothing(subquery)
            || !plain(select)
            || !joins.is_empty()
        {
            return Ok(None);
        }
        let Some(equalities) = only_equalities(selection) else {
            return Ok(None);
        };
        let mut keys = Vec::with_capacity(equalities.len());
        let mut positions = Vec::with_capacity(equalities.len());
        for (left, right) in equalities {
            let Some((key, position)) = [(left, right), (right, left)]
                .into_iter()
                .find_map(|(value, key)| Some((key, self.call_column(value, relation)?)))
            else {
                return Ok(None);
            };
            keys.push(key);
            positions.push(position);
        }
        Ok((self.tests_key(&keys, &positions, keyed, present)
            && self.calls_alike(relation, callee)?)
        .then(|| ptr::from_ref(relation).cast()))
    }

    /// The position among the columns of the call `relation` reads of the
    /// column `value` names of it.
    fn call_column(&self, value: &Expr, relation: &TableFactor) -> Option<usize> {
        match self.context.reference(unnest(value)).ok().flatten()? {
            (ColumnDefinition::FunctionResult { .. }, binding) => binding
                .entry()
                .filter(|entry| ptr::eq(entry.factor(), relation))
                .map(|entry| entry.ordinal()),
            _ => None,
        }
    }

    /// The positions among the columns of the call `relation` reads of the
    /// columns `select` yields, in the order it yields them, when it yields
    /// every one of the `count` columns of the call or names each column it
    /// yields of it.
    fn yielded_positions(
        &self,
        select: &Select,
        relation: &TableFactor,
        count: usize,
    ) -> Option<Vec<usize>> {
        if let [SelectItem::Wildcard(options)] = select.projection.as_slice() {
            return (*options == WildcardAdditionalOptions::default())
                .then(|| (0..count).collect());
        }
        select
            .projection
            .iter()
            .map(|item| self.call_column(item_expression(item)?, relation))
            .collect()
    }

    /// Whether `keys`, each compared with the column of a call at the
    /// position `positions` gives it, name each column `keyed` names once,
    /// the one at that position, of one relation of `present` reading the
    /// stored table it names. A row of that relation is then in the set of
    /// the call exactly when the call returns its key.
    fn tests_key(
        &self,
        keys: &[&Expr],
        positions: &[usize],
        keyed: &Keyed<'a, DB>,
        present: &[*const TableFactor],
    ) -> bool {
        if keys.len() != keyed.columns.len() || positions.len() != keys.len() {
            return false;
        }
        let mut relation = None;
        for (index, (key, position)) in keys.iter().zip(positions).enumerate() {
            if positions[..index].contains(position) {
                return false;
            }
            let Some((ColumnDefinition::Base { table, column, .. }, Some(entry))) = self
                .context
                .reference(unnest(key))
                .ok()
                .flatten()
                .map(|(definition, binding)| (definition, binding.entry()))
            else {
                return false;
            };
            let read = ptr::from_ref(entry.factor());
            if !ptr::eq(table, keyed.table)
                || !keyed
                    .columns
                    .get(*position)
                    .is_some_and(|keyed| ptr::eq(column, *keyed))
                || !matches!(entry.factor(), TableFactor::Table { args: None, .. })
                || !present.contains(&read)
                || relation.is_some_and(|relation| relation != read)
            {
                return false;
            }
            relation = Some(read);
        }
        true
    }

    /// Whether `relation` reads every row of a call of `callee` passing
    /// arguments that read alike, as [`Self::passed_alike`] takes them.
    fn calls_alike(
        &self,
        relation: &TableFactor,
        callee: &'a DB::Function,
    ) -> Result<bool, LookupError> {
        let Some(call) = whole_call(relation) else {
            return Ok(false);
        };
        if !called(self.body.confinement.database, call)?
            .is_some_and(|function| ptr::eq(function, callee))
        {
            return Ok(false);
        }
        match relation_arguments(relation, callee) {
            Some(arguments) => self.passed_alike(&arguments),
            None => Ok(false),
        }
    }

    /// Whether each of `arguments` reads no subquery and evaluates alike for
    /// every caller.
    fn passed_alike(&self, arguments: &[&Expr]) -> Result<bool, LookupError> {
        for argument in arguments {
            if holds_subquery(argument) || !self.reads_alike(argument)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The columns the `USING` joins of `select` merge.
    fn merges(&self, select: &Select, sources: &[Source<'_>]) -> Result<Vec<Merge>, LookupError> {
        let mut merges: Vec<Merge> = Vec::new();
        for from in &select.from {
            let natural = from.joins.iter().any(|join| {
                matches!(
                    join_constraint(&join.join_operator),
                    Some(JoinConstraint::Natural)
                )
            });
            for (index, join) in from.joins.iter().enumerate() {
                let Some(JoinConstraint::Using(names) | JoinConstraint::UsingAlias(names, _)) =
                    join_constraint(&join.join_operator)
                else {
                    continue;
                };
                for name in names
                    .iter()
                    .filter_map(|name| name.0.last().and_then(ObjectNamePart::as_ident))
                {
                    let right = self.identity_at(from, index + 1, name, sources)?;
                    let normalized = normalize_identifier(&name.value, name.quote_style.is_some());
                    if let Some(merge) = merges
                        .iter_mut()
                        .find(|merge| ptr::eq(merge.from, from) && merge.name == normalized)
                    {
                        merge.last = index;
                        merge.sides.push(index + 1);
                        if merge.identity != right {
                            merge.identity = None;
                        }
                    } else {
                        let left = self.left_side(from, index, name, sources)?;
                        merges.push(Merge {
                            from,
                            name: normalized.into_owned(),
                            last: index,
                            sides: left
                                .iter()
                                .map(|(side, _)| *side)
                                .chain([index + 1])
                                .collect(),
                            identity: left.and_then(|(_, identity)| {
                                (!natural && right.as_ref() == Some(&identity)).then_some(identity)
                            }),
                        });
                    }
                }
            }
        }
        Ok(merges)
    }

    /// For each join of `from`, whether a condition of `filter` cannot be
    /// true on a row it extends with nulls, so that it drops the rows of its
    /// outer join that find no match.
    fn rejected(&self, from: &TableWithJoins, filter: &[&Expr]) -> Result<Vec<bool>, LookupError> {
        let mut rejected = Vec::with_capacity(from.joins.len());
        for (index, join) in from.joins.iter().enumerate() {
            let extended = match join.join_operator {
                JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => index + 1..index + 2,
                JoinOperator::Right(_) | JoinOperator::RightOuter(_) => 0..index + 1,
                _ => {
                    rejected.push(false);
                    continue;
                }
            };
            let bound = |expression: &Expr| {
                Ok(self
                    .context
                    .reference(expression)?
                    .and_then(|(_, binding)| binding.entry())
                    .is_some_and(|entry| {
                        extended
                            .clone()
                            .any(|position| ptr::eq(entry.factor(), relation_at(from, position)))
                    }))
            };
            let mut found = false;
            for condition in filter {
                if self.context.rejects_null(condition, bound)? {
                    found = true;
                    break;
                }
            }
            rejected.push(found);
        }
        Ok(rejected)
    }

    /// The relations of the `FROM` items of `select` that read a `WITH` item
    /// or a subquery whose body yields each of its rows from a row passing
    /// its `WHERE`. A body two of them read is left out, since their rows
    /// come from different rows of it.
    fn sources<'s>(&self, select: &'s Select, owners: &[&'s Query]) -> Vec<Source<'s>> {
        let mut sources: Vec<Source<'_>> = Vec::new();
        for from in &select.from {
            for relation in relations(from) {
                let read = match relation {
                    TableFactor::Derived {
                        subquery, alias, ..
                    } => Some((subquery.as_ref(), &[][..], alias)),
                    TableFactor::Table {
                        name,
                        alias,
                        args: None,
                        ..
                    } => self
                        .items
                        .binding(name)
                        .filter(|binding| !binding.in_own_body)
                        .and_then(|binding| {
                            let owner = owners
                                .iter()
                                .find(|owner| ptr::eq(**owner, binding.owner))?;
                            let item = &owner.with.as_ref()?.cte_tables[binding.item];
                            Some((item.query.as_ref(), item.alias.columns.as_slice(), alias))
                        }),
                    _ => None,
                };
                if let Some((query, renamed, alias)) = read
                    && let Some(body) = witnessed(query)
                {
                    sources.push(Source {
                        relation,
                        body,
                        aliased: alias.as_ref().map_or(&[], |alias| alias.columns.as_slice()),
                        renamed,
                        scoped: query.with.is_some(),
                    });
                }
            }
        }
        sources
            .iter()
            .filter(|source| {
                sources
                    .iter()
                    .filter(|other| ptr::eq(other.body, source.body))
                    .count()
                    == 1
            })
            .copied()
            .collect()
    }

    /// The position of the first relation of `from`, up to the one at
    /// `index`, with a column named `name`, with what `=` compares its values
    /// by, `None` when any of those relations is no stored table. PostgreSQL
    /// refuses a `USING` name more than one relation before the join holds.
    fn left_side(
        &self,
        from: &TableWithJoins,
        index: usize,
        name: &Ident,
        sources: &[Source<'_>],
    ) -> Result<Option<(usize, Identity)>, LookupError> {
        let mut found = None;
        for position in 0..=index {
            match self.column_at(from, position, name, sources)? {
                Side::Unknown => return Ok(None),
                Side::Column(column) if found.is_none() => found = Some((position, column)),
                Side::Column(_) | Side::Absent => {}
            }
        }
        found.map_or(Ok(None), |(position, column)| {
            Ok(identity(column, self.body.confinement.database)?
                .map(|identity| (position, identity)))
        })
    }

    /// What `=` compares the values of the column named `name` of the
    /// relation at `position` of `from` by, when it reaches a stored column.
    fn identity_at(
        &self,
        from: &TableWithJoins,
        position: usize,
        name: &Ident,
        sources: &[Source<'_>],
    ) -> Result<Option<Identity>, LookupError> {
        match self.column_at(from, position, name, sources)? {
            Side::Column(column) => identity(column, self.body.confinement.database),
            Side::Unknown | Side::Absent => Ok(None),
        }
    }

    /// The column named `name` of the relation at `position` of `from`, for
    /// a source the stored column its body projects under the name.
    fn column_at(
        &self,
        from: &TableWithJoins,
        position: usize,
        name: &Ident,
        sources: &[Source<'_>],
    ) -> Result<Side<'c, DB>, LookupError> {
        let database = self.body.confinement.database;
        let factor = relation_at(from, position);
        if let Some(source) = sources
            .iter()
            .find(|source| ptr::eq(source.relation, factor))
        {
            let normalized = normalize_identifier(&name.value, name.quote_style.is_some());
            return Ok(match source.column(self.context, &normalized) {
                Some((ColumnDefinition::Base { column, .. }, _)) => Side::Column(column),
                _ => Side::Unknown,
            });
        }
        let TableFactor::Table {
            name: relation,
            alias,
            args: None,
            ..
        } = factor
        else {
            return Ok(Side::Unknown);
        };
        let stored = if self.items.binding(relation).is_none() {
            stored_table(database, relation, self.path)?
        } else {
            None
        };
        let Some(table) = stored else {
            return Ok(Side::Unknown);
        };
        Ok(
            stored_column(database, table, alias.as_ref(), name)?
                .map_or(Side::Absent, Side::Column),
        )
    }

    /// Whether a lock on the rows of `relation` locks those of a stored
    /// table it names. One on a view needs `UPDATE` on the view.
    fn locks_table(&self, relation: &TableFactor) -> Result<bool, LookupError> {
        let TableFactor::Table {
            name, args: None, ..
        } = relation
        else {
            return Ok(false);
        };
        Ok(self.items.binding(name).is_none()
            && !matches!(
                stored_relation(self.body.confinement.database, name, self.path)?,
                Some(Relation::View(_))
            ))
    }

    /// What `relation` reads, a `WITH` item, a call and a view each caller
    /// reads alike nothing.
    fn read(&self, relation: &TableFactor) -> Result<Read<'a, DB>, LookupError> {
        let database = self.body.confinement.database;
        match relation {
            TableFactor::Table {
                name,
                alias,
                args: None,
                ..
            } => {
                if self.items.binding(name).is_some() {
                    return Ok(Read::Open);
                }
                Ok(match stored_relation(database, name, self.path)? {
                    Some(Relation::Table(table)) if table.has_row_level_security(database)? => {
                        if alias
                            .as_ref()
                            .is_some_and(|alias| !alias.columns.is_empty())
                        {
                            Read::Unconfined
                        } else {
                            Read::Protected(table)
                        }
                    }
                    Some(Relation::View(view))
                        if !CallerBound::new(self.body.confinement, None, None)
                            .view_reads_alike(view)? =>
                    {
                        Read::Unconfined
                    }
                    _ => Read::Open,
                })
            }
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.read_nested(table_with_joins),
            _ => Ok(Read::Open),
        }
    }

    /// What a parenthesized join reads, which is nothing when none of its
    /// relations reads a table with row-level security and else something
    /// left unconfined.
    fn read_nested(&self, joined: &TableWithJoins) -> Result<Read<'a, DB>, LookupError> {
        for relation in relations(joined) {
            if !matches!(self.read(relation)?, Read::Open) {
                return Ok(Read::Unconfined);
            }
        }
        Ok(Read::Open)
    }
}

/// Records, for each query nested in a condition of a `WHERE` of a `SELECT`
/// of `body`, outside nested queries, the other conditions of that `WHERE`.
fn conditions_beside<'q>(body: &'q SetExpr, beside: &mut Vec<(*const Query, Vec<&'q Expr>)>) {
    match body {
        SetExpr::Select(select) => {
            let filter: Vec<&Expr> = select.selection.iter().flat_map(conjuncts).collect();
            for (index, condition) in filter.iter().enumerate() {
                let _ = nested_queries(*condition, 0, |nested| {
                    let others = filter
                        .iter()
                        .enumerate()
                        .filter(|(other, _)| *other != index)
                        .map(|(_, other)| *other);
                    beside.push((ptr::from_ref(nested), others.collect()));
                    ControlFlow::<()>::Continue(())
                });
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            conditions_beside(left, beside);
            conditions_beside(right, beside);
        }
        _ => {}
    }
}

/// Pushes onto `found` each `IN` over a subquery that a condition of the
/// `WHERE` of a `SELECT` of `body` makes through `AND`, `OR`, `NOT` and
/// parentheses, with that `SELECT`.
fn in_tests<'q>(body: &'q SetExpr, found: &mut Vec<(&'q Select, &'q Expr)>) {
    /// Pushes the tests `condition` of `select` makes.
    fn within<'q>(
        select: &'q Select,
        condition: &'q Expr,
        found: &mut Vec<(&'q Select, &'q Expr)>,
    ) {
        match condition {
            Expr::Nested(inner)
            | Expr::UnaryOp {
                op: UnaryOperator::Not,
                expr: inner,
            } => within(select, inner, found),
            Expr::BinaryOp {
                left,
                op: BinaryOperator::And | BinaryOperator::Or,
                right,
            } => {
                within(select, left, found);
                within(select, right, found);
            }
            Expr::In {
                target: InTarget::Subquery(_),
                ..
            } => found.push((select, condition)),
            _ => {}
        }
    }
    match body {
        SetExpr::Select(select) => {
            if let Some(selection) = &select.selection {
                within(select, selection, found);
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            in_tests(left, found);
            in_tests(right, found);
        }
        _ => {}
    }
}

/// Hands `each` every query of `node` that `depth` of its queries enclose,
/// until `each` breaks.
fn nested_queries<N: walk::Walk + ?Sized, B>(
    node: &N,
    depth: usize,
    each: impl FnMut(&Query) -> ControlFlow<B>,
) -> ControlFlow<B> {
    /// The walk's state, `entered` counting the queries it is inside.
    struct Nested<F> {
        depth: usize,
        entered: usize,
        each: F,
    }

    impl<B, F: FnMut(&Query) -> ControlFlow<B>> Visitor for Nested<F> {
        type Break = B;

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<B> {
            let outcome = if self.entered == self.depth {
                (self.each)(query)
            } else {
                ControlFlow::Continue(())
            };
            self.entered += 1;
            outcome
        }

        fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<B> {
            self.entered -= 1;
            ControlFlow::Continue(())
        }
    }

    walk(
        node,
        &mut Nested {
            depth,
            entered: 0,
            each,
        },
    )
}

/// The columns the column equalities among some filters hold equal, where
/// `=` holds only between identical values.
#[derive(Default)]
struct Equalities<'r> {
    /// Each column an equality names.
    columns: Vec<Node<'r>>,
    /// For each column, the index of one of its class nearer the column
    /// heading the class, or its own for the head.
    parents: Vec<usize>,
}

/// A column an equality names.
#[derive(PartialEq, Eq)]
enum Node<'r> {
    /// The column of this name of a `FROM` item.
    Column {
        factor: *const TableFactor,
        name: Cow<'r, str>,
    },
    /// The column of this name the `USING` joins of a `FROM` item merge.
    Merged {
        from: *const TableWithJoins,
        name: &'r str,
    },
}

impl<'r> Node<'r> {
    /// The column named `name` of the relation at `position` of `from`.
    fn at(from: &TableWithJoins, position: usize, name: &'r str) -> Self {
        Self::Column {
            factor: relation_at(from, position),
            name: Cow::Borrowed(name),
        }
    }

    /// The column named `name` of `factor`.
    fn of(factor: &TableFactor, name: &'r str) -> Self {
        Self::Column {
            factor,
            name: Cow::Borrowed(name),
        }
    }
}

impl<'r> Equalities<'r> {
    /// The classes the conditions `a.x = b.y`, `a.x IN (SELECT b.y …)` and
    /// `(a.x, a.z) IN (SELECT b.y, b.w …)` among `filters` form, the query
    /// of an `IN` as `found` reads it, and the pairs of `tested` form, with
    /// those the `USING` joins `resolver` reads form for the relation at
    /// `position` of its `FROM` item. A `USING` join holds the merged column
    /// equal to the column of each relation it merges whose row is present,
    /// and the column of its first join equal on both sides wherever that
    /// join drops rows of the relation.
    fn of<'x, DB: DatabaseLike>(
        resolver: &Resolver<'r, '_, '_, DB>,
        filters: &[(Clause, &'x Expr)],
        tested: &[(&'x Expr, &'x Expr)],
        position: usize,
        found: impl Fn(&'x Expr) -> Option<&'x Select>,
    ) -> Result<Self, LookupError> {
        let mut equalities = Self::default();
        let mut pairs = tested.to_vec();
        for &(_, filter) in filters {
            match unnest(filter) {
                Expr::In { .. } => {
                    if let Some(select) = found(filter) {
                        pairs.extend(carried_pairs(filter, select));
                    }
                }
                equality => pairs.extend(equated(equality)),
            }
        }
        for (left, right) in pairs {
            if let (Some((left, kind)), Some((right, other))) =
                (resolver.equated(left)?, resolver.equated(right)?)
                && kind == other
            {
                equalities.link(left, right);
            }
        }
        let from = resolver.from;
        for merge in resolver
            .merges
            .iter()
            .filter(|merge| ptr::eq(merge.from, from) && merge.identity.is_some())
        {
            if merge.sides.contains(&position) {
                equalities.link(merge.node(), Node::at(from, position, &merge.name));
            }
            for (index, &side) in merge.sides.iter().enumerate().skip(1) {
                if resolver.dropping(side - 1, position).is_some()
                    && merge.sides[1..index]
                        .iter()
                        .all(|earlier| resolver.keeps_left(earlier - 1))
                {
                    equalities.link(
                        resolver.column_node(merge.sides[0], &merge.name),
                        resolver.column_node(side, &merge.name),
                    );
                }
            }
        }
        Ok(equalities)
    }

    /// Joins, for each foreign key of a relation of `relations` onto the
    /// table another reads, the columns of each pair of the key the
    /// classes do not hold equal yet, once they hold equal pairs whose
    /// referenced columns cover a unique key of that table. The other row
    /// is then the one the key references, which holds the value of each
    /// column of the key in the column it references. Each relation reads
    /// every row of its stored table under its own column names.
    fn follow_keys<DB: DatabaseLike>(
        &mut self,
        truths: Truths<'r, DB>,
        relations: &[(&TableFactor, &'r DB::Table)],
    ) -> Result<(), LookupError> {
        let database = truths.database();
        let mut changed = true;
        while changed {
            changed = false;
            for &(host, host_table) in relations {
                for foreign_key in host_table.foreign_keys(database)? {
                    let referenced_table = foreign_key.referenced_table(database)?;
                    if !no_inheritors(database, referenced_table)? {
                        continue;
                    }
                    let pairs = key_pairs(database, foreign_key)?;
                    let keys = equality_keys(truths, referenced_table)?;
                    for &(referenced, _) in relations
                        .iter()
                        .filter(|(_, table)| ptr::eq(*table, referenced_table))
                    {
                        let held: Vec<bool> = pairs
                            .iter()
                            .map(|(host_column, referenced_column)| {
                                self.equal(
                                    &Node::of(host, host_column.column_name()),
                                    &Node::of(referenced, referenced_column.column_name()),
                                )
                            })
                            .collect();
                        let Some(bound) = pairs
                            .iter()
                            .zip(&held)
                            .find_map(|(&(host_column, _), &held)| held.then_some(host_column))
                        else {
                            continue;
                        };
                        let covered = |column: &&DB::Column| {
                            pairs
                                .iter()
                                .zip(&held)
                                .any(|(&(_, referenced_column), &held)| {
                                    held && referenced_column == *column
                                })
                        };
                        if !keys.iter().any(|key| key.iter().all(covered))
                            || !binds(truths, foreign_key, bound)?
                        {
                            continue;
                        }
                        for (&(host_column, referenced_column), held) in pairs.iter().zip(held) {
                            if !held && same_identity(database, host_column, referenced_column)? {
                                self.link(
                                    Node::of(host, host_column.column_name()),
                                    Node::of(referenced, referenced_column.column_name()),
                                );
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Joins the classes of `left` and `right`.
    fn link(&mut self, left: Node<'r>, right: Node<'r>) {
        let left = self.joined(left);
        let right = self.joined(right);
        self.parents[left] = right;
    }

    /// The head of the class of `column`, which forms a class of its own
    /// when no equality named it yet.
    fn joined(&mut self, column: Node<'r>) -> usize {
        let index = self.position(&column).unwrap_or_else(|| {
            self.parents.push(self.columns.len());
            self.columns.push(column);
            self.columns.len() - 1
        });
        self.head(index)
    }

    /// The index of `column`.
    fn position(&self, column: &Node<'_>) -> Option<usize> {
        self.columns.iter().position(|named| named == column)
    }

    /// Whether the classes hold `left` equal to `right`.
    fn equal(&self, left: &Node<'_>, right: &Node<'_>) -> bool {
        self.position(left)
            .zip(self.position(right))
            .is_some_and(|(left, right)| self.head(left) == self.head(right))
    }

    /// The head of the class of the column at `index`.
    fn head(&self, mut index: usize) -> usize {
        while self.parents[index] != index {
            index = self.parents[index];
        }
        index
    }

    /// The name of a column of `relation` held equal to `column`.
    fn of_relation(&self, column: &Node<'_>, relation: &TableFactor) -> Option<&str> {
        let class = self.head(self.position(column)?);
        self.columns
            .iter()
            .enumerate()
            .find_map(|(index, named)| match named {
                Node::Column { factor, name }
                    if ptr::eq(*factor, relation) && self.head(index) == class =>
                {
                    Some(name.as_ref())
                }
                _ => None,
            })
    }
}

/// A column the `USING` joins of one `FROM` item merge.
struct Merge {
    from: *const TableWithJoins,
    /// The name the joins merge.
    name: String,
    /// The index of the last join merging the name.
    last: usize,
    /// The positions of the relations the joins merge the column of, the
    /// one before the first join leading.
    sides: Vec<usize>,
    /// What `=` compares the merged values by, when every relation the
    /// joins merge is a stored table whose column compares by it and no
    /// `NATURAL` join merges more.
    identity: Option<Identity>,
}

impl Merge {
    /// The merged column.
    fn node(&self) -> Node<'_> {
        Node::Merged {
            from: self.from,
            name: &self.name,
        }
    }
}

/// Where a filter of a read stands.
#[derive(Clone, Copy)]
enum Clause {
    /// A condition of the outer rows.
    Held,
    /// The `WHERE` of the `SELECT`.
    Where,
    /// The `WHERE` of a query an `EXISTS` or `IN` of that `WHERE` finds a
    /// row of, or of the body of a `WITH` item or subquery of its `FROM`.
    Witness,
    /// An `ON` condition of the `FROM` item.
    On,
}

/// The filters of a `SELECT`, with the conditions held of its outer rows.
struct Filters<'e> {
    held: &'e [&'e Expr],
    /// Each value an `IN` tests against the rows of the `SELECT` with the
    /// column it projects for it, held equal as [`Reads::tested_pairs`]
    /// finds them.
    tested: Vec<(&'e Expr, &'e Expr)>,
    /// The conjuncts of the `WHERE`.
    filter: Vec<&'e Expr>,
    /// The conjuncts of the `WHERE` of each query an `EXISTS` or `IN` of
    /// the `WHERE` finds a row of, and of the body each relation of
    /// `sources` reads.
    witnessed: Vec<&'e Expr>,
    /// The relations of the `SELECT` reading a `WITH` item or subquery
    /// every row of which comes from a row of its body.
    sources: Vec<Source<'e>>,
    /// The `FROM` items of the `SELECT`.
    from: &'e [TableWithJoins],
    /// For each join of each item of `from`, whether the `WHERE` drops the
    /// rows it extends with nulls.
    rejected: Vec<Vec<bool>>,
    /// The columns the `USING` joins of the `SELECT` merge.
    merges: Vec<Merge>,
    /// The queries around the `SELECT` whose `WITH` holds items in reach.
    owners: Vec<&'e Query>,
}

impl Filters<'_> {
    /// The filters that drop rows of the relation at `position` of the
    /// `FROM` item `resolver` resolves, each with where it stands.
    fn dropping<'f, DB: DatabaseLike>(
        &'f self,
        resolver: &Resolver<'f, '_, '_, DB>,
        position: usize,
    ) -> Vec<(Clause, &'f Expr)> {
        self.held
            .iter()
            .map(|condition| (Clause::Held, *condition))
            .chain(
                self.filter
                    .iter()
                    .map(|condition| (Clause::Where, *condition)),
            )
            .chain(
                self.witnessed
                    .iter()
                    .map(|condition| (Clause::Witness, *condition)),
            )
            .chain(
                resolver
                    .joined_filter(position)
                    .map(|condition| (Clause::On, condition)),
            )
            .collect()
    }
}

/// What the filters of one relation of a `FROM` item state of its row.
struct Stated<'r, 'q, 'a, DB: DatabaseLike> {
    resolver: Resolver<'r, 'q, 'a, DB>,
    equalities: Equalities<'r>,
    /// The filters, over the stored names of the relation's columns, that
    /// evaluate alike for every role.
    conditions: Vec<Expr>,
    /// The other filters over those names, which may evaluate otherwise for
    /// a caller than for the owner. A row such a filter tests against the
    /// set of a function still meets the conditions the function draws the
    /// set under.
    caller_bound: Vec<Expr>,
    /// The rows of the function's own set the relation's row lies in, as
    /// [`Reads::item_members`] finds them, which hold whatever role reads.
    members: Vec<Expr>,
    /// Whether `conditions` states every conjunct of the `WHERE`.
    whole: bool,
}

/// The call of a function a policy tests a column against, as written,
/// with the rows the function draws from.
struct SetCall<'a, DB: DatabaseLike> {
    call: Function,
    /// Whether the call passes a literal for each input parameter.
    literals: bool,
    arms: Rc<Arms<'a, DB>>,
}

/// A function, by its address, with the rows it draws from.
type ReadArms<'a, DB> = (*const <DB as DatabaseLike>::Function, Rc<Arms<'a, DB>>);

/// An exhaustive arm of a set a joined row may stand in: the call, the
/// columns of the row the arm returns, the arm's table and the conditions
/// its rows meet for the call.
type JoinedArm<'s, 'b, 'a, DB> = (
    &'s Function,
    Vec<&'b str>,
    &'a <DB as DatabaseLike>::Table,
    Cow<'s, [Expr]>,
);

/// The exhaustive arms of `sets` over `table`, those reading a parameter
/// stated of the literal the call passes, whose every returned column one
/// of the `bound` equalities binds to a column of the joined row.
fn joined_arms<'s, 'b, 'a, DB: DatabaseLike>(
    sets: &'s [SetCall<'a, DB>],
    table: Option<&DB::Table>,
    bound: &[(&str, &'b str)],
) -> Vec<JoinedArm<'s, 'b, 'a, DB>> {
    let mut candidates = Vec::new();
    for set in sets {
        let arguments = set.literals.then(|| listed_arguments(&set.call)).flatten();
        for arm in set
            .arms
            .arms
            .iter()
            .filter(|arm| arm.exhaustive && Some(arm.drawn.table) == table)
        {
            let columns: Option<Vec<&str>> = arm
                .drawn
                .column_names()
                .into_iter()
                .map(|name| {
                    bound
                        .iter()
                        .find(|(column, _)| *column == name)
                        .map(|(_, row)| *row)
                })
                .collect();
            if let Some(columns) = columns
                && let Some(required) = arm.drawn.under(arguments.as_deref())
            {
                candidates.push((&set.call, columns, arm.drawn.table, required));
            }
        }
    }
    candidates
}

/// Resolves the columns the filters of the relations of one `FROM` item
/// name.
struct Resolver<'r, 'q, 'a, DB: DatabaseLike> {
    context: &'r ExpressionContext<'q, 'a, DB>,
    /// The columns the `USING` joins of the `SELECT` merge.
    merges: &'r [Merge],
    from: &'r TableWithJoins,
    /// For each join of `from`, whether the `WHERE` drops the rows it
    /// extends with nulls.
    rejected: &'r [bool],
    /// The relations of the `SELECT` reading a `WITH` item or subquery
    /// every row of which comes from a row of its body.
    sources: &'r [Source<'r>],
}

impl<'r, 'q, 'a, DB: DatabaseLike> Resolver<'r, 'q, 'a, DB> {
    /// The definition and binding of the column `reference` names. A column
    /// a source projects from a column reference is that column of the row
    /// its `SELECT` yields it from.
    fn reference(
        &self,
        reference: &Expr,
    ) -> Option<(ColumnDefinition<'r, 'q, 'a, DB>, ColumnBinding<'r>)> {
        let (definition, binding) = self.context.reference(reference).ok()??;
        if let Some(entry) = binding.entry()
            && let Some(source) = self
                .sources
                .iter()
                .find(|source| ptr::eq(source.relation, entry.factor()))
            && let Some(projected) = projection_at(source.body, entry.ordinal())
            && let Some(resolved) = self.context.reference(projected).ok().flatten()
        {
            return Some(resolved);
        }
        Some((definition, binding))
    }

    /// The conjuncts of the `ON` conditions of the `FROM` item that drop
    /// rows of its relation at `position`, counted from zero.
    fn joined_filter(&self, position: usize) -> impl Iterator<Item = &'r Expr> + '_ {
        (0..self.from.joins.len())
            .filter_map(move |index| match self.dropping(index, position) {
                Some(JoinConstraint::On(condition)) => Some(condition),
                _ => None,
            })
            .flat_map(conjuncts)
    }

    /// The constraint of the join at `index` of the `FROM` item when it
    /// drops rows of its relation at `position`. An inner join drops rows of
    /// the relations up to the one it joins, a left join of the one it joins
    /// and a right join of those before it. An outer join whose rows
    /// extended with nulls the `WHERE` drops acts as an inner join.
    fn dropping(&self, index: usize, position: usize) -> Option<&'r JoinConstraint> {
        let joined = index + 1;
        match &self.from.joins[index].join_operator {
            JoinOperator::Join(constraint) | JoinOperator::Inner(constraint)
                if position <= joined =>
            {
                Some(constraint)
            }
            JoinOperator::Left(constraint)
            | JoinOperator::LeftOuter(constraint)
            | JoinOperator::Right(constraint)
            | JoinOperator::RightOuter(constraint)
                if self.rejected[index] && position <= joined =>
            {
                Some(constraint)
            }
            JoinOperator::Left(constraint) | JoinOperator::LeftOuter(constraint)
                if position == joined =>
            {
                Some(constraint)
            }
            JoinOperator::Right(constraint) | JoinOperator::RightOuter(constraint)
                if position < joined =>
            {
                Some(constraint)
            }
            _ => None,
        }
    }

    /// Whether the join at `index` of the `FROM` item yields, on each row,
    /// the value its left side holds in a column a `USING` merges.
    fn keeps_left(&self, index: usize) -> bool {
        match self.from.joins[index].join_operator {
            JoinOperator::Join(_)
            | JoinOperator::Inner(_)
            | JoinOperator::Left(_)
            | JoinOperator::LeftOuter(_) => true,
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => self.rejected[index],
            _ => false,
        }
    }

    /// The column named `name` of the relation at `position` of the `FROM`
    /// item, for a source the column of the row of its body it comes from.
    fn column_node(&self, position: usize, name: &'r str) -> Node<'r> {
        let relation = relation_at(self.from, position);
        self.sources
            .iter()
            .find(|source| ptr::eq(source.relation, relation))
            .and_then(|source| source.column(self.context, name))
            .and_then(|(_, binding)| self.node(&binding))
            .unwrap_or_else(|| Node::at(self.from, position, name))
    }

    /// The column a `USING` join of the `SELECT` merged that `binding`
    /// reached.
    fn merge(&self, binding: &ColumnBinding<'_>) -> Option<&'r Merge> {
        let found = binding.merge()?;
        let (name, quoted) = binding.exposed()?;
        let name = normalize_identifier(name, quoted);
        self.merges.iter().find(|merge| {
            ptr::eq(merge.from, found.from()) && merge.last == found.join() && merge.name == name
        })
    }

    /// The column `binding` reached.
    fn node(&self, binding: &ColumnBinding<'r>) -> Option<Node<'r>> {
        if let Some(merge) = self.merge(binding) {
            return Some(merge.node());
        }
        let (entry, (name, quoted)) = (binding.entry()?, binding.exposed()?);
        Some(Node::Column {
            factor: entry.factor(),
            name: normalize_identifier(name, quoted),
        })
    }

    /// The column `side` names, with what `=` compares its values by, or
    /// `None` when two equal values of it may differ.
    fn equated(&self, side: &Expr) -> Result<Option<(Node<'r>, Cow<'r, Identity>)>, LookupError> {
        let Some((definition, binding)) = self.reference(unnest(side)) else {
            return Ok(None);
        };
        let identity = match (self.merge(&binding), definition) {
            (Some(merge), _) => merge.identity.as_ref().map(Cow::Borrowed),
            (
                None,
                ColumnDefinition::Base {
                    column, database, ..
                },
            ) => identity(column, database)?.map(Cow::Owned),
            _ => None,
        };
        Ok(identity
            .zip(self.node(&binding))
            .map(|(identity, node)| (node, identity)))
    }
}

/// The `SELECT`s of a function body each of whose rows reaches the
/// function's result holding the columns it projects, unchanged, and the
/// `WITH` items each of whose rows reaches it whole.
#[derive(Default)]
struct Lineage {
    /// `f($1, …)` calling the function with its own arguments, `None` when
    /// calls need not agree on the set it returns.
    member: Option<Function>,
    selects: Vec<*const Select>,
    /// The bodies of the items whose columns reach the result in order.
    items: Vec<*const Query>,
}

impl Lineage {
    /// The lineage of `query`, the body of `function`. A `SECURITY DEFINER`
    /// function that is not `VOLATILE` returns the same set to a caller as to
    /// a policy calling it with the same arguments.
    fn of<F: FunctionLike>(function: &F, query: &Query) -> Self {
        let member = (function.security_mode() == FunctionSecurity::Definer
            && function.volatility() != FunctionBehavior::Volatile
            && function.returns_set())
        .then(|| member(function))
        .flatten();
        let mut carried = Carried::default();
        if member.is_some() {
            carried.query(query);
        }
        Self {
            member,
            selects: carried.selects,
            items: carried.followed,
        }
    }

    /// `f($1, …)` when every row of the `WITH` item whose body is `body`
    /// is a row of the set it returns.
    fn holding(&self, body: &Query) -> Option<&Function> {
        self.member
            .as_ref()
            .filter(|_| self.items.iter().any(|item| ptr::eq(*item, body)))
    }

    /// The columns of the projection, as [`in_set`] tests them against the
    /// set of `f($1, …)`, when `select` belongs to the lineage and `own`
    /// names the stored column of each.
    fn membership(&self, select: &Select, own: impl Fn(&Expr) -> Option<String>) -> Option<Expr> {
        let call = self.member.as_ref()?;
        if !self.selects.iter().any(|carried| ptr::eq(*carried, select)) {
            return None;
        }
        let columns = carried_row(select)?
            .into_iter()
            .map(|(projected, _)| own(projected))
            .collect::<Option<Vec<_>>>()?;
        Some(in_set(&columns, call))
    }
}

/// `"column" IN (SELECT call)`, testing one column against the set `call`
/// yields, or `("first", …) IN (SELECT * FROM call)`, testing the row of
/// several columns against the rows it yields.
fn in_set<S: AsRef<str>>(columns: &[S], call: &Function) -> Expr {
    let quoted = |column: &S| Expr::Identifier(Ident::with_quote('"', column.as_ref()));
    let (tested, query) = match columns {
        [column] => (quoted(column), format!("SELECT {call}")),
        _ => (
            Expr::Tuple(columns.iter().map(quoted).collect()),
            format!("SELECT * FROM {call}"),
        ),
    };
    let query = Parser::new(&PostgreSqlDialect {})
        .try_with_sql(&query)
        .and_then(|mut parser| parser.parse_query())
        .expect("a call of a stored function parses back as a query");
    Expr::In {
        expr: Box::new(tested),
        target: InTarget::Subquery(query),
        negated: false,
        global: false,
    }
}

/// Adds to `found` the operands of the `AND` chain of `expression`, through
/// parentheses, so that each is a condition of its own.
fn split_conjuncts(expression: Expr, found: &mut Vec<Expr>) {
    match expression {
        Expr::Nested(inner) => split_conjuncts(*inner, found),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            split_conjuncts(*left, found);
            split_conjuncts(*right, found);
        }
        other => found.push(other),
    }
}

/// Adds `membership` to `memberships` unless already there.
fn add_membership(memberships: &mut Vec<Expr>, membership: Expr) {
    if !memberships.contains(&membership) {
        memberships.push(membership);
    }
}

/// The column of `table` whose stored name is `name`.
fn column_named<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    name: &str,
) -> Result<Option<&'db DB::Column>, LookupError> {
    table.column(name, database, IdentifierCase::AsWritten)
}

/// Whether `condition` reads an input parameter, written `$n`.
fn reads_parameter(condition: &Expr) -> bool {
    walk_expressions(condition, |expression| {
        if let Expr::Value(value) = expression
            && matches!(value.value, Value::Placeholder(_))
        {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

/// The stored table or view `name` reads on `path`, under its
/// schema-qualified stored name, `None` for any other relation, one that
/// fails to resolve or a view with an output column left unnamed.
fn stored_relation_named<DB: DatabaseLike>(
    database: &DB,
    name: &ObjectName,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Option<StoredRelation> {
    match stored_relation(database, name, path).ok()?? {
        Relation::Table(table) => Some(StoredRelation {
            name: qualified_name(database, table),
            columns: table
                .columns(database)
                .ok()?
                .map(|column| column.column_name().to_owned())
                .collect(),
        }),
        Relation::View(view) => Some(StoredRelation {
            name: qualified(
                &schema_of(database, view.stored_view_schema()),
                &view.stored_view_name(),
            ),
            columns: view_column_names(database, view).ok()??,
        }),
        _ => None,
    }
}

/// The schema-qualified stored name of `table`, quoted.
fn qualified_name<DB: DatabaseLike>(database: &DB, table: &DB::Table) -> ObjectName {
    qualified(
        &schema_of(database, table.stored_table_schema()),
        &table.stored_table_name(),
    )
}

/// `"schema"."name"`.
fn qualified(schema: &str, name: &str) -> ObjectName {
    ObjectName::from(vec![
        Ident::with_quote('"', schema),
        Ident::with_quote('"', name),
    ])
}

/// `column = 'label'`, the case of one label of an enum column.
fn labelled(column: &str, label: String) -> Expr {
    Expr::BinaryOp {
        left: Box::new(Expr::Identifier(Ident::with_quote('"', column))),
        op: BinaryOperator::Eq,
        right: Box::new(Expr::Value(Value::SingleQuotedString(label).into())),
    }
}

/// The labels of the enum type of `column`, or `None` when its type, or the
/// base type of its domain, is no enum.
fn enum_labels<DB: DatabaseLike>(database: &DB, column: &DB::Column) -> Option<Vec<String>> {
    let declared = column.data_type(database);
    let data_type = declared.base_type(database).unwrap_or(declared);
    data_type
        .enumeration(database)
        .filter(|enumeration| enumeration.kind() == EnumerationKind::Enum)
        .map(|enumeration| {
            enumeration
                .into_members()
                .map(|member| member.label().to_owned())
                .collect()
        })
}

/// The stored names of the columns of the tested row `expression` names,
/// bare or, inside a subquery, through `"0"`, as [`renamed`] names them.
fn row_columns(expression: &Expr) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let _ = walk_expressions(expression, |node| {
        let name = match node {
            Expr::Identifier(_) => stored_name(node),
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [row, _] if row.value == "0" => stored_name(node),
                _ => None,
            },
            _ => None,
        };
        if let Some(name) = name
            && !names.iter().any(|seen| *seen == name)
        {
            names.push(name.into_owned());
        }
        ControlFlow::<()>::Continue(())
    });
    names
}

/// Whether a subquery of `expression` reads the tested row, which
/// [`renamed`] names through `"0"` there.
fn reads_row_in_subquery(expression: &Expr) -> bool {
    walk_expressions(expression, |node| match node {
        Expr::CompoundIdentifier(parts)
            if matches!(parts.as_slice(), [row, _] if row.value == "0") =>
        {
            ControlFlow::Break(())
        }
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// The stored names of the bare columns the rows `expression` tests against
/// a subquery hold.
fn tuple_columns(expression: &Expr) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let _ = walk_expressions(expression, |node| {
        if let Expr::In {
            expr,
            target: InTarget::Subquery(_),
            ..
        } = node
            && let Expr::Tuple(values) = unnest(expr)
        {
            for value in values {
                if let Expr::Identifier(_) = unnest(value)
                    && let Some(name) = stored_name(value)
                    && !names.iter().any(|seen| *seen == name)
                {
                    names.push(name.into_owned());
                }
            }
        }
        ControlFlow::<()>::Continue(())
    });
    names
}

/// `expression` with each bare column of a row it tests against a subquery
/// that `fixed` holds a label for written as that label.
fn labelled_rows(expression: &Expr, fixed: &[(&str, &str)]) -> Expr {
    let mut written = expression.clone();
    if fixed.is_empty() {
        return written;
    }
    let _ = walk_expressions_mut(&mut written, |node| {
        if let Expr::In {
            expr,
            target: InTarget::Subquery(_),
            ..
        } = node
            && let Expr::Tuple(values) = expr.as_mut()
        {
            for value in values {
                if let Expr::Identifier(_) = value
                    && let Some(name) = stored_name(value)
                    && let Some((_, label)) = fixed.iter().find(|(column, _)| *column == name)
                {
                    *value = Expr::Value(Value::SingleQuotedString((*label).to_owned()).into());
                }
            }
        }
        ControlFlow::<()>::Continue(())
    });
    written
}

/// Pushes onto `tests` each test `expression` makes through `AND`, `OR` and
/// `NOT` that reads a subquery or no column of the row, as [`opaque_test`]
/// writes it, once.
fn opaque_tests(expression: &Expr, tests: &mut Vec<Expr>) {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => opaque_tests(inner, tests),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And | BinaryOperator::Or,
            right,
        } => {
            opaque_tests(left, tests);
            opaque_tests(right, tests);
        }
        _ => {
            if let Some(test) = opaque_test(expression)
                && !tests.contains(&test)
            {
                tests.push(test);
            }
        }
    }
}

/// `test` when it reads a subquery or no column of the row, which one row
/// evaluates alike wherever it is written, with `x = ANY (ARRAY(query))`
/// written as `x IN (query)`, which takes the same value.
fn opaque_test(test: &Expr) -> Option<Expr> {
    if matches!(test, Expr::Value(_)) || (!holds_subquery(test) && !row_columns(test).is_empty()) {
        return None;
    }
    if let Expr::AnyOp {
        left,
        compare_op: BinaryOperator::Eq,
        right,
        is_some: false,
    } = test
        && let Expr::Function(function) = unnest(right)
        && function.name.to_string().eq_ignore_ascii_case("array")
        && let FunctionArguments::Subquery(query) = &function.args
    {
        return Some(Expr::In {
            expr: left.clone(),
            target: InTarget::Subquery(query.clone()),
            negated: false,
            global: false,
        });
    }
    Some(test.clone())
}

/// `expression` with each test of `taken` it makes through `AND`, `OR` and
/// `NOT`, as [`opaque_test`] writes it, written as the value it takes, `None`
/// standing for `NULL`, and each connective that values settle folded as
/// PostgreSQL evaluates it.
fn settled(expression: &Expr, taken: &[(&Expr, Option<bool>)]) -> Expr {
    let value = |value: Option<bool>| {
        Expr::Value(
            match value {
                Some(value) => Value::Boolean(value),
                None => Value::Null,
            }
            .into(),
        )
    };
    match expression {
        Expr::Nested(inner) => {
            let inner = settled(inner, taken);
            match truth_value(&inner) {
                Some(_) => inner,
                None => Expr::Nested(Box::new(inner)),
            }
        }
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => {
            let inner = settled(inner, taken);
            match truth_value(&inner) {
                Some(held) => value(held.map(|held| !held)),
                None => Expr::UnaryOp {
                    op: UnaryOperator::Not,
                    expr: Box::new(inner),
                },
            }
        }
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } => {
            let (left, right) = (settled(left, taken), settled(right, taken));
            let and = *op == BinaryOperator::And;
            match (truth_value(&left), truth_value(&right)) {
                (Some(Some(held)), _) | (_, Some(Some(held))) if held != and => value(Some(held)),
                (Some(Some(_)), _) => right,
                (_, Some(Some(_))) => left,
                (Some(None), Some(None)) => value(None),
                _ => Expr::BinaryOp {
                    left: Box::new(left),
                    op: op.clone(),
                    right: Box::new(right),
                },
            }
        }
        _ => opaque_test(expression)
            .and_then(|test| taken.iter().find(|(written, _)| **written == test))
            .map_or_else(|| expression.clone(), |&(_, held)| value(held)),
    }
}

/// The value `expression` is written as, `Some(None)` for `NULL`, when it is
/// a boolean or `NULL` literal.
#[expect(
    clippy::option_option,
    reason = "the inner option is the SQL truth value, `None` standing for `NULL`, as the values tests take are"
)]
fn truth_value(expression: &Expr) -> Option<Option<bool>> {
    match expression {
        Expr::Value(ValueWithSpan {
            value: Value::Boolean(held),
            ..
        }) => Some(Some(*held)),
        Expr::Value(ValueWithSpan {
            value: Value::Null, ..
        }) => Some(None),
        _ => None,
    }
}

/// Pushes onto `sets` each test of a row against a set `expression` makes
/// outside any `NOT`, through `AND` and `OR`, with the row and the set as
/// [`membership`] reads them.
fn tested_sets<'e>(expression: &'e Expr, sets: &mut Vec<TestedSet<'e>>) {
    match unnest(expression) {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And | BinaryOperator::Or,
            right,
        } => {
            tested_sets(left, sets);
            tested_sets(right, sets);
        }
        tested => sets.extend(membership(tested).map(|(row, members)| (tested, row, members))),
    }
}

/// A test of a row against a set, the row it tests and the set's members,
/// as [`tested_sets`] finds them.
type TestedSet<'e> = (&'e Expr, &'e [Expr], Cow<'e, Expr>);

/// `expression` with each test of a row against a set it makes outside any
/// `NOT`, through `AND` and `OR`, written against the set of one of `sets`
/// testing a row as wide, of the same form, that holds every value its own
/// set yields. The rows meeting `expression` then meet what it is written
/// as.
fn widened<C: Columns<Error = LookupError>>(
    columns: &C,
    expression: Expr,
    sets: &[TestedSet<'_>],
) -> Result<Expr, LookupError> {
    Ok(match expression {
        Expr::Nested(inner) => Expr::Nested(Box::new(widened(columns, *inner, sets)?)),
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } => Expr::BinaryOp {
            left: Box::new(widened(columns, *left, sets)?),
            op,
            right: Box::new(widened(columns, *right, sets)?),
        },
        tested => {
            let Some((row, members)) = membership(&tested) else {
                return Ok(tested);
            };
            for (set, wider_row, wider) in sets {
                if row.len() != wider_row.len()
                    || members == *wider
                    || !is_within(columns, &members, wider)?
                {
                    continue;
                }
                let mut written = tested.clone();
                match (&mut written, *set) {
                    (
                        Expr::In { target, .. },
                        Expr::In {
                            target: wider @ InTarget::Subquery(_),
                            negated: false,
                            ..
                        },
                    ) => *target = wider.clone(),
                    (
                        Expr::AnyOp { right, .. },
                        Expr::AnyOp {
                            right: wider,
                            compare_op: BinaryOperator::Eq,
                            ..
                        },
                    ) => right.clone_from(wider),
                    _ => continue,
                }
                return Ok(written);
            }
            tested
        }
    })
}

/// `condition`, stated of the tested row, with each column of the row that
/// `fixed` holds a literal for written as that literal. The row holds those
/// values, and `=` on each such column compares by identity, so the
/// condition holds of it exactly as written.
fn fixed_in<'e>(condition: &'e Expr, fixed: &[(Cow<'_, str>, &Expr)]) -> Cow<'e, Expr> {
    if fixed.is_empty() {
        return Cow::Borrowed(condition);
    }
    let mut written = condition.clone();
    let mut changed = false;
    let _ = walk_expressions_mut(&mut written, |expression| {
        let column = match expression {
            Expr::Identifier(column) => column,
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [row, column] if row.value == "0" => column,
                _ => return ControlFlow::<()>::Continue(()),
            },
            _ => return ControlFlow::Continue(()),
        };
        if let Some((_, value)) = fixed.iter().find(|(name, _)| *name == column.value) {
            *expression = Expr::clone(value);
            changed = true;
        }
        ControlFlow::Continue(())
    });
    if changed {
        Cow::Owned(written)
    } else {
        Cow::Borrowed(condition)
    }
}

/// What each step of `walk` keeps of a row of `table`, or `None` unless a
/// key of the edge table binds the column each step starts from onto `key`,
/// so that each value a step starts from is the `key` of a row of `table`.
/// A step keeps a column when keys binding the column it starts from and
/// the column it reaches onto `key` both hold one column of the edge equal
/// to it. A step reaching `key` of `table` itself reaches the edge row,
/// which holds each of its columns.
fn kept_columns<'a, DB: DatabaseLike>(
    confinement: &Confinement<'a, DB>,
    walk: &Walk<'a, DB>,
    table: &DB::Table,
    key: &DB::Column,
) -> Result<Option<KeptColumns<'a, DB>>, LookupError> {
    let database = confinement.database;
    let mut started = false;
    let mut starts = Vec::new();
    let mut reaches = Vec::new();
    let mut parent = Vec::new();
    let over_table = ptr::eq(walk.edge, table) && walk.to == key;
    if over_table {
        reaches.extend(walk.edge.columns(database)?.map(|column| (column, column)));
    }
    for foreign_key in walk.edge.foreign_keys(database)? {
        if !ptr::eq(foreign_key.referenced_table(database)?, table) {
            continue;
        }
        let pairs = key_pairs(database, foreign_key)?;
        for (end, held) in [(walk.from, &mut starts), (walk.to, &mut reaches)] {
            if pairs
                .iter()
                .any(|&(host, referenced)| host == end && referenced == key)
                && confinement.binds(foreign_key, end)?
            {
                started |= end == walk.from;
                held.extend(pairs.iter().copied().filter(|&(host, _)| host != end));
                if over_table && end == walk.from {
                    parent.extend(pairs.iter().map(|&(host, referenced)| (referenced, host)));
                }
            }
        }
    }
    let mut columns = Vec::new();
    for pair @ (_, column) in reaches {
        if starts.contains(&pair) && !columns.contains(&column) {
            columns.push(column);
        }
    }
    Ok(started.then_some(KeptColumns { columns, parent }))
}

/// What each step of a walk keeps of a row, as [`kept_columns`] finds it.
struct KeptColumns<'a, DB: DatabaseLike> {
    /// The columns of the row besides its key that each step keeps.
    columns: Vec<&'a DB::Column>,
    /// Where the walk steps over rows of the table itself to their key,
    /// each column of the row a step starts from paired with the column of
    /// the row it reaches holding the same value, empty otherwise.
    parent: Vec<(&'a DB::Column, &'a DB::Column)>,
}

/// `condition`, stated of the columns of one row, stated of another row
/// whose second column of each of `pairs` holds the value the first holds
/// in the first row, or `None` when it names a column of the row no pair
/// holds.
fn paired_condition<DB: DatabaseLike>(
    condition: &Expr,
    pairs: &[(&DB::Column, &DB::Column)],
) -> Option<Expr> {
    let mut written = condition.clone();
    let mut unpaired = false;
    let _ = walk_expressions_mut(&mut written, |node| {
        let (row, column) = match &*node {
            Expr::Identifier(column) => (None, column),
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [row, column] if row.value == "0" => (Some(row.clone()), column),
                _ => return ControlFlow::<()>::Continue(()),
            },
            _ => return ControlFlow::Continue(()),
        };
        let name = normalize_identifier(&column.value, column.quote_style.is_some()).into_owned();
        match pairs
            .iter()
            .find(|(from, _)| from.stored_column_name() == name.as_str())
        {
            Some((_, to)) => {
                let column = Ident::with_quote('"', to.column_name());
                *node = match row {
                    Some(row) => Expr::CompoundIdentifier(vec![row, column]),
                    None => Expr::Identifier(column),
                };
            }
            None => unpaired = true,
        }
        ControlFlow::Continue(())
    });
    (!unpaired).then_some(written)
}

/// The table and its unique column whose values `walk` holds, as `tested`
/// of a row of `table` holds them, with the columns of `table` paired with
/// the columns of the walked row holding the same values. That table is
/// `table` itself, `tested` its key, or the one a foreign key binds `tested`
/// onto, its columns paired by the key. `None` when neither table is
/// walked.
fn walked_key<'a, DB: DatabaseLike>(
    confinement: &Confinement<'a, DB>,
    walk: &Walk<'a, DB>,
    table: &'a DB::Table,
    tested: &'a DB::Column,
) -> Result<Option<KeptRow<'a, DB>>, LookupError> {
    let database = confinement.database;
    if unique_within(confinement.truths, table, slice::from_ref(&tested))?
        && let Some(kept) = kept_columns(confinement, walk, table, tested)?
    {
        return Ok(Some(KeptRow {
            table,
            key: tested,
            kept: kept
                .columns
                .into_iter()
                .map(|column| (column, column))
                .collect(),
            bound: table
                .columns(database)?
                .map(|column| (column, column))
                .collect(),
            parent: kept.parent,
        }));
    }
    for foreign_key in table.foreign_keys(database)? {
        let referenced = foreign_key.referenced_table(database)?;
        let pairs = key_pairs(database, foreign_key)?;
        let Some(&(_, key)) = pairs.iter().find(|&&(host, _)| host == tested) else {
            continue;
        };
        if !confinement.binds(foreign_key, tested)?
            || !unique_within(confinement.truths, referenced, slice::from_ref(&key))?
        {
            continue;
        }
        let Some(kept) = kept_columns(confinement, walk, referenced, key)? else {
            continue;
        };
        return Ok(Some(KeptRow {
            table: referenced,
            key,
            kept: pairs
                .iter()
                .copied()
                .filter(|&(host, column)| host != tested && kept.columns.contains(&column))
                .collect(),
            bound: pairs,
            parent: kept.parent,
        }));
    }
    Ok(None)
}

/// The rows a walk holds the keys of, as [`walked_key`] finds them for a
/// tested row.
struct KeptRow<'a, DB: DatabaseLike> {
    /// The table of the walked rows.
    table: &'a DB::Table,
    /// The unique column of `table` whose values the walk holds.
    key: &'a DB::Column,
    /// Each column of the tested row paired with the column of the seed row
    /// the walked row is reached from holding the same value, which each
    /// step keeps.
    kept: Vec<(&'a DB::Column, &'a DB::Column)>,
    /// Each column of the tested row paired with the column of the walked
    /// row holding the same value.
    bound: Vec<(&'a DB::Column, &'a DB::Column)>,
    /// The pairs [`KeptColumns::parent`] holds for `table`.
    parent: Vec<(&'a DB::Column, &'a DB::Column)>,
}

/// `tested IN (…)`, testing the column `tested` of a row against the values
/// `walk` reaches from the `key` of each row of `table` meeting `part`,
/// through a recursive `WITH` item stepping over rows of the edge meeting
/// `filter`, that [`walked_test`] reads back. `None` when a subquery of
/// `filter` reads a column of the edge row, which the item reads under
/// another name.
fn walked_from<DB: DatabaseLike>(
    database: &DB,
    tested: &DB::Column,
    table: &DB::Table,
    key: &DB::Column,
    walk: &Walk<'_, DB>,
    filter: &[Expr],
    part: &[Expr],
) -> Option<Expr> {
    let quoted = |column: &DB::Column| Ident::with_quote('"', column.column_name());
    let (tested, key, from, to) = (
        quoted(tested),
        quoted(key),
        quoted(walk.from),
        quoted(walk.to),
    );
    let filter = if filter.is_empty() {
        String::new()
    } else {
        let filter = filter
            .iter()
            .map(|condition| {
                requalified(
                    condition,
                    |reference| match reference {
                        Expr::Identifier(column) => Some(Expr::CompoundIdentifier(vec![
                            Ident::with_quote('"', "1.edge"),
                            column.clone(),
                        ])),
                        _ => None,
                    },
                    |relation| relation.value == "0",
                )
            })
            .collect::<Option<Vec<_>>>()?;
        format!(" WHERE {}", written_conjunction(&filter))
    };
    Parser::new(&PostgreSqlDialect {})
        .try_with_sql(&format!(
            "{tested} IN (WITH RECURSIVE {WALK} ({key}) AS (SELECT {key} FROM {seeds} WHERE {part} \
             UNION SELECT \"1.edge\".{to} FROM {WALK} JOIN {edge} AS \"1.edge\" \
             ON \"1.edge\".{from} = {WALK}.{key}{filter}) SELECT {WALK}.{key} FROM {WALK})",
            seeds = qualified_name(database, table),
            edge = qualified_name(database, walk.edge),
            part = written_conjunction(part),
        ))
        .and_then(|mut parser| parser.parse_expr())
        .ok()
}

/// The name of the `WITH` item [`walked_from`] writes, one no relation a
/// subquery of a renamed condition reads holds.
const WALK: &str = "\"0.walk\"";

/// How many times [`Reads::admits_by_cases`] splits the cases it reads in
/// turn, deep enough for the alternatives a walk gives through a helper
/// that extends it by one step, each split again by the label of the row.
const CASE_SPLITS: usize = 3;

/// How many cases [`Body::entails`] reads at most, enough for two enum
/// columns of a handful of labels each.
const ENTAILED_CASES: usize = 64;

/// `conditions` written joined by `AND`, each in parentheses so that an `OR`
/// among them keeps its operands, or `TRUE` for none.
fn written_conjunction(conditions: &[Expr]) -> String {
    if conditions.is_empty() {
        return "TRUE".to_owned();
    }
    conditions
        .iter()
        .map(|condition| format!("({})", written(condition)))
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// `expression` written as SQL with each operand in parentheses whose
/// operator binds less tightly than the one applied to it, so that the text
/// parses back as `expression` also where it was built without them.
fn written(expression: &Expr) -> String {
    let connective = |operand: &Expr| {
        matches!(
            operand,
            Expr::BinaryOp {
                op: BinaryOperator::And | BinaryOperator::Or,
                ..
            }
        )
    };
    let nest = |operand: &mut Box<Expr>| {
        let inner = mem::replace(operand.as_mut(), Expr::Value(Value::Null.into()));
        **operand = Expr::Nested(Box::new(inner));
    };
    let mut grouped = expression.clone();
    let _ = walk_expressions_mut(&mut grouped, |node| {
        match node {
            Expr::BinaryOp { left, op, right } => {
                for operand in [left, right] {
                    let loose = match op {
                        BinaryOperator::And => matches!(
                            operand.as_ref(),
                            Expr::BinaryOp {
                                op: BinaryOperator::Or,
                                ..
                            }
                        ),
                        BinaryOperator::Or => false,
                        _ => connective(operand),
                    };
                    if loose {
                        nest(operand);
                    }
                }
            }
            Expr::UnaryOp {
                op: UnaryOperator::Not,
                expr,
            } if connective(expr) => nest(expr),
            Expr::IsNull { expr, .. }
            | Expr::IsNotNull { expr, .. }
            | Expr::IsTrue(expr)
            | Expr::IsNotTrue(expr)
            | Expr::IsFalse(expr)
            | Expr::IsNotFalse(expr)
            | Expr::IsUnknown(expr)
            | Expr::IsNotUnknown(expr)
                if matches!(expr.as_ref(), Expr::BinaryOp { .. }) =>
            {
                nest(expr);
            }
            _ => {}
        }
        ControlFlow::<Infallible>::Continue(())
    });
    grouped.to_string()
}

/// A test [`walked_from`] writes, with the tested column, the relation its
/// seed reads, the column the seed yields, the seed's filter, the step and
/// what the step states of the edge row, as [`edge_conditions`] reads it.
struct Walked<'e> {
    column: &'e Ident,
    seeds: &'e TableFactor,
    key: &'e Ident,
    part: Option<&'e Expr>,
    stepped: Stepped<'e>,
    filter: Vec<Expr>,
}

/// `condition` as the test [`walked_from`] writes.
fn walked_test(condition: &Expr) -> Option<Walked<'_>> {
    let Expr::In {
        expr,
        target: InTarget::Subquery(query),
        negated: false,
        ..
    } = unnest(condition)
    else {
        return None;
    };
    let Expr::Identifier(column) = unnest(expr) else {
        return None;
    };
    let with = query.with.as_ref().filter(|with| with.recursive)?;
    let ([item], SetExpr::Select(select)) = (with.cte_tables.as_slice(), query.body.as_ref())
    else {
        return None;
    };
    let ([walked], [from]) = (item.alias.columns.as_slice(), select.from.as_slice()) else {
        return None;
    };
    let (_, parts) = carried_column(select)?;
    if format!("{}", item.alias.name) != WALK
        || query.order_by.is_some()
        || !query.locks.is_empty()
        || !limits_nothing(query)
        || select.selection.is_some()
        || !from.joins.is_empty()
        || !matches!(&from.relation, TableFactor::Table { name, alias: None, args: None, .. }
            if matches!(name.0.as_slice(), [ObjectNamePart::Identifier(written)]
                if same_name(written, &item.alias.name)))
        || !names(parts, &item.alias.name, &walked.name)
    {
        return None;
    }
    let stepped = stepped(item)?;
    let filter = match stepped.selection {
        Some(selection) => edge_conditions(selection, &relation_name(stepped.edge)?)?,
        None => Vec::new(),
    };
    let SetExpr::Select(seed) = stepped.seed else {
        return None;
    };
    let ([seeds], (_, [key])) = (seed.from.as_slice(), carried_column(seed)?) else {
        return None;
    };
    seeds.joins.is_empty().then_some(Walked {
        column,
        seeds: &seeds.relation,
        key,
        part: seed.selection.as_ref(),
        stepped,
        filter,
    })
}

/// Whether `columns` hold a unique key of `table`, so that at most one row
/// holds the values they take.
fn unique_within<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    columns: &[&DB::Column],
) -> Result<bool, LookupError> {
    let database = truths.database();
    Ok(no_inheritors(database, table)?
        && equality_keys(truths, table)?
            .iter()
            .any(|key| key.iter().all(|column| columns.contains(column))))
}

/// The `conditions` the row `drawn` meets that hold of the row of `table`
/// whose `columns` equal, position by position, the `sources` columns of
/// the row drawn, over the columns of `table`. When `sources` are `columns`
/// and hold a unique key of `table`, the row drawn is that row and each
/// condition holds of it. Otherwise a condition reading only sources that
/// `=` compares by the identity of the column in their position holds of
/// those columns. When `columns` hold a unique key of
/// `table`, a foreign key of the drawn row that binds it and maps each
/// source onto its column carries those on each column it maps onto one
/// compared alike.
fn carried_conditions<'a, DB: DatabaseLike>(
    confinement: &Confinement<'a, DB>,
    drawn: &Drawn<'a, DB>,
    conditions: &[Expr],
    table: &DB::Table,
    columns: &[&DB::Column],
) -> Result<Vec<Expr>, LookupError> {
    let database = confinement.database;
    let sources = drawn.columns.as_slice();
    let unique = unique_within(confinement.truths, table, columns)?;
    if unique && sources == columns {
        return Ok(conditions.to_vec());
    }
    let mut renames: Vec<(&str, &str)> = Vec::new();
    for (source, column) in sources.iter().zip(columns) {
        if same_identity(database, source, column)? {
            renames.push((source.column_name(), column.column_name()));
        }
    }
    if unique {
        for foreign_key in drawn.table.foreign_keys(database)? {
            if !ptr::eq(foreign_key.referenced_table(database)?, table) {
                continue;
            }
            let mut bound = false;
            for source in sources {
                bound = bound || confinement.binds(foreign_key, source)?;
            }
            if !bound {
                continue;
            }
            let pairs = key_pairs(database, foreign_key)?;
            if !sources.iter().zip(columns).all(|(source, column)| {
                pairs
                    .iter()
                    .any(|(host, referenced)| host == source && referenced == column)
            }) {
                continue;
            }
            for (host, referenced) in pairs {
                if same_identity(database, host, referenced)? {
                    renames.push((host.column_name(), referenced.column_name()));
                }
            }
        }
    }
    Ok(conditions
        .iter()
        .filter_map(|condition| {
            renamed(
                condition,
                |reference| {
                    let name = stored_name(reference)?;
                    renames
                        .iter()
                        .find(|(from, _)| *from == name)
                        .map(|(_, to)| Term::Column((*to).to_owned()))
                },
                |_| None,
                |_| None,
                |_| None,
            )
        })
        .collect())
}

/// The values a column of a row is pinned to, on a table whose column
/// holding the value followed is unique, so that every row of the table
/// holding that value pins them.
struct Pinned<'a, DB: DatabaseLike> {
    table: &'a DB::Table,
    /// The stored name of the column holding the value followed.
    keyed: String,
    /// The stored name of the pinned column.
    column: String,
    values: Vec<String>,
}

/// What pins the row holding the value of `column` of a row of `table`
/// meeting `conditions`. Following each foreign key that binds the column
/// holding the value, it reaches the one row each key references. Each row
/// reached pins the columns its table holds to literals and the columns a
/// key fills from a column pinned before, the first also those `conditions`
/// fix, counting only enum and text columns compared by identity.
fn discriminators<'a, DB: DatabaseLike>(
    confinement: &Confinement<'a, DB>,
    table: &'a DB::Table,
    column: &'a DB::Column,
    conditions: &[Expr],
) -> Result<Vec<Pinned<'a, DB>>, LookupError> {
    let database = confinement.database;
    let mut fixed = Vec::new();
    for (name, values) in conditions.iter().flat_map(fixed_by) {
        if let Some(column) = column_named(database, table, &name)?
            && let Some(pinned) = pin(database, column, &values)?
        {
            fixed.push(pinned);
        }
    }
    let mut pending = vec![(table, column, fixed)];
    let mut visited: Vec<&DB::Column> = Vec::new();
    let mut pinned = Vec::new();
    while let Some((table, column, mut fixed)) = pending.pop() {
        if visited.contains(&column) {
            continue;
        }
        visited.push(column);
        for held in table.columns(database)? {
            fixed.extend(confinement.pinned(held)?);
        }
        if unique_within(confinement.truths, table, slice::from_ref(&column))? {
            pinned.extend(fixed.iter().map(|(fixed_column, values)| Pinned {
                table,
                keyed: column.column_name().to_owned(),
                column: fixed_column.column_name().to_owned(),
                values: values.clone(),
            }));
        }
        for foreign_key in column.foreign_keys(database)? {
            if !confinement.binds(foreign_key, column)? {
                continue;
            }
            let pairs = key_pairs(database, foreign_key)?;
            let mut next = None;
            let mut carried = Vec::new();
            for &(host, referenced) in &pairs {
                if host == column {
                    next = Some(referenced);
                }
                if let Some((_, values)) = fixed.iter().find(|(fixed, _)| *fixed == host)
                    && same_identity(database, host, referenced)?
                {
                    carried.push((referenced, values.clone()));
                }
            }
            let referenced_table = foreign_key.referenced_table(database)?;
            pending.extend(next.map(|next| (referenced_table, next, carried)));
        }
    }
    Ok(pinned)
}

/// `condition` with each input parameter it reads as `$n` replaced by the
/// argument `arguments` holds for it, or `None` when one holds none.
fn bound_to(condition: &Expr, arguments: &[&Expr]) -> Option<Expr> {
    let mut bound = condition.clone();
    let unbound = walk_expressions_mut(&mut bound, |expression| {
        let Some(ordinal) = parameter_ordinal(expression) else {
            return ControlFlow::Continue(());
        };
        match arguments.get(ordinal) {
            Some(argument) => {
                *expression = (*argument).clone();
                ControlFlow::Continue(())
            }
            None => ControlFlow::Break(()),
        }
    });
    unbound.is_continue().then_some(bound)
}

/// Whether `call` passes `function` a literal other than `NULL` for each of
/// its input parameters, leaving none to a default.
fn arguments_set<F: FunctionLike>(call: &Function, function: &F) -> bool {
    let inputs = input_count(function);
    matches!(&call.args, FunctionArguments::List(list) if list.args.len() == inputs
    && list.args.iter().all(|argument| {
        let (FunctionArg::Unnamed(argument)
        | FunctionArg::Named { arg: argument, .. }
        | FunctionArg::ExprNamed { arg: argument, .. }) = argument;
        matches!(argument, FunctionArgExpr::Expr(value)
            if literal(value).is_some_and(|value| !matches!(value, Value::Null)))
    }))
}

/// The number of input parameters of `function`, which `$n` counts.
fn input_count<F: FunctionLike>(function: &F) -> usize {
    function
        .argument_modes()
        .filter(|mode| !matches!(mode, ArgMode::Out))
        .count()
}

/// A stored table and the columns of it a function returns, in the order it
/// returns them, together a unique key of the table whose columns hold no
/// `NULL`.
struct Keyed<'a, DB: DatabaseLike> {
    table: &'a DB::Table,
    columns: Vec<&'a DB::Column>,
}

impl<DB: DatabaseLike> Keyed<'_, DB> {
    /// Whether `other` names the same table and the same columns in the same
    /// order.
    fn same(&self, other: &Self) -> bool {
        ptr::eq(self.table, other.table)
            && self.columns.len() == other.columns.len()
            && self
                .columns
                .iter()
                .zip(&other.columns)
                .all(|(left, right)| ptr::eq(*left, *right))
    }
}

/// The calls in `node` written with the name of `callee`, whatever schema
/// or path they resolve on, each by the address of the expression or the
/// relation written as the call. Every call that may reach `callee` is one.
fn calls_of<F: FunctionLike, N: walk::Walk + ?Sized>(node: &N, callee: &F) -> Vec<*const ()> {
    struct Calls<'n> {
        name: &'n str,
        found: Vec<*const ()>,
    }
    impl Calls<'_> {
        fn note(&mut self, written: &ObjectName, address: *const ()) {
            if written
                .0
                .last()
                .and_then(ObjectNamePart::as_ident)
                .is_some_and(|name| name.value.eq_ignore_ascii_case(self.name))
            {
                self.found.push(address);
            }
        }
    }
    impl Visitor for Calls<'_> {
        type Break = Infallible;

        fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Infallible> {
            if let Expr::Function(call) = expression {
                self.note(&call.name, ptr::from_ref(expression).cast());
            }
            ControlFlow::Continue(())
        }

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Infallible> {
            if let TableFactor::Table {
                name,
                args: Some(_),
                ..
            }
            | TableFactor::Function { name, .. } = factor
            {
                self.note(name, ptr::from_ref(factor).cast());
            }
            ControlFlow::Continue(())
        }
    }
    let target = callee.target_name();
    let mut calls = Calls {
        name: target.name(),
        found: Vec::new(),
    };
    let ControlFlow::Continue(()) = walk(node, &mut calls);
    calls.found
}

/// Pushes onto `leaves` the `SELECT`s whose rows `body` yields, when it
/// combines them through set operations alone and every query nested on
/// the way declares no `WITH`, locks nothing and limits nothing.
fn leaf_selects<'q>(body: &'q SetExpr, leaves: &mut Vec<&'q Select>) -> bool {
    match body {
        SetExpr::Select(select) => {
            leaves.push(select);
            true
        }
        SetExpr::SetOperation { left, right, .. } => {
            leaf_selects(left, leaves) && leaf_selects(right, leaves)
        }
        SetExpr::Query(query) => {
            query.with.is_none()
                && query.locks.is_empty()
                && limits_nothing(query)
                && leaf_selects(&query.body, leaves)
        }
        _ => false,
    }
}

/// The query whose rows `test` compares `key` with, for `key IN (query)`,
/// `key NOT IN (query)`, `key = ANY` and `key <> ALL` over `query` or over
/// `ARRAY(query)`.
fn tested_set(test: &Expr) -> Option<(&Expr, &Query)> {
    let (key, set) = match test {
        Expr::In {
            expr,
            target: InTarget::Subquery(query),
            ..
        } => return Some((expr, query)),
        Expr::AnyOp {
            left,
            compare_op: BinaryOperator::Eq,
            right,
            ..
        }
        | Expr::AllOp {
            left,
            compare_op: BinaryOperator::NotEq,
            right,
        } => (left, unwrapped(right)),
        _ => return None,
    };
    match set {
        Expr::Subquery(query) => Some((key, query)),
        Expr::Function(Function {
            name,
            args: FunctionArguments::Subquery(query),
            ..
        }) if name.to_string().eq_ignore_ascii_case("array") => Some((key, query)),
        _ => None,
    }
}

/// The call `relation` reads every row of, numbering none.
fn whole_call(relation: &TableFactor) -> Option<WrittenCall<'_>> {
    match relation {
        TableFactor::Table {
            with_ordinality: false,
            sample: None,
            ..
        }
        | TableFactor::Function {
            with_ordinality: false,
            ..
        } => WrittenCall::relation(relation),
        _ => None,
    }
}

/// Whether some table on which `left` and `right` each pin a column of the
/// row holding their value, keyed by the same column, pins it to values
/// none of which both allow, so the two values differ.
fn apart<DB: DatabaseLike>(left: &[Pinned<'_, DB>], right: &[Pinned<'_, DB>]) -> bool {
    left.iter().any(|left| {
        right.iter().any(|right| {
            ptr::eq(left.table, right.table)
                && left.keyed == right.keyed
                && left.column == right.column
                && !left.values.iter().any(|value| right.values.contains(value))
        })
    })
}

/// The relations of `from`, in order.
fn relations(from: &TableWithJoins) -> impl Iterator<Item = &TableFactor> {
    iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
}

/// Whether `lock` may lock the rows of `relation`, every relation of its
/// `SELECT` without `OF`, or the stored table `OF` names by its alias or,
/// unaliased, by its own name. A relation other than a table may hold the
/// one `OF` names.
fn locks_relation(lock: &LockClause, relation: &TableFactor) -> bool {
    let Some(of) = &lock.of else {
        return true;
    };
    let TableFactor::Table { name, alias, .. } = relation else {
        return true;
    };
    let [locked] = of.0.as_slice() else {
        return false;
    };
    let named = match alias {
        Some(alias) => Some(&alias.name),
        None => name.0.last().and_then(ObjectNamePart::as_ident),
    };
    locked.as_ident().zip(named).is_some_and(|(locked, named)| {
        normalize_identifier(&locked.value, locked.quote_style.is_some())
            == normalize_identifier(&named.value, named.quote_style.is_some())
    })
}

/// The names of returned aliases and columns, or `None` for a wildcard.
fn returned_names(returning: &[SelectItem]) -> Option<Vec<Option<Ident>>> {
    returning
        .iter()
        .map(|item| match item {
            SelectItem::ExprWithAlias { alias, .. } => Some(Some(alias.clone())),
            SelectItem::UnnamedExpr(Expr::Identifier(column)) => Some(Some(column.clone())),
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => Some(parts.last().cloned()),
            SelectItem::UnnamedExpr(_) => Some(None),
            _ => None,
        })
        .collect()
}

/// Keeps the generated write query's returned columns and their names.
fn returned_only(body: &mut SetExpr, names: &[Option<Ident>]) {
    if let SetExpr::SetOperation { left, right, .. } = body {
        returned_only(left, names);
        returned_only(right, names);
    }
    if let SetExpr::Select(select) = body {
        let written = select.projection.len() - names.len();
        let returned = select.projection.split_off(written);
        select.projection = returned
            .into_iter()
            .zip(names)
            .map(|(item, name)| match (item, name) {
                (
                    SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. },
                    Some(alias),
                ) => SelectItem::ExprWithAlias {
                    expr,
                    alias: alias.clone(),
                },
                (item, _) => item,
            })
            .collect();
    }
}

/// `SELECT returned… FROM target, using… WHERE selection`, the rows `delete`
/// deletes joined to the `USING` rows that select them, projecting what its
/// `RETURNING` returns of them, with the name of the table it deletes from,
/// when it deletes from one table.
fn deleted_rows(delete: Delete) -> Option<(Query, ObjectName)> {
    let Delete {
        tables,
        from: FromTable::WithFromKeyword(mut from),
        on_cluster: None,
        using,
        selection,
        returning,
        output: None,
        order_by,
        limit: None,
        settings: None,
        ..
    } = delete
    else {
        return None;
    };
    if !tables.is_empty() || !order_by.is_empty() {
        return None;
    }
    let [
        TableWithJoins {
            relation: TableFactor::Table { name, .. },
            joins,
        },
    ] = from.as_slice()
    else {
        return None;
    };
    if !joins.is_empty() {
        return None;
    }
    let target = name.clone();
    from.extend(using.into_iter().flatten());
    Some((
        rows_query(returning.unwrap_or_default(), from, selection),
        target,
    ))
}

/// A write of a table, as the triggers on it fire on it.
#[derive(Clone, Copy)]
enum Fired<'s> {
    /// A `DELETE`.
    Delete,
    /// An `UPDATE` setting each column, by its stored name, to its value.
    Update(&'s [(String, Expr)]),
    /// An `INSERT`.
    Insert,
}

/// Whether a trigger firing on `event` fires on the write `fired`.
fn fires_on(event: &TriggerEvent, fired: Fired<'_>) -> bool {
    match (event, fired) {
        (TriggerEvent::Delete, Fired::Delete) | (TriggerEvent::Insert, Fired::Insert) => true,
        (TriggerEvent::Update(columns), Fired::Update(set)) => {
            columns.is_empty()
                || columns.iter().any(|column| {
                    let name = normalize_identifier(&column.value, column.quote_style.is_some());
                    set.iter().any(|(set, _)| *set == name)
                })
        }
        _ => false,
    }
}

/// An `UPDATE` of one table, setting each column by its name.
struct Updated {
    /// The name of the table it updates.
    target: ObjectName,
    /// The name the columns of that table are qualified by.
    visible: Ident,
    /// Each column it writes, by its stored name, with the value it writes,
    /// those its `SET` names first.
    assigned: Vec<(String, Expr)>,
    /// How many columns of `assigned` its `SET` names.
    set: usize,
    /// The updated table, then the `FROM` rows that select its rows.
    from: Vec<TableWithJoins>,
    selection: Option<Expr>,
    returning: Vec<SelectItem>,
}

impl Updated {
    /// `update`, when it updates one table, setting each column by its name.
    fn new(update: Update) -> Option<Self> {
        let Update {
            table,
            on_cluster: None,
            assignments,
            from: joined,
            selection,
            returning,
            output: None,
            or: None,
            order_by,
            limit: None,
            settings: None,
            ..
        } = update
        else {
            return None;
        };
        if !table.joins.is_empty() || !order_by.is_empty() {
            return None;
        }
        let TableFactor::Table { name, alias, .. } = &table.relation else {
            return None;
        };
        let visible = match alias {
            Some(alias) => alias.name.clone(),
            None => name.0.last()?.as_ident()?.clone(),
        };
        let target = name.clone();
        let mut assigned = Vec::with_capacity(assignments.len());
        for Assignment { target, value } in assignments {
            let AssignmentTarget::ColumnName(ObjectName(parts)) = target else {
                return None;
            };
            let [ObjectNamePart::Identifier(column)] = parts.as_slice() else {
                return None;
            };
            assigned.push((
                normalize_identifier(&column.value, column.quote_style.is_some()).into_owned(),
                value,
            ));
        }
        let set = assigned.len();
        let mut from = vec![table];
        match joined {
            None => {}
            Some(UpdateTableFromKind::AfterSet(joined)) => from.extend(joined),
            Some(UpdateTableFromKind::BeforeSet(_)) => return None,
        }
        Some(Self {
            target,
            visible,
            assigned,
            set,
            from,
            selection,
            returning: returning.unwrap_or_default(),
        })
    }

    /// What the `SET` sets each column it names to.
    fn set(&self) -> &[(String, Expr)] {
        &self.assigned[..self.set]
    }

    /// Writes what `maintenance` assigns, when it fires, over what the
    /// update writes before it runs, or `None` when what it assigns or the
    /// condition it fires under reads the row in a nested query.
    fn maintain(&mut self, maintenance: &Maintenance) -> Option<()> {
        let folded = maintained(maintenance, |record, field| {
            Some(match record {
                Record::Old => self.column(field),
                Record::New => self.written(field),
            })
        })?;
        for (column, value) in folded {
            match self.assigned.iter_mut().find(|(held, _)| *held == column) {
                Some((_, held)) => *held = value,
                None => self.assigned.push((column, value)),
            }
        }
        Some(())
    }

    /// What the update writes the column whose stored name is `column`.
    fn written(&self, column: &str) -> Expr {
        match self.assigned.iter().find(|(held, _)| held == column) {
            Some((_, value)) => Expr::Nested(Box::new(value.clone())),
            None => self.column(column),
        }
    }

    /// The column of the updated row whose stored name is `column`.
    fn column(&self, column: &str) -> Expr {
        Expr::CompoundIdentifier(vec![self.visible.clone(), Ident::with_quote('"', column)])
    }

    /// `SELECT value…, returned… FROM target, from… WHERE selection`, the
    /// rows the update writes joined to the `FROM` rows that select them,
    /// projecting the value it writes each column and then what `RETURNING`
    /// returns, with how it writes them. A column `RETURNING` names, bare or
    /// qualified, reads as the value it is written, and a wildcard stays as
    /// written. `None` when a query nested in `RETURNING` names such a
    /// column.
    fn rows(self) -> Option<(Query, Write)> {
        let Self {
            visible,
            assigned,
            set,
            from,
            selection,
            returning,
            ..
        } = self;
        let returned = returning
            .into_iter()
            .map(|item| match item {
                SelectItem::UnnamedExpr(expression) => {
                    with_assigned(&expression, &assigned, Some(&visible))
                        .map(SelectItem::UnnamedExpr)
                }
                SelectItem::ExprWithAlias { expr, alias } => {
                    with_assigned(&expr, &assigned, Some(&visible))
                        .map(|expr| SelectItem::ExprWithAlias { expr, alias })
                }
                wildcard => Some(wildcard),
            })
            .collect::<Option<Vec<_>>>()?;
        let (columns, values): (Vec<String>, Vec<Expr>) = assigned.into_iter().unzip();
        let projection = values
            .into_iter()
            .map(SelectItem::UnnamedExpr)
            .chain(returned)
            .collect();
        Some((
            rows_query(projection, from, selection),
            Write::Update { columns, set },
        ))
    }
}

/// A record a trigger reads the written row through.
#[derive(Clone, Copy)]
enum Record {
    /// `OLD`, the row before the write.
    Old,
    /// `NEW`, the row the write writes.
    New,
}

/// What `maintenance` assigns each column, by its stored name, when it
/// fires, each field of `OLD` and `NEW` it reads read as `field` gives it by
/// the field's stored name. `None` when `field` gives none for one, or a
/// query nested in an assignment or in the condition reads either record.
fn maintained(
    maintenance: &Maintenance,
    field: impl Fn(Record, &str) -> Option<Expr>,
) -> Option<Vec<(String, Expr)>> {
    let unread = Cell::new(false);
    let row = |expression: &Expr| {
        let row = replaced(expression, |reference| {
            let Expr::CompoundIdentifier(parts) = reference else {
                return None;
            };
            let [record, name] = parts.as_slice() else {
                return None;
            };
            let record =
                match normalize_identifier(&record.value, record.quote_style.is_some()).as_ref() {
                    "old" => Record::Old,
                    "new" => Record::New,
                    _ => return None,
                };
            let read = field(
                record,
                &normalize_identifier(&name.value, name.quote_style.is_some()),
            );
            unread.set(unread.get() || read.is_none());
            read
        });
        row.filter(|_| !unread.get())
    };
    let condition = match &maintenance.condition {
        Some(condition) => Some(row(condition)?),
        None => None,
    };
    let mut folded = Vec::with_capacity(maintenance.assignments.len());
    for (column, value) in &maintenance.assignments {
        let mut value = row(value)?;
        if let Some(condition) = &condition {
            value = Expr::Case {
                case_token: AttachedToken::empty(),
                end_token: AttachedToken::empty(),
                operand: None,
                conditions: vec![CaseWhen {
                    condition: condition.clone(),
                    result: value,
                }],
                else_result: Some(Box::new(field(Record::New, column)?)),
            };
        }
        folded.push((column.clone(), value));
    }
    Some(folded)
}

/// What an `INSERT` writes a column it does not name.
enum Fill {
    /// Its default, or `NULL` without one, reading alike anywhere.
    Value(Box<Expr>),
    /// The value of an identity or generated column, which the rule does
    /// not follow.
    Opaque,
    /// A default that may evaluate otherwise for a caller than for the
    /// owner.
    Otherwise,
}

/// An `INSERT` into one table naming each column it writes.
struct Inserted {
    /// The name of the table it inserts into.
    target: ObjectName,
    /// The name its `RETURNING` qualifies the columns of that table by.
    visible: Ident,
    /// The stored name of each column it names.
    named: Vec<String>,
    /// The values each row it inserts writes the named columns with.
    rows: Vec<Vec<Expr>>,
    /// The query envelope and its detached `SELECT`, or `None` for `VALUES`.
    source: Option<(Box<Query>, Box<Select>)>,
    returning: Vec<SelectItem>,
}

impl Inserted {
    /// `insert`, when it inserts into one table the rows of a `VALUES` list
    /// or of one `SELECT`, naming each column it writes by its name, with no
    /// `ON CONFLICT`.
    fn new(insert: Insert) -> Option<Self> {
        let Insert {
            or: None,
            ignore: false,
            table: TableObject::TableName(target),
            table_alias,
            columns,
            by_name: false,
            overwrite: false,
            source: Some(mut source),
            assignments,
            partitioned: None,
            after_columns,
            overriding: None,
            on: None,
            returning,
            output: None,
            replace_into: false,
            priority: None,
            insert_alias: None,
            settings: None,
            format_clause: None,
            multi_table_insert_type: None,
            multi_table_into_clauses,
            multi_table_when_clauses,
            multi_table_else_clause: None,
            ..
        } = insert
        else {
            return None;
        };
        if columns.is_empty()
            || !assignments.is_empty()
            || !after_columns.is_empty()
            || !multi_table_into_clauses.is_empty()
            || !multi_table_when_clauses.is_empty()
        {
            return None;
        }
        let visible = match table_alias {
            Some(alias) => alias.alias,
            None => target.0.last()?.as_ident()?.clone(),
        };
        let named = columns
            .iter()
            .map(|column| match column.0.as_slice() {
                [ObjectNamePart::Identifier(column)] => Some(
                    normalize_identifier(&column.value, column.quote_style.is_some()).into_owned(),
                ),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let plain = source.with.is_none()
            && source.order_by.is_none()
            && source.limit_clause.is_none()
            && source.fetch.is_none()
            && source.locks.is_empty();
        let body = mem::replace(
            source.body.as_mut(),
            SetExpr::Values(Values {
                explicit_row: false,
                value_keyword: false,
                rows: Vec::new(),
            }),
        );
        let (rows, source) = match body {
            SetExpr::Values(values) if plain => (
                values.rows.into_iter().map(|row| row.content).collect(),
                None,
            ),
            SetExpr::Select(mut select) => {
                let values = mem::take(&mut select.projection)
                    .into_iter()
                    .map(|item| match item {
                        SelectItem::UnnamedExpr(value)
                        | SelectItem::ExprWithAlias { expr: value, .. } => Some(value),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                (vec![values], Some((source, select)))
            }
            _ => return None,
        };
        Some(Self {
            target,
            visible,
            named,
            rows,
            source,
            returning: returning.unwrap_or_default(),
        })
    }

    /// `SELECT value…, returned…` of the rows the insert writes into
    /// `table`, those of its `SELECT` or the `UNION ALL` of one for each row
    /// of its `VALUES`, projecting the value it writes each column, with
    /// what its triggers `maintained` assign folded in, then what
    /// `RETURNING` returns, with how it writes them. `filled` gives what it
    /// writes the columns it does not name. A column `RETURNING` names reads
    /// as the value it is written, `NULL` for an identity or generated one,
    /// and a wildcard as every column. `None` when it names a column `table`
    /// lacks or one column twice, leaves a column to a default that may
    /// evaluate otherwise, a trigger reads `OLD` or a column of an identity
    /// or generated value, or a query nested in `RETURNING` names a column.
    fn rows<'a, DB: DatabaseLike>(
        self,
        table: &'a DB::Table,
        filled: Vec<(String, Fill)>,
        maintained_by: &[Maintenance],
    ) -> Option<(Query, Insertion<'a, DB>)> {
        let Self {
            visible,
            named,
            rows,
            source,
            returning,
            ..
        } = self;
        let order: Vec<String> = filled.iter().map(|(column, _)| column.clone()).collect();
        for (index, column) in named.iter().enumerate() {
            if !order.contains(column) || named[..index].contains(column) {
                return None;
            }
        }
        let mut defaults = Vec::new();
        let mut opaque = Vec::new();
        for (column, fill) in filled {
            if named.contains(&column) {
                continue;
            }
            match fill {
                Fill::Value(value) => defaults.push((column, *value)),
                Fill::Opaque => opaque.push(column),
                Fill::Otherwise => return None,
            }
        }
        let mut written = Vec::with_capacity(rows.len());
        for values in rows {
            if values.len() != named.len() {
                return None;
            }
            let row = named.iter().cloned().zip(values).collect();
            written.push(maintained_row(row, &defaults, maintained_by)?);
        }
        let columns: Vec<String> = written
            .first()?
            .iter()
            .map(|(column, _)| column.clone())
            .collect();
        defaults.retain(|(column, _)| !columns.contains(column));
        opaque.retain(|column| !columns.contains(column));
        let mut selects = Vec::with_capacity(written.len());
        for row in written {
            let full: Vec<(String, Expr)> = row
                .iter()
                .chain(&defaults)
                .cloned()
                .chain(
                    opaque
                        .iter()
                        .map(|column| (column.clone(), Expr::Value(Value::Null.into()))),
                )
                .collect();
            let mut projection: Vec<SelectItem> = row
                .into_iter()
                .map(|(_, value)| SelectItem::UnnamedExpr(value))
                .collect();
            projection.extend(returned_items(&returning, &full, &visible, &order)?);
            selects.push(projection);
        }
        let query = inserted_query(source, selects)?;
        Some((
            query,
            Insertion {
                rows: Vec::new(),
                table,
                columns,
                named: named.len(),
                defaults,
                opaque,
                returning: !returning.is_empty(),
            },
        ))
    }
}

/// `row`, the value an insert writes each column it names, with what each
/// trigger of `maintained_by` assigns folded in, `NEW` reading the row as
/// written so far and each other column as `defaults` gives it. `None` when
/// a trigger reads `OLD`, a column `defaults` lacks, or the row in a nested
/// query.
fn maintained_row(
    mut row: Vec<(String, Expr)>,
    defaults: &[(String, Expr)],
    maintained_by: &[Maintenance],
) -> Option<Vec<(String, Expr)>> {
    for maintenance in maintained_by {
        let folded = maintained(maintenance, |record, field| match record {
            Record::Old => None,
            Record::New => row
                .iter()
                .chain(defaults)
                .find(|(column, _)| column == field)
                .map(|(_, value)| Expr::Nested(Box::new(value.clone()))),
        })?;
        for (column, value) in folded {
            match row.iter_mut().find(|(held, _)| *held == column) {
                Some((_, held)) => *held = value,
                None => row.push((column, value)),
            }
        }
    }
    Some(row)
}

/// What `returning` returns of a row an insert writes each column of as
/// `full` gives it, each column a `RETURNING` item names, bare or qualified
/// by `visible`, read as its value, and a wildcard as every column in the
/// table's `order`. `None` when a query nested in an item names a column or
/// an item is another wildcard.
fn returned_items(
    returning: &[SelectItem],
    full: &[(String, Expr)],
    visible: &Ident,
    order: &[String],
) -> Option<Vec<SelectItem>> {
    let every = || {
        order
            .iter()
            .filter_map(|column| full.iter().find(|(held, _)| held == column))
            .map(|(_, value)| SelectItem::UnnamedExpr(Expr::Nested(Box::new(value.clone()))))
    };
    let mut returned = Vec::with_capacity(returning.len());
    for item in returning {
        match item {
            SelectItem::UnnamedExpr(expression) => returned.push(SelectItem::UnnamedExpr(
                with_assigned(expression, full, Some(visible))?,
            )),
            SelectItem::ExprWithAlias { expr, alias } => {
                returned.push(SelectItem::ExprWithAlias {
                    expr: with_assigned(expr, full, Some(visible))?,
                    alias: alias.clone(),
                });
            }
            SelectItem::Wildcard(_) => returned.extend(every()),
            SelectItem::QualifiedWildcard(
                SelectItemQualifiedWildcardKind::ObjectName(ObjectName(parts)),
                _,
            ) if matches!(parts.as_slice(), [ObjectNamePart::Identifier(named)] if same_name(named, visible)) =>
            {
                returned.extend(every());
            }
            _ => return None,
        }
    }
    Some(returned)
}

/// The query of the rows an insert writes, its `source` query projecting
/// the one projection of `selects`, or the `UNION ALL` of a `SELECT` of each
/// of them for the rows of a `VALUES` list.
fn inserted_query(
    source: Option<(Box<Query>, Box<Select>)>,
    selects: Vec<Vec<SelectItem>>,
) -> Option<Query> {
    if let Some((mut source, mut select)) = source {
        let [projection] = <[_; 1]>::try_from(selects).ok()?;
        select.projection = projection;
        *source.body = SetExpr::Select(select);
        return Some(*source);
    }
    let mut bodies = selects
        .into_iter()
        .map(|projection| rows_query(projection, Vec::new(), None));
    let mut query = bodies.next()?;
    for row in bodies {
        query.body = Box::new(SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier: SetQuantifier::All,
            left: query.body,
            right: row.body,
        });
    }
    Some(query)
}

/// A body's statement read as a query, with how it writes the rows of the
/// relation the query reads them from, or the `INSERT` of the rows it yields.
type Queried<'a, DB> = (Statement, Option<Write>, Option<Insertion<'a, DB>>);

/// An `INSERT` a body runs, read as the `SELECT`s of the rows it inserts.
struct Insertion<'a, DB: DatabaseLike> {
    /// The `SELECT` of each row it inserts, or of all of them.
    rows: Vec<*const Select>,
    /// The table it inserts into.
    table: &'a DB::Table,
    /// Each column it writes, by its stored name, as the expression each
    /// `SELECT` projects at the same position. The first `named` are those
    /// it names, the others those its triggers assign.
    columns: Vec<String>,
    named: usize,
    /// Each other column, by its stored name, with its default or `NULL`.
    defaults: Vec<(String, Expr)>,
    /// The other columns, of an identity or generated value.
    opaque: Vec<String>,
    /// Whether it has a `RETURNING`.
    returning: bool,
}

/// Collects the `SELECT`s outside nested queries through set operations.
fn selects(body: &SetExpr, found: &mut Vec<*const Select>) {
    if let SetExpr::SetOperation { left, right, .. } = body {
        selects(left, found);
        selects(right, found);
    } else {
        found.push(ptr::from_ref(
            body.as_select()
                .expect("inserted queries contain SELECT rows"),
        ));
    }
}

/// Whether `condition` names, bare or qualified, a column whose stored name
/// `columns` holds.
fn names_any<S: AsRef<str>>(condition: &Expr, columns: &[S]) -> bool {
    !columns.is_empty()
        && walk_expressions(condition, |expression| {
            let name = match expression {
                Expr::Identifier(name) => Some(name),
                Expr::CompoundIdentifier(parts) => parts.last(),
                _ => None,
            };
            if name.is_some_and(|name| {
                let name = normalize_identifier(&name.value, name.quote_style.is_some());
                columns.iter().any(|column| column.as_ref() == name)
            }) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break()
}

/// `condition`, over the stored names of a row's columns, tested on the row
/// with each column of `assigned` set to its value, or `None` when a query
/// nested in it names such a column, which may be a column of its own.
fn new_row(condition: &Expr, assigned: &[(String, Expr)]) -> Option<Expr> {
    with_assigned(condition, assigned, None)
}

/// `expression` with each column of `assigned` it names, bare or qualified
/// by `qualifier` when one is given, replaced by its value, or `None` when a
/// query nested in it names such a column.
fn with_assigned(
    expression: &Expr,
    assigned: &[(String, Expr)],
    qualifier: Option<&Ident>,
) -> Option<Expr> {
    replaced(expression, |reference| {
        let name = match reference {
            Expr::Identifier(name) => name,
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [.., named, name] if qualifier.is_none_or(|visible| same_name(named, visible)) => {
                    name
                }
                _ => return None,
            },
            _ => return None,
        };
        let name = normalize_identifier(&name.value, name.quote_style.is_some());
        assigned
            .iter()
            .find(|(column, _)| *column == name)
            .map(|(_, value)| Expr::Nested(Box::new(value.clone())))
    })
}

/// `expression` with each expression `replacement` gives a replacement for
/// replaced by it, or `None` when one sits in a query nested in
/// `expression`.
fn replaced(expression: &Expr, replacement: impl Fn(&Expr) -> Option<Expr>) -> Option<Expr> {
    /// Replaces what `replacement` replaces outside nested queries.
    struct Replacing<F> {
        replacement: F,
        depth: usize,
    }
    impl<F: Fn(&Expr) -> Option<Expr>> VisitorMut for Replacing<F> {
        type Break = ();
        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth += 1;
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }
        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            let Some(replacement) = (self.replacement)(expression) else {
                return ControlFlow::Continue(());
            };
            if self.depth > 0 {
                return ControlFlow::Break(());
            }
            *expression = replacement;
            ControlFlow::Continue(())
        }
    }
    let mut replaced = expression.clone();
    let mut replacing = Replacing {
        replacement,
        depth: 0,
    };
    walk_mut(&mut replaced, &mut replacing)
        .is_continue()
        .then_some(replaced)
}

/// Whether each row `from` yields holds a row of the relation at
/// `position`, which no outer join fills with `NULL`s.
fn present(from: &TableWithJoins, position: usize) -> bool {
    from.joins
        .iter()
        .enumerate()
        .all(|(index, join)| match &join.join_operator {
            JoinOperator::Join(_) | JoinOperator::Inner(_) | JoinOperator::CrossJoin(_) => true,
            JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => position != index + 1,
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => position > index,
            _ => false,
        })
}

/// The relations of every `FROM` item of the `SELECT`s `node` holds that
/// [`present`] takes, which no outer join fills with `NULL`s.
fn present_relations<N: walk::Walk + ?Sized>(node: &N) -> Vec<*const TableFactor> {
    struct Present(Vec<*const TableFactor>);
    impl Visitor for Present {
        type Break = Infallible;

        fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Infallible> {
            for from in &select.from {
                for (position, relation) in relations(from).enumerate() {
                    if present(from, position) {
                        self.0.push(ptr::from_ref(relation));
                    }
                }
            }
            ControlFlow::Continue(())
        }
    }
    let mut found = Present(Vec::new());
    let ControlFlow::Continue(()) = walk(node, &mut found);
    found.0
}

/// `schema.name($1, …)` calling `function`, its schema `public` when its
/// name has none, or `None` when an argument is not an input.
fn member<F: FunctionLike>(function: &F) -> Option<Function> {
    let mut arguments = Vec::new();
    for (position, mode) in function.argument_modes().enumerate() {
        if mode != ArgMode::In {
            return None;
        }
        arguments.push(parameter(position));
    }
    Some(call_of(function, arguments))
}

/// `schema.name(arguments)` calling `function`, its schema `public` when
/// its name has none.
fn call_of<F: FunctionLike>(function: &F, arguments: Vec<Expr>) -> Function {
    let written = |name: &str, quoted: bool| {
        let stored = normalize_identifier(name, quoted).into_owned();
        if quoted {
            Ident::with_quote('"', stored)
        } else {
            Ident::new(stored)
        }
    };
    let target = function.target_name();
    let schema = target.schema().map_or_else(
        || Ident::new("public"),
        |schema| written(schema, target.schema_is_quoted()),
    );
    let name = written(target.name(), target.name_is_quoted());
    Function {
        name: ObjectName(vec![
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(name),
        ]),
        uses_odbc_syntax: false,
        parameters: FunctionArguments::None,
        args: FunctionArguments::List(FunctionArgumentList {
            duplicate_treatment: None,
            args: arguments
                .into_iter()
                .map(|argument| FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)))
                .collect(),
            clauses: Vec::new(),
        }),
        filter: None,
        null_treatment: None,
        over: None,
        within_group: Vec::new(),
        keep: None,
    }
}

/// Walks down from a result to the `SELECT`s every row of which reaches it.
#[derive(Default)]
struct Carried<'q> {
    selects: Vec<*const Select>,
    /// The `SELECT`s of `selects` that project a `WITH` item followed.
    through: Vec<*const Select>,
    /// Whether every row of the result comes from a `SELECT` of `selects`.
    complete: bool,
    /// The `WITH` clauses in reach, each with how many of its items, from
    /// the first, it shows.
    frames: Vec<(&'q With, usize)>,
    /// The `WITH` item bodies already followed, so a recursive item is
    /// followed once.
    followed: Vec<*const Query>,
}

impl<'q> Carried<'q> {
    /// A walk that has met no query yet.
    fn new() -> Self {
        Self {
            complete: true,
            ..Self::default()
        }
    }

    /// The `SELECT`s of `selects` drawing their rows from no `WITH` item
    /// followed.
    fn leaves(&self) -> Vec<*const Select> {
        self.selects
            .iter()
            .copied()
            .filter(|select| !self.through.contains(select))
            .collect()
    }

    /// Follows `query` unless a limit, an offset or a lock may leave some of
    /// its rows behind.
    fn query(&mut self, query: &'q Query) {
        if query.limit_clause.is_some()
            || query.fetch.is_some()
            || !query.pipe_operators.is_empty()
            || !query.locks.is_empty()
        {
            self.complete = false;
            return;
        }
        let depth = self.frames.len();
        if let Some(with) = &query.with {
            self.frames.push((with, with.cte_tables.len()));
        }
        self.body(&query.body);
        self.frames.truncate(depth);
    }

    /// Follows every arm of a `UNION`, which keeps each row of each arm.
    fn body(&mut self, body: &'q SetExpr) {
        match body {
            SetExpr::Select(select) => self.select(select),
            SetExpr::Query(query) => self.query(query),
            SetExpr::SetOperation {
                op: SetOperator::Union,
                set_quantifier: SetQuantifier::All | SetQuantifier::Distinct | SetQuantifier::None,
                left,
                right,
            } => {
                self.body(left);
                self.body(right);
            }
            _ => self.complete = false,
        }
    }

    /// Records `select` when its rows each hold the columns it projects, and
    /// follows the `WITH` item whose every column it projects in order.
    fn select(&mut self, select: &'q Select) {
        let Some(projected) = carried_row(select) else {
            self.complete = false;
            return;
        };
        self.selects.push(select);
        let ([from], None) = (select.from.as_slice(), &select.selection) else {
            return;
        };
        let TableFactor::Table {
            name,
            alias,
            args: None,
            ..
        } = &from.relation
        else {
            return;
        };
        let ([ObjectNamePart::Identifier(written)], []) =
            (name.0.as_slice(), from.joins.as_slice())
        else {
            return;
        };
        let Some((frame, item)) = self.item(written) else {
            return;
        };
        let (with, _) = self.frames[frame];
        let cte = &with.cte_tables[item];
        let renamed = alias
            .as_ref()
            .map_or(&[][..], |alias| alias.columns.as_slice());
        let Some(outputs) = output_names(&cte.query) else {
            return;
        };
        let relation = alias.as_ref().map_or(written, |alias| &alias.name);
        let body = ptr::from_ref(cte.query.as_ref());
        let projects_each =
            projected.len() == outputs.len()
                && projected.iter().zip(outputs).enumerate().all(
                    |(position, ((_, parts), output))| {
                        let column = renamed
                            .get(position)
                            .or_else(|| cte.alias.columns.get(position))
                            .map_or(output, |column| &column.name);
                        names(parts, relation, column)
                    },
                );
        if !projects_each || self.followed.contains(&body) {
            return;
        }
        self.followed.push(body);
        self.through.push(select);
        let outer = mem::take(&mut self.frames);
        self.frames.extend_from_slice(&outer[..frame]);
        self.frames.push((
            with,
            if with.recursive {
                with.cte_tables.len()
            } else {
                item
            },
        ));
        self.query(&cte.query);
        self.frames = outer;
    }

    /// The frame and position of the visible `WITH` item `written` names.
    fn item(&self, written: &Ident) -> Option<(usize, usize)> {
        self.frames
            .iter()
            .enumerate()
            .rev()
            .find_map(|(frame, (with, visible))| {
                with.cte_tables[..*visible]
                    .iter()
                    .position(|item| same_name(&item.alias.name, written))
                    .map(|item| (frame, item))
            })
    }
}

/// The column reference a `SELECT` projects alone, with the parts of its
/// name, when [`carried_row`] reads it.
fn carried_column(select: &Select) -> Option<(&Expr, &[Ident])> {
    let [item] = select.projection.as_slice() else {
        return None;
    };
    projected_column(item).filter(|_| plain(select))
}

/// Each value `condition`, an `IN` over `found`, tests with the column
/// `found` projects for it: the value with the only column, or each field
/// of a row with the column at its position.
fn carried_pairs<'e>(condition: &'e Expr, found: &'e Select) -> Vec<(&'e Expr, &'e Expr)> {
    let Expr::In { expr, .. } = unnest(condition) else {
        return Vec::new();
    };
    if let Expr::Tuple(fields) = expr.as_ref() {
        return carried_row(found)
            .filter(|projected| projected.len() == fields.len())
            .map_or_default(|projected| {
                fields
                    .iter()
                    .zip(projected)
                    .map(|(field, (column, _))| (field, column))
                    .collect()
            });
    }
    carried_column(found).map_or_default(|(column, _)| vec![(expr.as_ref(), column)])
}

/// The column references a `SELECT` projects, in order, with the parts of
/// their names, when it projects nothing else and each row its `FROM` and
/// filters leave yields one row holding them, with no grouping, aggregate
/// or `DISTINCT ON` choosing among them.
fn carried_row(select: &Select) -> Option<Vec<(&Expr, &[Ident])>> {
    if select.projection.is_empty() || !plain(select) {
        return None;
    }
    select.projection.iter().map(projected_column).collect()
}

/// A recursive `WITH` item read as a walk, with its seed and its step, which
/// reads the item once, inner-joined on the column `from` of `edge` equal to
/// the item's only column, and projects the column `to` of `edge` of the
/// rows meeting `selection`.
struct Stepped<'q> {
    seed: &'q SetExpr,
    step: &'q SetExpr,
    edge: &'q TableFactor,
    from: &'q Ident,
    to: &'q Ident,
    /// The `WHERE` of the step.
    selection: Option<&'q Expr>,
}

/// `item` as a [`Stepped`] walk, when its query declares no `WITH`, orders,
/// limits and locks nothing, and unions its seed with a step.
fn stepped(item: &Cte) -> Option<Stepped<'_>> {
    let query = item.query.as_ref();
    let SetExpr::SetOperation {
        op: SetOperator::Union,
        set_quantifier: SetQuantifier::All | SetQuantifier::Distinct | SetQuantifier::None,
        left: seed,
        right: step,
    } = query.body.as_ref()
    else {
        return None;
    };
    let SetExpr::Select(select) = step.as_ref() else {
        return None;
    };
    if query.with.is_some()
        || query.order_by.is_some()
        || !query.locks.is_empty()
        || !limits_nothing(query)
    {
        return None;
    }
    let column = match item.alias.columns.as_slice() {
        [column] => &column.name,
        [] => match output_names(query)?.as_slice() {
            [column] => *column,
            _ => return None,
        },
        _ => return None,
    };
    let (_, [qualifier, to]) = carried_column(select)? else {
        return None;
    };
    let ([joined], [join]) = (
        select.from.as_slice(),
        select.from.first()?.joins.as_slice(),
    ) else {
        return None;
    };
    let (JoinOperator::Join(JoinConstraint::On(on)) | JoinOperator::Inner(JoinConstraint::On(on))) =
        &join.join_operator
    else {
        return None;
    };
    let reads_item = |relation: &TableFactor| {
        matches!(relation, TableFactor::Table { name, args: None, .. }
            if matches!(name.0.as_slice(), [ObjectNamePart::Identifier(written)]
                if same_name(written, &item.alias.name)))
    };
    let (walked, edge) = match (reads_item(&joined.relation), reads_item(&join.relation)) {
        (true, false) => (&joined.relation, &join.relation),
        (false, true) => (&join.relation, &joined.relation),
        _ => return None,
    };
    let (walked, edge_name) = (relation_name(walked)?, relation_name(edge)?);
    let from = joined_from(on, &edge_name, &walked, column)?;
    if !same_name(qualifier, &edge_name) {
        return None;
    }
    Some(Stepped {
        seed,
        step,
        edge,
        from,
        to,
        selection: select.selection.as_ref(),
    })
}

/// The name a query reads `relation` under, its alias or the last part of
/// its table name, when it is a table aliased without column names.
fn relation_name(relation: &TableFactor) -> Option<Ident> {
    match relation {
        TableFactor::Table {
            alias: Some(alias), ..
        } if alias.columns.is_empty() => Some(alias.name.clone()),
        TableFactor::Table {
            name, alias: None, ..
        } => name.0.last()?.as_ident().cloned(),
        _ => None,
    }
}

/// The column of the relation `edge` names that `on` holds equal to
/// `column` of the relation `walked` names, when `on` is that one equality.
fn joined_from<'q>(
    on: &'q Expr,
    edge: &Ident,
    walked: &Ident,
    column: &Ident,
) -> Option<&'q Ident> {
    let Expr::BinaryOp {
        left,
        op: BinaryOperator::Eq,
        right,
    } = unnest(on)
    else {
        return None;
    };
    [(left, right), (right, left)]
        .into_iter()
        .find_map(|(stepped, reached)| {
            let (Expr::CompoundIdentifier(stepped), Expr::CompoundIdentifier(reached)) =
                (unnest(stepped), unnest(reached))
            else {
                return None;
            };
            match (stepped.as_slice(), reached.as_slice()) {
                ([relation, from], [item_relation, item_column])
                    if same_name(relation, edge)
                        && same_name(item_relation, walked)
                        && same_name(item_column, column) =>
                {
                    Some(from)
                }
                _ => None,
            }
        })
}

/// The conditions `selection` states of the row of the relation `edge`
/// names, each column by its stored name, or `None` when it reads a column
/// it does not qualify by `edge` or a subquery reads a column of that row.
fn edge_conditions(selection: &Expr, edge: &Ident) -> Option<Vec<Expr>> {
    let renamed = requalified(
        selection,
        |reference| match reference {
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [relation, column] if same_name(relation, edge) => {
                    Some(Expr::Identifier(Ident::with_quote('"', stored(column))))
                }
                _ => None,
            },
            _ => None,
        },
        |relation| same_name(relation, edge) || relation.value == "0",
    )?;
    let mut conditions = Vec::new();
    split_conjuncts(renamed, &mut conditions);
    Some(conditions)
}

/// `condition` with each column reference outside its subqueries replaced
/// by what `rename` gives for it, or `None` when `rename` gives nothing for
/// one, or a subquery names a column bare or qualified by a relation
/// `outer` holds, so that every subquery reads the same rows wherever the
/// condition is written.
fn requalified(
    condition: &Expr,
    rename: impl Fn(&Expr) -> Option<Expr>,
    outer: impl Fn(&Ident) -> bool,
) -> Option<Expr> {
    struct Requalifying<R, O> {
        rename: R,
        outer: O,
        depth: usize,
    }
    impl<R: Fn(&Expr) -> Option<Expr>, O: Fn(&Ident) -> bool> VisitorMut for Requalifying<R, O> {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth += 1;
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }

        fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            match expression {
                Expr::Identifier(_) | Expr::CompoundIdentifier(_) if self.depth == 0 => {
                    match (self.rename)(expression) {
                        Some(renamed) => *expression = renamed,
                        None => return ControlFlow::Break(()),
                    }
                }
                Expr::Identifier(_) => return ControlFlow::Break(()),
                Expr::CompoundIdentifier(parts) if parts.first().is_some_and(&self.outer) => {
                    return ControlFlow::Break(());
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut requalified = condition.clone();
    walk_mut(
        &mut requalified,
        &mut Requalifying {
            rename,
            outer,
            depth: 0,
        },
    )
    .is_continue()
    .then_some(requalified)
}

/// The column reference `item` projects, with the parts of its name.
fn projected_column(item: &SelectItem) -> Option<(&Expr, &[Ident])> {
    let (SelectItem::UnnamedExpr(projected)
    | SelectItem::ExprWithAlias {
        expr: projected, ..
    }) = item
    else {
        return None;
    };
    let parts = match projected {
        Expr::Identifier(name) => slice::from_ref(name),
        Expr::CompoundIdentifier(parts) => parts.as_slice(),
        _ => return None,
    };
    Some((projected, parts))
}

/// The `SELECT` that `condition`, an `EXISTS` or `IN` over a query, finds
/// a row of that passes its `WHERE` whenever `condition` holds.
fn semi_join(condition: &Expr) -> Option<&Select> {
    witnessed(semi_joined(condition)?)
}

/// The query of `condition`, an `EXISTS` or `IN` that holds when it finds
/// a row.
fn semi_joined(condition: &Expr) -> Option<&Query> {
    let (Expr::Exists {
        subquery,
        negated: false,
    }
    | Expr::In {
        target: InTarget::Subquery(subquery),
        negated: false,
        ..
    }) = unnest(condition)
    else {
        return None;
    };
    Some(subquery)
}

/// The expression `select` projects as its output column at `ordinal`,
/// counted from zero, when no `*` comes before it.
fn projection_at(select: &Select, ordinal: usize) -> Option<&Expr> {
    let mut projected = None;
    for item in select.projection.get(..=ordinal)? {
        match item {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias {
                expr: expression, ..
            } => projected = Some(expression),
            _ => return None,
        }
    }
    projected
}

/// The names of the columns `query` yields, given by its leftmost
/// `SELECT`, when it names each.
fn output_names(query: &Query) -> Option<Vec<&Ident>> {
    let mut body = query.body.as_ref();
    loop {
        match body {
            SetExpr::SetOperation { left, .. } => body = left,
            SetExpr::Query(query) => body = query.body.as_ref(),
            SetExpr::Select(select) => {
                return select
                    .projection
                    .iter()
                    .map(|item| match item {
                        SelectItem::ExprWithAlias { alias, .. } => Some(alias),
                        SelectItem::UnnamedExpr(Expr::Identifier(name)) => Some(name),
                        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts.last(),
                        _ => None,
                    })
                    .collect();
            }
            _ => return None,
        }
    }
}

/// Whether the column reference named by `parts` names `column` of the
/// relation a query names `relation`.
fn names(parts: &[Ident], relation: &Ident, column: &Ident) -> bool {
    matches!(parts, [name] if same_name(name, column))
        || matches!(parts, [qualifier, name] if same_name(qualifier, relation) && same_name(name, column))
}

/// The relation at `position` of `from`, counted from zero.
fn relation_at(from: &TableWithJoins, position: usize) -> &TableFactor {
    match position.checked_sub(1) {
        Some(join) => &from.joins[join].relation,
        None => &from.relation,
    }
}

/// `expression` with each column of a relation of `joined` it reads written
/// `"1.i".name` by the index `i` of the relation, each column [`term`]
/// states of `relation` written `"0".name` and each input parameter `$n`,
/// with whether it reads a column of `joined`, when it holds no subquery.
fn written_over_joined<DB: DatabaseLike>(
    resolver: &Resolver<'_, '_, '_, DB>,
    equalities: &Equalities<'_>,
    relation: &TableFactor,
    joined: &[*const TableFactor],
    expression: &Expr,
) -> Option<(Expr, bool)> {
    let qualified = |row: String, column: String| {
        Expr::CompoundIdentifier(vec![
            Ident::with_quote('"', row),
            Ident::with_quote('"', column),
        ])
    };
    let mut written = Vec::new();
    let mut reads_joined = false;
    let unwritable = walk_expressions(expression, |expression| {
        if matches!(
            expression,
            Expr::Subquery(_)
                | Expr::Exists { .. }
                | Expr::In {
                    target: InTarget::Subquery(_),
                    ..
                }
        ) {
            return ControlFlow::Break(());
        }
        if !is_column_reference(expression) {
            return ControlFlow::Continue(());
        }
        let joined_column = resolver
            .reference(expression)
            .and_then(|(_, binding)| match resolver.node(&binding)? {
                Node::Column { factor, name } => joined
                    .iter()
                    .position(|joined| ptr::eq(*joined, factor))
                    .map(|index| qualified(format!("1.{index}"), name.into_owned())),
                Node::Merged { .. } => None,
            });
        reads_joined |= joined_column.is_some();
        let column = joined_column.or_else(|| {
            Some(match term(resolver, expression, relation, equalities)? {
                Term::Column(name) => qualified("0".to_owned(), name),
                Term::Parameter(ordinal) => parameter(ordinal),
            })
        });
        match column {
            Some(column) => {
                written.push(column);
                ControlFlow::Continue(())
            }
            None => ControlFlow::Break(()),
        }
    });
    if unwritable.is_break() {
        return None;
    }
    let mut written = written.into_iter();
    let mut rewritten = expression.clone();
    let _ = walk_expressions_mut(&mut rewritten, |expression| {
        if is_column_reference(expression)
            && let Some(column) = written.next()
        {
            *expression = column;
        }
        ControlFlow::<()>::Continue(())
    });
    Some((rewritten, reads_joined))
}

/// A filter and the values a write assigns as one session evaluates them,
/// `read` telling whether a call reading the `role` setting was written as
/// its value.
#[derive(Clone, PartialEq)]
struct Reading<'e> {
    filter: Cow<'e, Expr>,
    assigned: Cow<'e, [(String, Expr)]>,
    read: bool,
}

/// Writes each call that reads the `role` setting as the value it yields in
/// a session whose setting is `setting`, in an expression naming the
/// columns of `table`.
struct UnderRole<'d, DB: DatabaseLike> {
    database: &'d DB,
    setting: &'d str,
    table: &'d DB::Table,
    /// The functions whose bodies are being read, so a cycle reads none.
    reading: Vec<*const DB::Function>,
    /// How many calls were written as their value.
    written: usize,
    /// `written` as each call under the walk began.
    began: Vec<usize>,
}

impl<'d, DB: DatabaseLike> UnderRole<'d, DB> {
    fn new(database: &'d DB, setting: &'d str, table: &'d DB::Table) -> Self {
        Self {
            database,
            setting,
            table,
            reading: Vec::new(),
            written: 0,
            began: Vec::new(),
        }
    }

    /// `expression` with each call [`Self::value`] reads written as its
    /// value and each test of literals [`folded_literal`] folds, when a call
    /// is.
    fn read(&mut self, expression: &Expr) -> Option<Expr> {
        let written = self.written;
        let value = self.folded(expression);
        (self.written > written).then_some(value)
    }

    /// `expression` read as [`Self::read`] reads it, whether or not a call
    /// is written as its value.
    fn folded(&mut self, expression: &Expr) -> Expr {
        let mut value = expression.clone();
        let ControlFlow::Continue(()) = walk_mut(&mut value, self);
        value
    }

    /// The value `call`, the call `expression` makes, yields in the session,
    /// `arguments_written` telling whether one of its arguments was written
    /// as such a value. It is the
    /// setting for `current_setting('role')`. A call passing positional
    /// arguments to one schema function that is not `VOLATILE`, returns one
    /// value and sets no parameter besides `search_path` yields the
    /// expression its `LANGUAGE sql` body selects, read in turn with the
    /// arguments in place of the parameters, when the setting reaches it
    /// and [`yields_alike`] holds of it, or `NULL` for a `NULL` argument the
    /// function returns `NULL` on. A text literal fills only a `text`
    /// parameter.
    fn value(
        &mut self,
        expression: &Expr,
        call: &Function,
        arguments_written: bool,
    ) -> Option<Expr> {
        let functions = reached(self.database, call)?;
        if !functions.is_empty()
            && functions.iter().all(|function| {
                function.target_name().schema() == Some("pg_catalog")
                    && function.target_name().name() == "current_setting"
            })
        {
            let names_role = listed_arguments(call)?
                .first()
                .and_then(|name| text_literal(name))
                .is_some_and(|name| name.eq_ignore_ascii_case("role"));
            return names_role.then(|| {
                self.written += 1;
                Expr::Value(Value::SingleQuotedString(self.setting.to_owned()).into())
            });
        }
        let [function] = functions[..] else {
            return None;
        };
        let database = self.database;
        let address = ptr::from_ref(function);
        let arguments = positional_arguments(call, function)?;
        if is_builtin(database, function)
            || self.reading.contains(&address)
            || function.volatility() == FunctionBehavior::Volatile
            || function.returns_set()
            || !sets_only_search_path(function)
            || function.argument_names(database).count() != arguments.len()
        {
            return None;
        }
        if arguments_written
            && arguments.iter().enumerate().any(|(index, argument)| {
                matches!(literal(argument), Some(Value::Null))
                    && function.returns_null_on_null_argument(database, index)
            })
        {
            self.written += 1;
            return Some(Expr::Value(Value::Null.into()));
        }
        let text = normalize_postgres_type("text");
        for (argument, declared) in arguments
            .iter()
            .zip(function.normalized_argument_type_names(database))
        {
            if text_literal(argument).is_some() && declared != text {
                return None;
            }
        }
        let mut body = selected_value(database, function)?;
        let ControlFlow::Continue(()) = walk_expressions_mut(&mut body, |expression| {
            if matches!(
                expression,
                Expr::Identifier(_)
                    | Expr::CompoundIdentifier(_)
                    | Expr::Value(ValueWithSpan {
                        value: Value::Placeholder(_),
                        ..
                    })
            ) && let Some(position) = body_parameter(database, function, expression)
            {
                *expression = match arguments[position] {
                    argument @ (Expr::Value(_) | Expr::Function(_) | Expr::Nested(_)) => {
                        argument.clone()
                    }
                    argument => Expr::Nested(Box::new(argument.clone())),
                };
            }
            ControlFlow::<Infallible>::Continue(())
        });
        let written = self.written;
        self.reading.push(address);
        let value = self.folded(&body);
        self.reading.pop();
        if (arguments_written || self.written > written)
            && yields_alike(
                database,
                &ExpressionScope::Table(self.table),
                expression,
                &value,
            )
        {
            self.written = written + 1;
            Some(value)
        } else {
            self.written = written;
            None
        }
    }
}

impl<DB: DatabaseLike> VisitorMut for UnderRole<'_, DB> {
    type Break = Infallible;

    fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Infallible> {
        if matches!(expression, Expr::Function(_)) {
            self.began.push(self.written);
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Infallible> {
        let read: &Expr = expression;
        let value = match read {
            Expr::Function(call) => {
                let began = self
                    .began
                    .pop()
                    .expect("each call is entered before it is left");
                self.value(read, call, self.written > began)
            }
            _ => folded_literal(read),
        };
        if let Some(value) = value {
            *expression = value;
        }
        ControlFlow::Continue(())
    }
}

/// The one expression the `LANGUAGE sql` body of `function` returns or
/// selects with no other clause.
fn selected_value<DB: DatabaseLike>(database: &DB, function: &DB::Function) -> Option<Expr> {
    if let Some(returned) = function.body_expression(database).ok()? {
        return Some(returned.into_owned());
    }
    selected_expression(sql_query_body(database, function).ok()??.as_ref()).cloned()
}

/// Whether `value`, the body of the function `call` calls as [`UnderRole`]
/// reads it, yields wherever it is written what the call returns, both
/// resolved in `scope`. It takes the type of the call as
/// [`returns_type_of`] reads it, names alike anywhere, calls nothing
/// `VOLATILE` or reading the role, privileges or search path, and calls
/// schema functions only `SECURITY DEFINER`, which run as their owner
/// wherever called.
fn yields_alike<DB: DatabaseLike>(
    database: &DB,
    scope: &ExpressionScope<'_, '_, DB>,
    call: &Expr,
    value: &Expr,
) -> bool {
    returns_type_of(database, value, scope, call, scope)
        && reads_alike_anywhere(database, value)
        && !calls_volatile(database, value)
        && walk_expressions(value, |expression| match expression {
            Expr::Function(call)
                if is_role_read(expression)
                    || reads_session_state(call)
                    || !reached(database, call).is_some_and(|functions| {
                        functions.iter().all(|function| {
                            is_builtin(database, function)
                                || function.security_mode() == FunctionSecurity::Definer
                        })
                    }) =>
            {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        })
        .is_continue()
}

/// The literal `expression` evaluates to when it tests literals a role name
/// may stand in: text compared with `=`, `<>` or `IN`, truth values under
/// `NOT`, `AND`, `OR`, `IS NULL` or a `CASE`, or a literal in parentheses.
fn folded_literal(expression: &Expr) -> Option<Expr> {
    let truth = |held: Option<bool>| Expr::Value(held.map_or(Value::Null, Value::Boolean).into());
    match expression {
        Expr::Nested(inner) if matches!(**inner, Expr::Value(_)) => Some((**inner).clone()),
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::Eq | BinaryOperator::NotEq),
            right,
        } => {
            let equal = equal_texts(left, right)?;
            Some(truth(
                equal.map(|equal| equal == (*op == BinaryOperator::Eq)),
            ))
        }
        Expr::In {
            expr,
            target: InTarget::List(list),
            negated,
            global: false,
        } => {
            let tested = text_value(expr)?;
            let mut listed = Vec::with_capacity(list.len());
            for item in list {
                listed.push(text_value(item)?);
            }
            let found = tested.and_then(|tested| {
                if listed.contains(&Some(tested)) {
                    Some(true)
                } else if listed.contains(&None) {
                    None
                } else {
                    Some(false)
                }
            });
            Some(truth(found.map(|found| found != *negated)))
        }
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => truth_value(expr).map(|held| truth(held.map(|held| !held))),
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } => {
            let and = *op == BinaryOperator::And;
            match (truth_value(left), truth_value(right)) {
                (Some(Some(held)), _) | (_, Some(Some(held))) if held != and => {
                    Some(truth(Some(held)))
                }
                (Some(Some(_)), Some(other)) | (Some(other), Some(Some(_))) => Some(truth(other)),
                (Some(None), Some(None)) => Some(truth(None)),
                _ => None,
            }
        }
        Expr::IsNull { expr: tested, .. } => {
            literal(tested).map(|held| truth(Some(*held == Value::Null)))
        }
        Expr::IsNotNull { expr: tested, .. } => {
            literal(tested).map(|held| truth(Some(*held != Value::Null)))
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            for CaseWhen { condition, result } in conditions {
                let taken = match operand {
                    Some(operand) => equal_texts(operand, condition)?,
                    None => truth_value(condition)?,
                };
                if taken == Some(true) {
                    return Some(result.clone());
                }
            }
            Some(
                else_result
                    .as_deref()
                    .cloned()
                    .unwrap_or_else(|| truth(None)),
            )
        }
        _ => None,
    }
}

/// Whether the text literals `left` and `right` are equal, `None` when
/// either is `NULL`.
#[expect(
    clippy::option_option,
    reason = "the inner option is the SQL truth value, `None` standing for `NULL`, as `truth_value` reads it"
)]
fn equal_texts(left: &Expr, right: &Expr) -> Option<Option<bool>> {
    Some(match (text_value(left)?, text_value(right)?) {
        (Some(left), Some(right)) => Some(left == right),
        _ => None,
    })
}

/// The text `expression` writes, under parentheses and casts to `text` or
/// an unbounded `varchar`, `None` for `NULL`.
#[expect(
    clippy::option_option,
    reason = "the inner option is the literal's value, `None` standing for `NULL`"
)]
fn text_value(expression: &Expr) -> Option<Option<&str>> {
    match expression {
        Expr::Nested(inner)
        | Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr: inner,
            data_type: DataType::Text | DataType::Varchar(None) | DataType::CharacterVarying(None),
            format: None,
            ..
        } => text_value(inner),
        Expr::Value(literal) => match &literal.value {
            Value::Null => Some(None),
            value => string_value(value).map(Some),
        },
        _ => None,
    }
}

/// The value `call` returns as its function's body writes it, when `call`
/// passes nothing to one schema function [`CallerBound::invoked_alike`]
/// accepts, whose body selects a value of the type the call returns, every
/// name of which means alike wherever it is written.
fn helper_value<DB: DatabaseLike>(
    confinement: &Confinement<'_, DB>,
    call: &Function,
) -> Option<Expr> {
    let database = confinement.database;
    if !matches!(&call.args, FunctionArguments::List(list) if list.args.is_empty() && list.clauses.is_empty())
        || call.filter.is_some()
        || call.over.is_some()
    {
        return None;
    }
    let [function] = reached(database, call)?[..] else {
        return None;
    };
    if is_builtin(database, function)
        || function.returns_set()
        || !CallerBound::new(confinement, None, None)
            .invoked_alike(function)
            .ok()?
    {
        return None;
    }
    let query = sql_query_body(database, function).ok()??;
    let value = selected_expression(&query)?;
    (returns_type_of(
        database,
        value,
        &ExpressionScope::FunctionBody(function),
        &Expr::Function(call.clone()),
        &ExpressionScope::Empty,
    ) && reads_alike_anywhere(database, value))
    .then(|| value.clone())
}

/// The functions `call` may reach.
fn reached<'a, DB: DatabaseLike>(
    database: &'a DB,
    call: &Function,
) -> Option<Vec<&'a DB::Function>> {
    database
        .functions_reached_by(call, IdentifierCase::Folded)
        .ok()
        .map(Iterator::collect)
}

/// Whether `value`, which reads no column, may run a `VOLATILE` function,
/// whose result a policy evaluating the call again need not see. A value
/// whose names do not bind counts as running one.
fn calls_volatile<DB: DatabaseLike>(database: &DB, value: &Expr) -> bool {
    runs_volatile_in(
        database,
        &ExpressionScope::Empty,
        IdentifierCase::Folded,
        value,
    )
    .unwrap_or(true)
}

/// Whether every name `value` holds means alike wherever it is written: it
/// reads no column or query, and every call and cast is one
/// [`named_alike_anywhere`] accepts.
fn reads_alike_anywhere<DB: DatabaseLike>(database: &DB, value: &Expr) -> bool {
    walk_expressions(value, |expression| {
        let anywhere = !matches!(
            expression,
            Expr::Identifier(_)
                | Expr::CompoundIdentifier(_)
                | Expr::Subquery(_)
                | Expr::Exists { .. }
                | Expr::In {
                    target: InTarget::Subquery(_),
                    ..
                }
        ) && named_alike_anywhere(database, expression);
        if anywhere {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    })
    .is_continue()
}

/// Whether every name `query` writes means alike on any search path: each
/// relation is written schema-qualified, and each call and cast is one
/// [`named_alike_anywhere`] accepts.
fn names_alike_anywhere<DB: DatabaseLike>(database: &DB, query: &Query) -> bool {
    let qualified = |relation: &ObjectName| {
        if relation.0.len() > 1 {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    };
    walk_relations(query, qualified).is_continue()
        && walk_expressions(query, |expression| {
            if named_alike_anywhere(database, expression) {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })
        .is_continue()
}

/// Whether `expression`, when a call or a cast, names alike on any search
/// path: it casts to no type the path picks and calls a function written
/// schema-qualified or reaching only `pg_catalog`.
fn named_alike_anywhere<DB: DatabaseLike>(database: &DB, expression: &Expr) -> bool {
    match expression {
        Expr::Cast { data_type, .. } => match data_type {
            DataType::Regclass => false,
            DataType::Custom(name, _) => name.0.len() > 1,
            _ => true,
        },
        Expr::Function(call) => {
            call.name.0.len() > 1
                || reached(database, call).is_some_and(|functions| {
                    functions
                        .iter()
                        .all(|function| function.target_name().schema() == Some("pg_catalog"))
                })
        }
        _ => true,
    }
}

/// The input parameter of the function whose body holds `reference` that
/// it names where no column of the same name is in reach, or else the stored
/// name of the column of `relation` it names or `equalities` hold equal to
/// the column it names.
fn term<'r, DB: DatabaseLike>(
    resolver: &Resolver<'r, '_, '_, DB>,
    reference: &Expr,
    relation: &TableFactor,
    equalities: &Equalities<'r>,
) -> Option<Term> {
    match resolver.reference(reference)? {
        (ColumnDefinition::Parameter { ordinal, .. }, _) => Some(Term::Parameter(ordinal)),
        (_, binding) => match resolver.node(&binding)? {
            Node::Column { factor, name } if ptr::eq(factor, relation) => {
                Some(Term::Column(name.into_owned()))
            }
            node => equalities
                .of_relation(&node, relation)
                .map(|column| Term::Column(column.to_owned())),
        },
    }
}

/// The `AND` of `conjuncts`, `TRUE` for none.
fn conjunction(conjuncts: Vec<Expr>) -> Expr {
    conjuncts
        .into_iter()
        .reduce(|left, right| Expr::BinaryOp {
            left: Box::new(left),
            op: BinaryOperator::And,
            right: Box::new(right),
        })
        .unwrap_or(Expr::Value(Value::Boolean(true).into()))
}

/// The column of the relation named `joined` and the column of the row
/// `"0"` names that `conjunct` holds equal, as [`renamed`] writes them.
fn bound_columns<'e>(conjunct: &'e Expr, joined: Option<&str>) -> Option<(&'e str, &'e str)> {
    if let Expr::BinaryOp {
        left,
        op: BinaryOperator::Eq,
        right,
    } = unnest(conjunct)
        && let (Expr::CompoundIdentifier(left), Expr::CompoundIdentifier(right)) =
            (unnest(left), unnest(right))
    {
        return [(left, right), (right, left)]
            .into_iter()
            .find_map(
                |(relation, row)| match (relation.as_slice(), row.as_slice()) {
                    ([relation, column], [row, bound])
                        if Some(relation.value.as_str()) == joined && row.value == "0" =>
                    {
                        Some((column.value.as_str(), bound.value.as_str()))
                    }
                    _ => None,
                },
            );
    }
    None
}

/// The name of the alias `relation` reads a table under.
fn alias_name(relation: &TableFactor) -> Option<&str> {
    match relation {
        TableFactor::Table {
            alias: Some(alias), ..
        } => Some(alias.name.value.as_str()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use sql_traits::errors::LookupError;
    use sqlparser::{
        ast::{BinaryOperator, Expr, IsNullSyntax, Query},
        dialect::PostgreSqlDialect,
        parser::Parser,
    };

    use super::{
        folded_literal, reads_row_in_subquery, row_columns, stepped, tested_sets, walked_test,
        widened, written_conjunction, yields_alike,
    };
    use sqlparser_expr_eval::predicate::Flattened;

    /// `sql`, one PostgreSQL query, parsed.
    fn query(sql: &str) -> Query {
        *Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_query())
            .expect("query parses")
    }

    /// `sql`, one PostgreSQL expression, parsed.
    fn expression(sql: &str) -> Expr {
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("expression parses")
    }

    /// A walk down `public.resources` from every row to the children of
    /// the folders it reaches.
    const WALK_ITEM: &str = "r (id) AS (SELECT seed.id FROM public.resources seed \
        UNION SELECT child.id FROM r JOIN public.resources child ON child.parent_id = r.id \
        WHERE child.kind = 'folder')";

    /// Whether [`stepped`] reads [`WALK_ITEM`], with `written` in place of
    /// `original`, as a walk.
    fn steps(original: &str, written: &str) -> bool {
        assert_eq!(WALK_ITEM.matches(original).count(), 1, "{original}");
        let item = WALK_ITEM.replacen(original, written, 1);
        let query = query(&format!("WITH RECURSIVE {item} SELECT id FROM r"));
        stepped(&query.with.expect("query has a WITH").cte_tables[0]).is_some()
    }

    #[test]
    fn literals_a_role_name_stands_in_fold_as_postgresql_evaluates_them() {
        for (written, folded) in [
            ("'a' IN ('a', NULL)", Some("true")),
            ("'a' IN ('b', NULL)", Some("NULL")),
            ("'a' NOT IN ('b', NULL)", Some("NULL")),
            ("'a' NOT IN ('b')", Some("true")),
            ("NULL IN ('a')", Some("NULL")),
            ("'a' <> 'a'::text", Some("false")),
            ("'01'::int = '1'::int", None),
            ("CASE NULL WHEN NULL THEN 1 ELSE 2 END", Some("2")),
            ("CASE WHEN NULL THEN 1 END", Some("NULL")),
            ("CASE WHEN false THEN 1 WHEN x THEN 2 END", None),
            ("NULL AND false", Some("false")),
            ("NULL OR false", Some("NULL")),
            ("NULL AND NULL", Some("NULL")),
        ] {
            assert_eq!(
                folded_literal(&expression(written)).map(|value| value.to_string()),
                folded.map(str::to_owned),
                "{written}"
            );
        }
    }

    #[test]
    fn a_body_value_yields_alike_through_definers_and_builtins_reading_no_session_state() {
        use sql_traits::prelude::*;

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE SCHEMA authz;
             CREATE FUNCTION authz.flag() RETURNS BOOLEAN LANGUAGE sql STABLE AS 'SELECT true';
             CREATE FUNCTION authz.owned() RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'SELECT true';
             CREATE FUNCTION authz.rolled() RETURNS BOOLEAN LANGUAGE sql VOLATILE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp AS 'SELECT true';
             CREATE FUNCTION authz.invoked() RETURNS BOOLEAN LANGUAGE sql STABLE
               SET search_path = pg_catalog, pg_temp AS 'SELECT true';
             CREATE FUNCTION authz.kind_is(kind TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE
               SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT true';",
        )
        .expect("schema parses");
        for (value, alike) in [
            ("true", true),
            ("NULL", true),
            ("'true'", false),
            ("authz.owned()", true),
            ("authz.rolled()", false),
            ("authz.invoked()", false),
            ("authz.kind_is(current_setting('role'))", true),
            ("authz.kind_is(current_user::text)", false),
            ("1 = 1", true),
            ("1", false),
        ] {
            assert_eq!(
                yields_alike(
                    &database,
                    &ExpressionScope::Empty,
                    &expression("authz.flag()"),
                    &expression(value)
                ),
                alike,
                "{value}"
            );
        }
    }

    #[test]
    fn a_walk_is_read_only_from_a_union_of_a_seed_and_one_joined_step() {
        assert!(steps("r (id) AS", "r (id) AS"));
        assert!(steps("r (id) AS", "r AS"));
        for (original, written) in [
            (" UNION ", " INTERSECT "),
            (
                "UNION SELECT child.id FROM r JOIN public.resources child ON child.parent_id = r.id \
                 WHERE child.kind = 'folder'",
                "UNION (SELECT child.id FROM r JOIN public.resources child \
                 ON child.parent_id = r.id WHERE child.kind = 'folder')",
            ),
            ("'folder')", "'folder' ORDER BY 1)"),
            ("r (id) AS", "r (id, kind) AS"),
            (
                "r (id) AS (SELECT seed.id FROM",
                "r AS (SELECT seed.id, seed.kind FROM",
            ),
            (
                "JOIN public.resources child",
                "LEFT JOIN public.resources child",
            ),
            ("FROM r JOIN", "FROM public.resources parent JOIN"),
            ("SELECT child.id FROM r", "SELECT r.id FROM r"),
            (
                "JOIN public.resources child",
                "JOIN (SELECT * FROM public.resources) child",
            ),
            ("= r.id", "= r.id AND child.id > 0"),
            ("= r.id", "= 1"),
            ("= r.id", "= r.depth"),
        ] {
            assert!(!steps(original, written), "{written}");
        }
    }

    /// The test `walked_from` writes for a walk down `public.resources`
    /// from every row.
    const WALKED: &str = "\"id\" IN (WITH RECURSIVE \"0.walk\" (\"id\") AS (SELECT \"id\" FROM \
        public.resources WHERE TRUE UNION SELECT \"1.edge\".\"id\" FROM \"0.walk\" JOIN \
        public.resources AS \"1.edge\" ON \"1.edge\".\"parent_id\" = \"0.walk\".\"id\") \
        SELECT \"0.walk\".\"id\" FROM \"0.walk\")";

    #[test]
    fn only_the_test_walked_from_writes_is_read_back_as_a_walk() {
        assert!(walked_test(&expression(WALKED)).is_some());
        for (original, written) in [
            (
                "\"0.walk\".\"id\") SELECT",
                "\"0.walk\".\"id\"), \"other\" AS (SELECT 1) SELECT",
            ),
            ("\"0.walk\" (\"id\")", "\"0.walk\" (\"id\", \"kind\")"),
            ("FROM \"0.walk\")", "FROM \"0.walk\" ORDER BY 1)"),
            (
                "AS (SELECT \"id\" FROM public.resources WHERE TRUE UNION",
                "AS ((SELECT \"id\" FROM public.resources WHERE TRUE) UNION",
            ),
            (
                "FROM public.resources WHERE TRUE",
                "FROM public.resources, public.grants WHERE TRUE",
            ),
        ] {
            assert_eq!(WALKED.matches(original).count(), 1, "{original}");
            let written = WALKED.replacen(original, written, 1);
            assert!(walked_test(&expression(&written)).is_none(), "{written}");
        }
    }

    /// What [`walked_test`] reads the step of [`WALKED`] to state of the
    /// edge row once the step filters by `filter`.
    fn walked_filter(filter: &str) -> Option<Vec<String>> {
        let written = WALKED.replacen(
            "\"0.walk\".\"id\") SELECT",
            &format!("\"0.walk\".\"id\" WHERE {filter}) SELECT"),
            1,
        );
        walked_test(&expression(&written))
            .map(|walked| walked.filter.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn a_walked_step_reads_the_edge_row_only_outside_its_subqueries() {
        assert_eq!(
            walked_filter(
                "\"1.edge\".\"kind\" = 'folder' AND (\"1.edge\".\"organization_id\", $1) \
                 IN (SELECT * FROM authz.capped_kinds($1))"
            ),
            Some(vec![
                "\"kind\" = 'folder'".to_owned(),
                "(\"organization_id\", $1) IN (SELECT * FROM authz.capped_kinds($1))".to_owned(),
            ])
        );
        for filter in [
            "\"kind\" = 'folder'",
            "\"0.walk\".\"id\" > 0",
            "\"1.edge\".\"id\" IN (SELECT \"1.edge\".\"parent_id\")",
            "\"1.edge\".\"id\" IN (SELECT \"0\".\"parent_id\")",
            "EXISTS (SELECT 1 WHERE \"kind\" = 'folder')",
        ] {
            assert_eq!(walked_filter(filter), None, "{filter}");
        }
    }

    #[test]
    fn a_written_conjunction_keeps_each_condition_whole() {
        assert_eq!(written_conjunction(&[]), "TRUE");
        assert_eq!(
            written_conjunction(&[expression("a OR b"), expression("c")]),
            "(a OR b) AND (c)"
        );
        let built = |left: &str, op, right: &str| Expr::BinaryOp {
            left: Box::new(expression(left)),
            op,
            right: Box::new(expression(right)),
        };
        for (condition, text) in [
            (
                built("a", BinaryOperator::And, "b OR c"),
                "(a AND (b OR c))",
            ),
            (
                built("a OR b", BinaryOperator::And, "c"),
                "((a OR b) AND c)",
            ),
            (built("a AND b", BinaryOperator::Or, "c"), "(a AND b OR c)"),
            (built("a AND b", BinaryOperator::Eq, "c"), "((a AND b) = c)"),
            (
                Expr::IsNull {
                    expr: Box::new(built("a", BinaryOperator::Eq, "b")),
                    syntax: IsNullSyntax::IsNull,
                },
                "((a = b) IS NULL)",
            ),
            (
                Expr::IsNull {
                    expr: Box::new(expression("a")),
                    syntax: IsNullSyntax::IsNull,
                },
                "(a IS NULL)",
            ),
        ] {
            assert_eq!(written_conjunction(&[condition]), text);
        }
    }

    #[test]
    fn the_tested_row_is_read_bare_or_through_its_name_inside_subqueries() {
        let reading = expression(
            "kind = 'folder' AND EXISTS (SELECT 1 FROM public.grants AS \"1.0\" \
             WHERE \"1.0\".\"resource_id\" = \"0\".\"id\")",
        );
        assert_eq!(row_columns(&reading), ["kind", "id"]);
        assert!(reads_row_in_subquery(&reading));
        let apart = expression(
            "kind = 'folder' AND EXISTS (SELECT 1 FROM public.grants AS \"1.0\" \
             WHERE \"1.0\".\"role\" = 'admin')",
        );
        assert_eq!(row_columns(&apart), ["kind"]);
        assert!(!reads_row_in_subquery(&apart));
    }

    /// `hypothesis` widened to the sets `goal` tests rows against, each set
    /// yielding `narrow()` within each set yielding `wide()`.
    fn widened_to(hypothesis: &str, goal: &str) -> Expr {
        let goal = expression(goal);
        let mut sets = Vec::new();
        tested_sets(&goal, &mut sets);
        let within = |narrower: &Expr, wider: &Expr| -> Result<bool, LookupError> {
            Ok(narrower.to_string().contains("narrow()") && wider.to_string().contains("wide()"))
        };
        widened(&Flattened(&within), expression(hypothesis), &sets).expect("sets are compared")
    }

    #[test]
    fn a_test_against_a_set_within_the_goals_is_written_against_the_goals_set() {
        for (hypothesis, goal) in [
            ("x IN (SELECT narrow())", "x IN (SELECT wide()) OR y"),
            (
                "x = ANY (ARRAY(SELECT narrow())) AND y",
                "y AND x = ANY (ARRAY(SELECT wide()))",
            ),
        ] {
            assert_eq!(
                widened_to(hypothesis, goal),
                expression(&hypothesis.replace("narrow()", "wide()")),
                "{hypothesis}"
            );
        }
        for (hypothesis, goal) in [
            ("x IN (SELECT narrow())", "x = ANY (ARRAY(SELECT wide()))"),
            ("x = ANY (ARRAY(SELECT narrow()))", "x IN (SELECT wide())"),
            ("x IN (SELECT narrow())", "x IN (SELECT narrow())"),
            ("x IN (SELECT wide())", "x IN (SELECT narrow())"),
            ("NOT x IN (SELECT narrow())", "x IN (SELECT wide())"),
        ] {
            assert_eq!(
                widened_to(hypothesis, goal),
                expression(hypothesis),
                "{hypothesis}"
            );
        }
    }
}
