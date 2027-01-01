//! What expressions evaluate to on the rows of a table, each read answered
//! once per run.

use sql_traits::{
    errors::LookupError,
    structs::{Assumption, ExpressionTruth, IdentifierCase, TruthMemo},
    traits::{CheckConstraintLike, DatabaseLike, TableLike},
};
use sqlparser::ast::Expr;

use crate::rules::{existence_oracle_support::ArmProofs, helper_set_support::HelperBodies};

/// What a run reads of the schema once for every rule and object asking.
#[derive(Default)]
pub(crate) struct RunReads {
    pub(crate) bodies: HelperBodies,
    pub(crate) proofs: ArmProofs,
}

/// A database and the truths read from it during one run.
pub(crate) struct RunTruths<'run, DB> {
    database: &'run DB,
    memo: TruthMemo<'run>,
    kept: RunReads,
}

impl<'run, DB: DatabaseLike> RunTruths<'run, DB> {
    pub(crate) fn new(database: &'run DB) -> Self {
        Self {
            database,
            memo: TruthMemo::new(),
            kept: RunReads::default(),
        }
    }

    pub(crate) fn lend(&self) -> Truths<'_, DB> {
        Truths {
            database: self.database,
            reads: self,
        }
    }
}

/// The reads of [`RunTruths`] without its lifetime, which [`TruthMemo`] keeps
/// invariant and every type holding a [`Truths`] would otherwise have to name.
trait ReadTruths<DB: DatabaseLike> {
    fn kept(&self) -> &RunReads;

    fn expression_truth(
        &self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
    ) -> Result<ExpressionTruth, LookupError>;

    fn truth_under(
        &self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError>;

    fn check_truth_under(
        &self,
        check: &DB::CheckConstraint,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError>;
}

impl<DB: DatabaseLike> ReadTruths<DB> for RunTruths<'_, DB> {
    fn kept(&self) -> &RunReads {
        &self.kept
    }

    fn expression_truth(
        &self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
    ) -> Result<ExpressionTruth, LookupError> {
        table.expression_truth_memoized(self.database, expression, case, &self.memo)
    }

    fn truth_under(
        &self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        table.truth_under_memoized(self.database, expression, case, assumptions, &self.memo)
    }

    fn check_truth_under(
        &self,
        check: &DB::CheckConstraint,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        check.truth_under_memoized(self.database, assumptions, &self.memo)
    }
}

/// A database lent with the truths its run has read so far. A function that
/// reads a truth, itself or through another, takes this in place of the
/// database.
pub(crate) struct Truths<'db, DB> {
    database: &'db DB,
    reads: &'db (dyn ReadTruths<DB> + 'db),
}

impl<DB> Clone for Truths<'_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB> Copy for Truths<'_, DB> {}

impl<'db, DB: DatabaseLike> Truths<'db, DB> {
    pub(crate) const fn database(self) -> &'db DB {
        self.database
    }

    /// What the run read so far besides truths.
    pub(crate) fn kept(self) -> &'db RunReads {
        self.reads.kept()
    }

    /// [`TableLike::expression_truth`] of `table`.
    pub(crate) fn expression_truth(
        self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
    ) -> Result<ExpressionTruth, LookupError> {
        self.reads.expression_truth(table, expression, case)
    }

    /// [`TableLike::truth_under`] of `table`.
    pub(crate) fn truth_under(
        self,
        table: &DB::Table,
        expression: &Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        self.reads.truth_under(table, expression, case, assumptions)
    }

    /// [`CheckConstraintLike::truth_under`] of `check`.
    pub(crate) fn check_truth_under(
        self,
        check: &DB::CheckConstraint,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        self.reads.check_truth_under(check, assumptions)
    }
}
