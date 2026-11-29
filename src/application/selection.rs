//! Manual selection use cases. Persistence succeeds before explicit state changes.
use blazecore_domain::manual_selection::{self, Choices, ExplicitSelections, SelectorDefinitions};

pub trait SelectionPersistence {
    type Error;

    fn check_capacity(
        &self,
        definitions: &SelectorDefinitions,
        explicit: &ExplicitSelections,
    ) -> Result<(), Self::Error>;

    fn persist(&mut self, explicit: &ExplicitSelections) -> Result<(), Self::Error>;
}

impl<P: SelectionPersistence> SelectionPersistence for Option<P> {
    type Error = P::Error;

    fn check_capacity(
        &self,
        definitions: &SelectorDefinitions,
        explicit: &ExplicitSelections,
    ) -> Result<(), Self::Error> {
        match self {
            Some(persistence) => persistence.check_capacity(definitions, explicit),
            None => Ok(()),
        }
    }

    fn persist(&mut self, explicit: &ExplicitSelections) -> Result<(), Self::Error> {
        match self {
            Some(persistence) => persistence.persist(explicit),
            None => Ok(()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError<E> {
    Rule(manual_selection::SelectionError),
    Persistence(E),
}

pub struct SelectionState {
    explicit: ExplicitSelections,
}

impl SelectionState {
    pub fn new(explicit: ExplicitSelections) -> Self {
        Self { explicit }
    }

    pub fn explicit(&self) -> &ExplicitSelections {
        &self.explicit
    }

    pub fn prepare<P: SelectionPersistence>(
        &self,
        definitions: &SelectorDefinitions,
        persistence: &P,
    ) -> Result<Choices, SelectionError<P::Error>> {
        manual_selection::validate(definitions).map_err(SelectionError::Rule)?;
        self.reconcile(definitions, persistence)
    }

    pub fn reconcile<P: SelectionPersistence>(
        &self,
        definitions: &SelectorDefinitions,
        persistence: &P,
    ) -> Result<Choices, SelectionError<P::Error>> {
        persistence
            .check_capacity(definitions, &self.explicit)
            .map_err(SelectionError::Persistence)?;
        Ok(manual_selection::effective(definitions, &self.explicit))
    }

    pub fn select<P: SelectionPersistence>(
        &mut self,
        definitions: &SelectorDefinitions,
        group: &str,
        member: &str,
        persistence: &mut P,
    ) -> Result<Choices, SelectionError<P::Error>> {
        manual_selection::validate_member(definitions, group, member)
            .map_err(SelectionError::Rule)?;
        let mut explicit = self.explicit.clone();
        explicit.insert(group.to_owned(), member.to_owned());
        let choices = manual_selection::effective(definitions, &explicit);
        persistence
            .persist(&explicit)
            .map_err(SelectionError::Persistence)?;
        self.explicit = explicit;
        Ok(choices)
    }
}

#[cfg(test)]
mod tests;
