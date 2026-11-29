//! Preparation sequence for the desktop process before its workers start.

use core::future::Future;

pub trait Effects: Send {
    type Configs: Send;
    type Candidate: Send;
    type Error: Send;

    /// Shutdown has priority over a ready load result and returns `None`.
    fn load_configs_unless_shutdown(
        &mut self,
    ) -> impl Future<Output = Result<Option<Self::Configs>, Self::Error>> + Send;

    fn prepare_network_session(
        &mut self,
        configs: &Self::Configs,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Shutdown has priority over a ready candidate result and returns `None`.
    fn prepare_tracked_candidate_unless_shutdown(
        &mut self,
        configs: Self::Configs,
    ) -> impl Future<Output = Result<Option<Self::Candidate>, Self::Error>> + Send;

    fn prepare_and_attach_network(
        &mut self,
        candidate: &mut Self::Candidate,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn reserve_listeners(&mut self, candidate: &mut Self::Candidate) -> Result<(), Self::Error>;

    fn activate_reload_watches(&mut self, candidate: &Self::Candidate);
}

pub async fn prepare<E: Effects>(effects: &mut E) -> Result<Option<E::Candidate>, E::Error> {
    let Some(configs) = effects.load_configs_unless_shutdown().await? else {
        return Ok(None);
    };
    effects.prepare_network_session(&configs).await?;
    let Some(mut candidate) = effects
        .prepare_tracked_candidate_unless_shutdown(configs)
        .await?
    else {
        return Ok(None);
    };
    effects.prepare_and_attach_network(&mut candidate).await?;
    effects.reserve_listeners(&mut candidate)?;
    effects.activate_reload_watches(&candidate);
    Ok(Some(candidate))
}

#[cfg(test)]
mod tests;
