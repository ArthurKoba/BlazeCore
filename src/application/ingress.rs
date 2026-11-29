//! Stream setup ordering without protocol framing, clocks, or stream drivers.
use blazecore_domain::ingress::{
    Disposition, ReplyCheckpoint, RouteBudgetStart, SetupPhase, SetupStage,
};
use std::future::Future;

/// Runs admitted work until completion or cancellation, releasing permits last.
pub fn run_admitted<P, C, O>(
    permits: P,
    cancelled: C,
    operation: O,
) -> impl Future<Output = Option<O::Output>> + Send
where
    P: Send,
    C: Future + Send,
    O: Future + Send,
{
    let admitted = (operation, cancelled, permits);
    async move {
        // Capture the tuple as one value so an unpolled future also drops work first.
        let parts = admitted;
        let (operation, cancelled, _permits) = parts;
        let mut cancelled = core::pin::pin!(cancelled);
        let mut operation = core::pin::pin!(operation);
        std::future::poll_fn(|cx| {
            if cancelled.as_mut().poll(cx).is_ready() {
                return core::task::Poll::Ready(None);
            }
            operation.as_mut().poll(cx).map(Some)
        })
        .await
    }
}

pub trait PhaseBoundary {
    /// Root effects share this phase's deadline; a new connect phase gets a fresh budget.
    fn begin_phase(&mut self, phase: SetupPhase);
}
pub enum Failure<'a, E> {
    Blocked,
    Error { stage: SetupStage, error: &'a E },
}
#[derive(Debug)]
pub struct SetupError<E> {
    pub stage: SetupStage,
    pub error: E,
}
pub trait Context: PhaseBoundary + Send {
    type Prepared: Send;
    type Inspected: Send;
    type Route: Send;
    type Connected: Send;
    type Error: Send + Sync;

    fn route_budget_start(&self) -> RouteBudgetStart;
    fn prepare(&mut self) -> Result<Self::Prepared, Self::Error>;
    fn needs_early_ack(&self, prepared: &Self::Prepared) -> bool;
    fn early_ack(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn inspect(
        &mut self,
        prepared: Self::Prepared,
    ) -> impl Future<Output = Result<Self::Inspected, Self::Error>> + Send;
    fn evaluate_route(
        &mut self,
        inspected: Self::Inspected,
    ) -> impl Future<Output = Result<Self::Route, Self::Error>> + Send;
    fn disposition(&self, route: &Self::Route) -> Disposition;
    fn acquire(
        &mut self,
        route: Self::Route,
    ) -> impl Future<Output = Result<Self::Connected, Self::Error>> + Send;
    fn final_ack(
        &mut self,
        connected: &mut Self::Connected,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn initial_data(
        &mut self,
        connected: &mut Self::Connected,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn failure_reply(
        &mut self,
        failure: Failure<'_, Self::Error>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn cleanup(&mut self) -> impl Future<Output = ()> + Send;
}

/// Drives the protocol replies once the outbound route has been settled.
pub trait Responses: Send {
    type Connected: Send;
    type Error: Send + Sync;

    fn final_ack(
        &mut self,
        connected: &mut Self::Connected,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn initial_data(
        &mut self,
        connected: &mut Self::Connected,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn failure_reply(
        &mut self,
        failure: Failure<'_, Self::Error>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn cleanup(&mut self) -> impl Future<Output = ()> + Send;
}

impl<C: Context> Responses for C {
    type Connected = C::Connected;
    type Error = C::Error;

    async fn final_ack(&mut self, connected: &mut C::Connected) -> Result<(), C::Error> {
        Context::final_ack(self, connected).await
    }
    async fn initial_data(&mut self, connected: &mut C::Connected) -> Result<(), C::Error> {
        Context::initial_data(self, connected).await
    }
    async fn failure_reply(&mut self, failure: Failure<'_, C::Error>) -> Result<(), C::Error> {
        Context::failure_reply(self, failure).await
    }
    async fn cleanup(&mut self) {
        Context::cleanup(self).await;
    }
}

pub async fn setup<C: Context>(
    context: &mut C,
) -> Result<Option<C::Connected>, SetupError<C::Error>> {
    let acquired = acquire_route(context).await;
    finish(context, acquired).await
}

pub struct Acquired<C, E> {
    checkpoint: ReplyCheckpoint,
    result: Result<Option<C>, SetupError<E>>,
}

/// Resolve and acquire while the adapter retains its routing services.
pub async fn acquire_route<C: Context>(context: &mut C) -> Acquired<C::Connected, C::Error> {
    let mut checkpoint = ReplyCheckpoint::Pending;
    let result = async {
        let route = route(context, &mut checkpoint).await?;
        if context.disposition(&route) == Disposition::Blocked {
            return Ok(None);
        }
        context.begin_phase(SetupPhase::Connect);
        context
            .acquire(route)
            .await
            .map(Some)
            .map_err(|error| SetupError {
                stage: SetupStage::Connect,
                error,
            })
    }
    .await;
    Acquired { checkpoint, result }
}

/// Complete the same setup after a caller has released its routing services.
pub async fn finish<C: Responses>(
    context: &mut C,
    acquired: Acquired<C::Connected, C::Error>,
) -> Result<Option<C::Connected>, SetupError<C::Error>> {
    let Acquired {
        mut checkpoint,
        result,
    } = acquired;
    let mut connected = match result {
        Ok(Some(connected)) => connected,
        Ok(None) => {
            if checkpoint.may_fail()
                && let Err(error) = context.failure_reply(Failure::Blocked).await
            {
                context.cleanup().await;
                return Err(SetupError {
                    stage: SetupStage::FailureReply,
                    error,
                });
            }
            context.cleanup().await;
            return Ok(None);
        }
        Err(error) => return fail(context, checkpoint, error).await,
    };
    if checkpoint.may_fail() {
        checkpoint.commit();
        if let Err(error) = context.final_ack(&mut connected).await {
            drop(connected);
            return fail(
                context,
                checkpoint,
                SetupError {
                    stage: SetupStage::FinalAck,
                    error,
                },
            )
            .await;
        }
    }
    if let Err(error) = context.initial_data(&mut connected).await {
        drop(connected);
        return fail(
            context,
            checkpoint,
            SetupError {
                stage: SetupStage::InitialData,
                error,
            },
        )
        .await;
    }
    Ok(Some(connected))
}

async fn route<C: Context>(
    context: &mut C,
    checkpoint: &mut ReplyCheckpoint,
) -> Result<C::Route, SetupError<C::Error>> {
    let timing = context.route_budget_start();
    if timing == RouteBudgetStart::BeforePrepare {
        context.begin_phase(SetupPhase::Route);
    }
    let prepared = context.prepare().map_err(|error| SetupError {
        stage: SetupStage::Prepare,
        error,
    })?;
    if context.needs_early_ack(&prepared) {
        checkpoint.commit();
        context.early_ack().await.map_err(|error| SetupError {
            stage: SetupStage::EarlyAck,
            error,
        })?;
    }
    if timing == RouteBudgetStart::AfterEarlyAck {
        context.begin_phase(SetupPhase::Route);
    }
    let inspected = context
        .inspect(prepared)
        .await
        .map_err(|error| SetupError {
            stage: SetupStage::Inspect,
            error,
        })?;
    context
        .evaluate_route(inspected)
        .await
        .map_err(|error| SetupError {
            stage: SetupStage::Evaluate,
            error,
        })
}
async fn fail<C: Responses, T>(
    context: &mut C,
    checkpoint: ReplyCheckpoint,
    error: SetupError<C::Error>,
) -> Result<T, SetupError<C::Error>> {
    if checkpoint.may_fail()
        && let Err(reply_error) = context
            .failure_reply(Failure::Error {
                stage: error.stage,
                error: &error.error,
            })
            .await
    {
        context.cleanup().await;
        return Err(SetupError {
            stage: SetupStage::FailureReply,
            error: reply_error,
        });
    }
    context.cleanup().await;
    Err(error)
}

#[cfg(test)]
mod tests;
