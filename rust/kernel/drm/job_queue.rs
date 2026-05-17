// SPDX-License-Identifier: GPL-2.0
//
// Copyright (C) 2025, 2026 Red Hat Inc.:
//   - Philipp Stanner <pstanner@redhat.com>

//! Job Queue - An XArray-backed pipeline that manages job dependencies
//!
//! This module provides a simplified alternative to the DRM GPU scheduler for
//! firmware-assisted GPU scheduling scenarios. Instead of making scheduling
//! decisions, it focuses on dependency tracking, driver submission, and
//! lifecycle management.
//!
//! # Architecture
//!
//! Jobs live in a single XArray, allocated via `xa_alloc_cyclic`. Each job
//! progresses through an ordered sequence of pipeline stages. Every stage owns
//! a [`WrapRange`] cursor into the XArray; stage transitions are O(1) cursor
//! advances and involve no data copies.
//!
//! ## Stage layout
//!
//! The pipeline is represented as `JobQueueInner::stages: KVec<StageKind<T>>`,
//! assembled once at construction time by [`JobQueue::new`]:
//!
//! ```text
//! [WaitingForDeps, WaitingForExec, <driver stages or Executing>]
//!       0               1                    2..
//! ```
//!
//! Each index `i` has a matching `PipelineState::stage_ranges[i]` holding the
//! XArray indices of jobs currently at that stage.
//!
//! ## Built-in stages
//!
//! - **WaitingForDeps** — waits for all dependency fences. Walks them one
//!   at a time: registers a callback on the next unsignaled fence, fires
//!   `check_progress()` when it signals, and advances when all are met.
//!   A queue with [`PipelineBuilder::set_serial_execution`] does not wait on
//!   its own fences, found directly or within a short chain passed to
//!   [`JobQueue::prepare`].
//!
//! - **WaitingForExec** — calls the driver's [`QueueOps::submit`]. On
//!   `Submitted` the job advances; on `NoResources` it stays and is retried
//!   once a later stage advances a job, on a later tick, or on
//!   [`JobQueue::wake`]; on `Err` it is retired to Done.
//!   `NoResourcesFor` also retries the submit after a delay.
//!   A callback on the public submit fence ensures a tick fires when the
//!   driver eventually signals it.
//!
//! - **Executing** (only when no driver stages are given) — advances
//!   the job as soon as its submit fence signals. Preserves the original
//!   three-stage (WaitingForDeps -> WaitingForExec -> Executing -> Done)
//!   behaviour.
//!
//! ## Driver-defined stages
//!
//! Drivers supply zero or more stages via [`PipelineBuilder`]. They are
//! appended after `WaitingForExec`, replacing `Executing`. Each stage implements
//! [`StageOps`] and returns a [`StageAdvance`] variant:
//!
//! - `Advance`   — move to the next stage (or Done if already last)
//! - `Wait`      — park until the next external tick
//! - `WaitOn`    — register a fence callback; re-run when it fires
//! - `WaitFor`   — schedule a delayed work item; re-run after the delay
//! - `TimedOut`  — retire the job to Done with an error
//!
//! ## Stage iteration order
//!
//! `check_progress()` processes the exec stage first, moving jobs into it
//! from the deps stage one at a time, so a job reaches the driver as soon as
//! its dependencies are met. Later stages run next. A blocked submit is
//! retried once a later stage advances a job, which may free resources
//! (e.g. ring-buffer slots) it needs.
//!
//! ## Lock topology
//!
//! Two mutexes prevent deadlocks between `submit()` and `check_progress()`:
//!
//! - **`inbox`** — guards `InboxState` (the XArray and cyclic-alloc cursor).
//!   Held only briefly at submission time and at the very start of each
//!   `check_progress()` to drain new entries.
//!
//! - **`state`** — guards `PipelineState` (all stage ranges). Held for the
//!   entire duration of `check_progress()`, but never during `submit()`.
//!   This lets the driver call back into the queue from its `submit()`
//!   implementation (e.g. to query fence state) without deadlocking.
//!
//! - **`fifo`**: the XArray's own `xa_lock` spinlock. Orders a
//!   [`JobQueue::commit`] insertion against the terminal-cancel latch.
//!
//! - **Done** — Entries are removed from the XArray and dropped in process
//!   context via `cleanup_work` so that `JobEntry` is never freed in IRQ or
//!   atomic context.
//!
//! ## Teardown
//!
//! Dropping a [`JobQueue`] calls [`JobQueue::cancel_all`], which synchronously
//! drains the entire pipeline:
//!
//! - All dependency, progress, and stage-wake callbacks are unregistered before
//!   any entry is freed, so no stale callbacks fire after drop returns.
//! - Every fence that passed through [`JobQueue::commit`] is guaranteed to
//!   signal, either normally or with `ECANCELED`, before drop returns.
//! - Jobs at stages beyond `WaitingForExec` — those already handed to hardware —
//!   are waited on before cancellation. Use
//!   [`PipelineBuilder::set_cancel_timeout`] to bound this wait. The wait is
//!   not allowed inside a dma-fence signalling section, even when bounded.
//! - The driver's [`QueueOps`] methods are never called again after drop returns.
//!
//! Together these guarantees make teardown straightforward to reason about: no
//! fence callback or scheduled work item can fire against hardware or firmware
//! state that has already been freed. In the common synchronous case this
//! holds directly — the queue is fully quiesced before the surrounding driver
//! struct's destructor can free any of that state. For async teardown the same
//! invariant must be maintained by the driver; see below.
//!
//! ### Terminal cancel
//!
//! [`JobQueue::cancel_all`] latches the queue under `fifo` before it drains,
//! and [`JobQueue::commit`] inserts under the same lock. A racing commit
//! either lands before the drain or observes the latch and is refused.
//!
//! A [`PreparedJob`] still outstanding at cancel time is covered the same way.
//! Its reserved index stops the drain, and committing in prepare order keeps a
//! live job from being stranded behind it.
//!
//! No job reaches [`QueueOps`] once `cancel_all` returns, so a later tick
//! finds no live job.
//!
//! ### Async teardown
//!
//! Drivers that need firmware round-trips before the queue is torn down (e.g.
//! to deregister a context with the firmware) can wrap [`JobQueue`] in a driver
//! type and defer the drop:
//!
//! ```ignore
//! struct ExecQueue<T: QueueOps> {
//!     job_queue: JobQueue<T>,
//!     // ... firmware handles, etc.
//! }
//!
//! impl<T: QueueOps> ExecQueue<T> {
//!     fn destroy(self) {
//!         // Park first: prevents check_progress() from calling StageOps
//!         // callbacks while firmware state is being torn down.
//!         self.job_queue.park();
//!         // Move into async work on a device-level workqueue.
//!         // When the firmware round-trips finish, drop(self) runs
//!         // cancel_all() as usual.
//!     }
//! }
//! ```
//!
//! Parking before starting async teardown is important: without it, fence
//! callbacks could fire [`check_progress`](JobQueue::check_progress) during
//! the firmware teardown window, invoking driver stage callbacks against
//! partially-torn-down state. All resources held by the queue (the job data,
//! the [`QueueOps`] handler, any `Arc`s inside it) stay alive until drop
//! completes normally.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{
    c_str,
    dma_buf::dma_fence::{
        CallbackError,
        DmaFenceContext,
        DmaFenceDelayedWork,
        DmaFenceDelayedWorkItem,
        DmaFenceWork,
        DmaFenceWorkItem,
        DmaFenceWorkqueue,
        DriverDmaFence,
        DriverDmaFenceOps,
        FenceCallback,
        FenceCallbackRegistration,
        FenceWaitResult,
        PublicDmaFence, //
        Published,
        UninitDmaFence,
    },
    error::Result,
    impl_has_dma_fence_delayed_work,
    impl_has_dma_fence_work,
    pr_err_once, //
    pr_warn_once,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        Arc,
        LockClassKey,
        Mutex, //
    },
    time::{msecs_to_jiffies, Delta, Instant, Jiffies, Monotonic},
    xarray::{
        AllocKind,
        Guard,
        ReservedIndex,
        XArray,
        XaLimit, //
    },
};

use super::job_queue_trace as trace_dbg;

#[derive(Clone, Copy)]
/// Lock classes used by a [`JobQueue`] instance.
pub struct JobQueueLockClasses {
    /// Lock class for the queue inbox mutex.
    pub inbox: &'static LockClassKey,
    /// Lock class for the pipeline state mutex.
    pub state: &'static LockClassKey,
    /// Lock class for the main progress work item.
    pub work: &'static LockClassKey,
    /// Lock class for the deferred cleanup work item.
    pub cleanup_work: &'static LockClassKey,
    /// Lock class for the stage progress delayed work item.
    pub stage_work: &'static LockClassKey,
    /// Lock class for the stage progress timer.
    pub stage_timer: &'static LockClassKey,
    /// Lock class for per-job driver submit fences.
    pub driver_fence: &'static LockClassKey,
}

/// The result returned by a stage's [`StageOps::process`] call.
///
/// # Examples
///
/// A stage that waits for hardware completion and enforces a 5-second deadline:
///
/// ```ignore
/// fn process(&self, ctx: &StageContext<'_, T>) -> StageAdvance {
///     if ctx.submit_fence.is_signaled() {
///         return StageAdvance::Advance;
///     }
///     let elapsed = msecs_to_jiffies(ctx.stage_elapsed().as_millis().max(0) as u32);
///     if elapsed >= self.timeout {
///         // Deadline passed — kick off a GPU reset and retire the job.
///         self.trigger_reset(ctx.job);
///         return StageAdvance::TimedOut(ETIMEDOUT);
///     }
///     // Schedule a wakeup at the deadline so we don't miss it.
///     StageAdvance::WaitFor(self.timeout - elapsed)
/// }
/// ```
pub enum StageAdvance {
    /// The job has passed this stage; advance it to the next, or to Done.
    Advance,
    /// Re-check when `fence` signals.
    ///
    /// The pipeline registers a callback on `fence` and re-invokes
    /// [`StageOps::process`] when it fires.
    WaitOn(ARef<PublicDmaFence>),
    /// Re-check after `delay` jiffies.
    ///
    /// Useful for polling intervals or deadline timers. The pipeline schedules
    /// a delayed work item and re-invokes [`StageOps::process`] when it fires.
    WaitFor(Jiffies),
    /// Re-check on the next external tick (new submission, fence signal, or
    /// explicit driver wakeup). Use when there is no fence or deadline to wait on.
    Wait,
    /// The job failed; it is retired to Done immediately.
    ///
    /// If the job was already submitted to hardware, the driver must eventually
    /// signal the submit fence (e.g. after a GPU reset).
    TimedOut(Error),
}

/// Per-job context passed to [`StageOps::process`].
///
/// Provides access to the job's data, its submit fence, and timing
/// information. Use [`stage_elapsed`](Self::stage_elapsed) to enforce
/// per-stage deadlines and [`pipeline_elapsed`](Self::pipeline_elapsed) for
/// a total pipeline deadline.
///
/// # Examples
///
/// A stage with both a per-stage and a total pipeline timeout:
///
/// ```ignore
/// fn process(&self, ctx: &StageContext<'_, T>) -> StageAdvance {
///     if ctx.submit_fence.is_signaled() {
///         return StageAdvance::Advance;
///     }
///     let stage_elapsed    = msecs_to_jiffies(ctx.stage_elapsed().as_millis().max(0) as u32);
///     let pipeline_elapsed = msecs_to_jiffies(ctx.pipeline_elapsed().as_millis().max(0) as u32);
///     if stage_elapsed >= self.hw_timeout || pipeline_elapsed >= self.pipeline_timeout {
///         self.trigger_reset(ctx.job);
///         return StageAdvance::TimedOut(ETIMEDOUT);
///     }
///     // Wake at whichever deadline comes first.
///     StageAdvance::WaitFor((self.hw_timeout - stage_elapsed).min(self.pipeline_timeout - pipeline_elapsed))
/// }
/// ```
pub struct StageContext<'a, T: QueueOps> {
    /// The driver's job data.
    pub job: &'a T::Job,
    /// Monotonic job counter.
    pub counter: u64,
    /// The public submit fence for this job.
    pub submit_fence: &'a ARef<PublicDmaFence>,
    entered_at: Instant<Monotonic>,
    pipeline_entered_at: Instant<Monotonic>,
}

impl<'a, T: QueueOps> StageContext<'a, T> {
    /// Returns how long this job has been in the current stage.
    ///
    /// The clock resets on every stage transition, so this always measures
    /// time since the job entered the current stage only.
    pub fn stage_elapsed(&self) -> Delta {
        self.entered_at.elapsed()
    }

    /// Returns how long this job has been in the pipeline since it was first
    /// committed (i.e. its total age across all stages, from deps to done).
    ///
    /// This clock never resets. Combine with a pipeline timeout set via
    /// [`PipelineBuilder::set_pipeline_timeout`] to enforce an end-to-end
    /// deadline, or check it directly in a driver stage.
    pub fn pipeline_elapsed(&self) -> Delta {
        self.pipeline_entered_at.elapsed()
    }
}

/// A driver-defined pipeline stage.
///
/// Implement this trait to add custom logic between hardware submission and
/// job completion. Stages are applied in the order they are added to
/// [`PipelineBuilder`], after the job has been handed to hardware.
///
/// The pipeline calls [`process`](Self::process) on the job at the head of
/// the stage; jobs behind it are not processed until the front advances.
/// All methods are called from process context.
///
/// # Examples
///
/// A stage that waits for hardware completion with a configurable timeout:
///
/// ```ignore
/// struct HwStage {
///     timeout: Jiffies,
/// }
///
/// impl StageOps<MyHandler> for HwStage {
///     fn process(&self, ctx: &StageContext<'_, MyHandler>) -> StageAdvance {
///         if ctx.submit_fence.is_signaled() {
///             return StageAdvance::Advance;
///         }
///         let elapsed = msecs_to_jiffies(ctx.stage_elapsed().as_millis().max(0) as u32);
///         if elapsed >= self.timeout {
///             ctx.job.device.reset();
///             return StageAdvance::TimedOut(EIO);
///         }
///         StageAdvance::WaitFor(self.timeout - elapsed)
///     }
///
///     fn teardown(&self, _job: &MyJob, counter: u64) {
///         pr_warn!("Job {} cancelled in hw stage\n", counter);
///     }
/// }
/// ```
pub trait StageOps<T: QueueOps>: Send + Sync + 'static {
    /// Called by the pipeline on each progress tick for the job at the head
    /// of this stage. Returns what the pipeline should do next.
    fn process(&self, ctx: &StageContext<'_, T>) -> StageAdvance;

    /// Called when a job that was in this stage is cancelled (e.g. via
    /// [`JobQueue::cancel_all`]) without completing the stage normally.
    /// The implementation should release any per-stage resources that were
    /// allocated when the job entered this stage.  The default does nothing.
    fn teardown(&self, _job: &T::Job, _counter: u64) {}
}

/// Builder for a driver-defined list of pipeline stages.
///
/// Driver stages run after the job has been submitted to hardware. If no
/// stages are added, the pipeline advances jobs as soon as their submit
/// fence signals.
///
/// Pass the finished builder to [`JobQueue::new`].
///
/// # Examples
///
/// A queue with a 5-second per-stage hw timeout:
///
/// ```ignore
/// let pipeline = PipelineBuilder::new()
///     .add_stage(HwStage { timeout: msecs_to_jiffies(5000) })?;
/// let queue = JobQueue::new(handler, wq, aux_wq, pipeline)?;
/// ```
///
/// A queue with a 10-second total pipeline deadline:
///
/// ```ignore
/// let pipeline = PipelineBuilder::new()
///     .set_pipeline_timeout(msecs_to_jiffies(10000))
///     .add_stage(HwStage { timeout: msecs_to_jiffies(5000) })?;
/// let queue = JobQueue::new(handler, wq, aux_wq, pipeline)?;
/// ```
pub struct PipelineBuilder<T: QueueOps> {
    stages: KVec<Arc<dyn StageOps<T>>>,
    pipeline_timeout: Option<Jiffies>,
    cancel_timeout: Option<Jiffies>,
    serial_execution: bool,
}

impl<T: QueueOps> Default for PipelineBuilder<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: QueueOps> PipelineBuilder<T> {
    /// Create an empty builder with no stages and no pipeline timeout.
    pub fn new() -> Self {
        Self {
            stages: KVec::new(),
            pipeline_timeout: None,
            cancel_timeout: None,
            serial_execution: false,
        }
    }

    /// Append a driver-defined stage.
    ///
    /// Stages are applied in the order they are added, after the job has
    /// been submitted to hardware.
    pub fn add_stage<S: StageOps<T>>(mut self, stage: S) -> Result<Self> {
        let arc: Arc<dyn StageOps<T>> = Arc::new(stage, GFP_KERNEL)?;
        self.stages.push(arc, GFP_KERNEL)?;
        Ok(self)
    }

    /// Set a total pipeline timeout.
    ///
    /// Jobs that remain in the pipeline for longer than `timeout` jiffies
    /// are retired with [`ETIMEDOUT`]. The built-in stages enforce this
    /// automatically; driver stages can observe the total elapsed time via
    /// [`StageContext::pipeline_elapsed`].
    pub fn set_pipeline_timeout(mut self, timeout: Jiffies) -> Self {
        self.pipeline_timeout = Some(timeout);
        self
    }

    /// Set the per-entry timeout used in [`JobQueue::cancel_all`] when waiting
    /// for hardware fences to signal.
    ///
    /// If not set, teardown waits indefinitely. Drivers that interact with
    /// firmware should set this to a value slightly longer than their longest
    /// expected firmware round-trip.
    pub fn set_cancel_timeout(mut self, timeout: Jiffies) -> Self {
        self.cancel_timeout = Some(timeout);
        self
    }

    /// Declare that the driver runs the jobs of the queue one at a time, in
    /// submission order.
    ///
    /// The driver must not start a job accepted by [`QueueOps::submit`] before
    /// every job it accepted earlier on the queue has completed and its writes
    /// are visible. A dependency on a fence of the queue is then met by
    /// submission order, so the queue drops it, including when it is one of
    /// the links of a short `dma_fence_chain` passed to [`JobQueue::prepare`].
    ///
    /// [`JobQueue::new`] rejects it together with
    /// [`Self::set_pipeline_timeout`]. A job that the timeout retires before
    /// submission is canceled only at cleanup, so a later job that no longer
    /// waits on it could signal first.
    pub fn set_serial_execution(mut self) -> Self {
        self.serial_execution = true;
        self
    }
}

/// Internal representation of a pipeline stage stored in
/// [`JobQueueInner::stages`]. Built-in stages carry no data; driver stages
/// wrap an [`Arc`]-ed [`StageOps`] implementation.
#[allow(dead_code)]
enum StageKind<T: QueueOps> {
    /// Walk dependency fences one at a time, advancing when all are met.
    WaitingForDeps,
    /// Call the driver's [`QueueOps::submit`]; advance on acceptance.
    WaitingForExec,
    /// Default HW-wait: advance when the submit fence signals.
    /// Used when the driver supplies no custom stages.
    Executing,
    /// A driver-provided stage (replaces [`Executing`] when present).
    Driver(Arc<dyn StageOps<T>>),
}

/// Index of [`StageKind::WaitingForDeps`] in [`JobQueueInner::stages`].
const DEPS_STAGE_IDX: usize = 0;

/// Index of [`StageKind::WaitingForExec`] in [`JobQueueInner::stages`].
const EXEC_STAGE_IDX: usize = 1;

/// The most `dma_fence_chain` links that [`JobQueue::prepare`] walks for the
/// dependencies of one job under serial execution, to bound the cost of the
/// walk.
const MAX_DEP_WALK: usize = 512;

/// The result of a driver's submit call.
pub enum SubmitResult<FD: DriverDmaFenceOps> {
    /// The driver accepted the job and took ownership of the submit fence.
    /// The driver must eventually call [`DriverDmaFence::signal`] when the
    /// job completes or fails (directly or via a registered callback).
    Submitted,
    /// The driver has no resources available (e.g. ring buffer full).
    /// The fence is returned so the pipeline can retry on the next progress
    /// check, which is triggered by job completions, new submissions, or
    /// [`JobQueue::wake`].
    NoResources(DriverDmaFence<FD, Published>),
    /// Like [`SubmitResult::NoResources`], and the pipeline also retries
    /// after the given delay through the stage timer. A stage timer already
    /// pending is not shortened.
    NoResourcesFor(DriverDmaFence<FD, Published>, Jiffies),
}

/// A read-only reference to a submitted job, provided to the driver's submit
/// callback.
pub struct JobRef<'a, J: Send + Sync + 'static> {
    /// The driver's job data.
    pub job: &'a J,
    /// The public fence that will be signaled when this job completes.
    pub submit_fence: &'a ARef<PublicDmaFence>,
    /// Monotonic job counter, useful for debug/logging.
    pub counter: u64,
}

/// Driver callbacks for [`JobQueue`] -- all calls happen in process context.
pub trait QueueOps: Send + Sync + 'static {
    /// The type of job this handler processes.
    type Job: Send + Sync + 'static;

    /// The driver data type embedded in submit fences.
    ///
    /// Use a zero-sized type to avoid per-job allocation overhead.
    type FenceData: DriverDmaFenceOps + Send + 'static;

    /// Returns the lock classes used by this queue's internal primitives.
    fn lock_classes() -> JobQueueLockClasses;

    /// Submit a job to the hardware. Called from process context.
    ///
    /// `fence` is owned by the call. On [`SubmitResult::Submitted`] the driver
    /// takes ownership and must eventually call [`DriverDmaFence::signal`]
    /// (directly or via a callback) when the job completes or fails. On
    /// [`SubmitResult::NoResources`] or [`SubmitResult::NoResourcesFor`] the
    /// fence is returned to the queue for the next retry. On `Err(..)` the
    /// driver must signal `fence` with the error before returning.
    fn submit(
        &self,
        job: &JobRef<'_, Self::Job>,
        fence: DriverDmaFence<Self::FenceData, Published>,
        wq: &DmaFenceWorkqueue,
    ) -> Result<SubmitResult<Self::FenceData>>;
}

/// A wrapping range over `u32` indices.
///
/// Used to track which XArray indices belong to each pipeline stage.
/// Handles wraparound at `u32::MAX` via wrapping arithmetic.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct WrapRange {
    start: u32,
    end: u32,
}

#[allow(dead_code)]
impl WrapRange {
    const fn new() -> Self {
        Self { start: 0, end: 0 }
    }

    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    fn contains(&self, idx: u32) -> bool {
        idx.wrapping_sub(self.start) < self.end.wrapping_sub(self.start)
    }

    fn pop_front(&mut self) -> Option<u32> {
        if self.is_empty() {
            None
        } else {
            let idx = self.start;
            self.start = self.start.wrapping_add(1);
            Some(idx)
        }
    }

    fn push_back(&mut self) -> u32 {
        let idx = self.end;
        self.end = self.end.wrapping_add(1);
        idx
    }
}

/// Delay in milliseconds before retrying a dependency whose callback
/// failed to register.
const DEP_POLL_INTERVAL_MS: u32 = 10;

/// Dependency tracking state for a single job.
#[allow(dead_code)]
struct JobDependencies<T: QueueOps> {
    /// All dependency fences, set at submit time.
    fences: KVVec<ARef<PublicDmaFence>>,
    /// Which dependency we're currently waiting on.
    current_idx: usize,
    /// The currently active dependency callback (at most one at a time).
    active_cb: Option<Pin<KBox<FenceCallbackRegistration<DepCallback<T>>>>>,
    /// Pre-allocated uninitialised storage for the per-dep callback
    /// registrations. Sized at `prepare()` time to match the total dep
    /// capacity, so `process_deps()` can register a callback with no
    /// allocation under the pipeline state mutex.
    prealloc_cbs: KVVec<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<DepCallback<T>>>>>,
}

/// A single per-job allocation stored in the XArray.
///
/// Each job gets exactly one `JobEntry` that lives for its entire lifetime in
/// the pipeline.
#[allow(dead_code)]
struct JobEntry<T: QueueOps> {
    /// The driver's job data.
    job: Arc<T::Job>,

    /// The public fence returned to the caller of `submit()`. Shared with
    /// dependency waiters and other observers.
    submit_fence: ARef<PublicDmaFence>,

    /// The driver-side submit fence handle. Present from job creation until
    /// the job is passed to [`QueueOps::submit`]; `None` thereafter (the
    /// driver owns it and will signal it when done, or on drop signals
    /// `ECANCELED`).
    submit_fence_drv: Option<DriverDmaFence<T::FenceData, Published>>,

    /// Monotonic job counter for debugging.
    counter: u64,

    deps: JobDependencies<T>,

    /// Callback registered on the submit fence to trigger a pipeline check
    /// promptly when the driver signals it.
    progress_cb: Option<Pin<KBox<FenceCallbackRegistration<ProgressCallback<T>>>>>,

    /// Timestamp of when the job entered the current stage.
    stage_entered_at: Instant<Monotonic>,

    /// Timestamp of when the job first entered the pipeline (set at commit
    /// time, never reset). Exposed via [`StageContext::pipeline_elapsed`].
    pipeline_entered_at: Instant<Monotonic>,

    /// Optional callback registered when a stage returns [`StageAdvance::WaitOn`].
    stage_wake_cb: Option<Pin<KBox<FenceCallbackRegistration<StageWakeCallback<T>>>>>,

    /// Pre-allocated uninitialised storage for the progress callback registered
    /// in [`process_exec`](JobQueueInner::process_exec). Consumed on the
    /// first `Submitted` transition, after which any re-registration falls
    /// back to `GFP_NOWAIT`.
    prealloc_progress_cb:
        Option<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<ProgressCallback<T>>>>>,

    /// Pre-allocated uninitialised storage for the stage-wake callback
    /// registered in [`step_stage`](JobQueueInner::step_stage) on
    /// [`StageAdvance::WaitOn`]. Consumed once; subsequent `WaitOn`
    /// registrations for the same entry fall back to `GFP_NOWAIT`.
    prealloc_stage_cb:
        Option<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<StageWakeCallback<T>>>>>,

    /// Set when a stage returns [`StageAdvance::TimedOut`].
    ///
    /// Instead of jumping directly to `done_range` (which would corrupt the
    /// contiguous [`WrapRange`] invariant), the entry carries this flag and
    /// drains naturally through each subsequent stage. At the top of
    /// [`step_stage`](JobQueueInner::step_stage) the flag is checked;
    /// if set, the stage's [`StageOps::teardown`] is called (for driver stages)
    /// and [`StageAdvance::Advance`] is returned immediately, skipping
    /// [`StageOps::process`].
    timed_out: bool,
}

/// An XArray entry for a single job, used throughout its lifetime in the queue.
///
/// While a job is being prepared (between [`prepare()`] and [`commit()`]) the
/// entry exists in the `Reserved` variant.  [`commit()`] transitions it to
/// `Live` in-place -- no allocation at commit time.  The `Reserved` entry is
/// erased when the [`PreparedJob`] is dropped on rollback.
#[allow(dead_code)]
enum XaEntry<T: QueueOps> {
    /// Job reserved by [`prepare()`] but not yet committed.
    Reserved {
        job: Arc<T::Job>,
        deps: KVVec<ARef<PublicDmaFence>>,
        /// Pre-allocated callback storage stashed alongside `deps` until
        /// [`commit()`] moves it into the `Live` entry.
        prealloc_cbs:
            KVVec<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<DepCallback<T>>>>>,
        prealloc_progress_cb:
            Option<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<ProgressCallback<T>>>>>,
        prealloc_stage_cb:
            Option<KBox<core::mem::MaybeUninit<FenceCallbackRegistration<StageWakeCallback<T>>>>>,
        counter: u64,
    },
    /// Fully initialised pipeline entry, present from commit until do_cleanup.
    Live(JobEntry<T>),
}

#[allow(dead_code)]
impl<T: QueueOps> XaEntry<T> {
    fn as_live(&self) -> Option<&JobEntry<T>> {
        if let XaEntry::Live(e) = self {
            Some(e)
        } else {
            None
        }
    }

    fn as_live_mut(&mut self) -> Option<&mut JobEntry<T>> {
        if let XaEntry::Live(e) = self {
            Some(e)
        } else {
            None
        }
    }

    /// Turns a `Reserved` entry into a `Live` one in place, without
    /// allocating. Returns `submit_fence_drv` if the entry is not `Reserved`.
    fn make_live(
        &mut self,
        submit_fence: &ARef<PublicDmaFence>,
        submit_fence_drv: DriverDmaFence<T::FenceData, Published>,
    ) -> Result<(), DriverDmaFence<T::FenceData, Published>> {
        let XaEntry::Reserved {
            job,
            deps,
            prealloc_cbs,
            prealloc_progress_cb,
            prealloc_stage_cb,
            counter,
        } = self
        else {
            return Err(submit_fence_drv);
        };
        *self = XaEntry::Live(JobEntry {
            job: job.clone(),
            submit_fence: submit_fence.clone(),
            submit_fence_drv: Some(submit_fence_drv),
            counter: *counter,
            deps: JobDependencies {
                fences: core::mem::take(deps),
                current_idx: 0,
                active_cb: None,
                prealloc_cbs: core::mem::take(prealloc_cbs),
            },
            progress_cb: None,
            stage_entered_at: Instant::now(),
            pipeline_entered_at: Instant::now(),
            stage_wake_cb: None,
            prealloc_progress_cb: prealloc_progress_cb.take(),
            prealloc_stage_cb: prealloc_stage_cb.take(),
            timed_out: false,
        });
        Ok(())
    }
}

/// The `fifo` lock guard.
type FifoGuard<'a, T> = Guard<'a, KBox<XaEntry<T>>>;

// State managed by `submit()`. This is separate from `PipelineState` to avoid
// lock ordering issues between `submit()` and `check_progress()`. In other
// words, new jobs can be submitted even if the pipeline itself is locked.
#[allow(dead_code)]
struct InboxState {
    /// The `next` cursor for `xa_alloc_cyclic`, i.e. one past the index most
    /// recently published by [`JobQueue::prepare`]. It only moves forward,
    /// and `check_progress()` drains reserved indices up to it.
    cyclic_next: u32,
}

/// The locked pipeline state.
#[allow(dead_code)]
struct PipelineState {
    /// Where the pipeline has consumed up to in the reserved index range.
    /// Indices in `submitted_start..inbox.cyclic_next` have not yet been
    /// pulled into `stage_ranges[0]`.
    submitted_start: u32,

    /// Per-stage queues, indexed identically to `JobQueueInner::stages`.
    /// `stage_ranges[i]` holds the XArray indices currently at stage `i`.
    /// An index whose reservation was dropped before commit carries no job.
    stage_ranges: KVec<WrapRange>,

    /// Completed jobs awaiting XArray cleanup in process context.
    done_range: WrapRange,

    /// When `Some(n)`, the pipeline loop stops before advancing any job into
    /// stage `n`. Used to park the queue at the exec stage.
    parked_at: Option<usize>,
}

#[allow(dead_code)]
impl PipelineState {
    #[inline]
    fn new(stage_count: usize) -> Result<Self> {
        let mut stage_ranges = KVec::new();
        for _ in 0..stage_count {
            stage_ranges.push(WrapRange::new(), GFP_KERNEL)?;
        }
        Ok(Self {
            submitted_start: 0,
            stage_ranges,
            done_range: WrapRange::new(),
            parked_at: None,
        })
    }
}

/// The inner state of the job queue, shared via `Arc`.
#[pin_data]
#[allow(dead_code)]
struct JobQueueInner<T: QueueOps> {
    /// The XArray holding all job entries.
    ///
    /// Shared between `submit()` (insert) and `check_progress()`
    /// (read/modify/remove).
    ///
    ///  Access is serialized by the XArray's internal `xa_lock` spinlock.
    #[pin]
    fifo: XArray<KBox<XaEntry<T>>>,

    /// Inbox metadata.
    #[pin]
    inbox: Mutex<InboxState>,

    /// Pipeline cursors.
    #[pin]
    state: Mutex<PipelineState>,

    handler: T,

    /// Runs `check_progress()` in process context.
    #[pin]
    work: DmaFenceWork<JobQueueInner<T>>,

    /// Deferred drop of JobEntry in process context.
    #[pin]
    cleanup_work: DmaFenceWork<JobQueueInner<T>, 3>,

    /// Workqueue for the main pipeline check (enforces DMA fence signaling rules).
    wq: Arc<DmaFenceWorkqueue>,

    /// Internal workqueue for cleanup work.
    aux_wq: Arc<DmaFenceWorkqueue>,

    /// DMA fence context and sequence number counter for submit fences.
    fence_ctx: DmaFenceContext,

    /// Monotonic job counter.
    job_counter: AtomicU64,

    /// When true, fence callbacks skip scheduling ticks via the workqueue, and
    /// ticks have to be manually triggered. This allows batching multiple fence
    /// signals into a single tick.
    coalesce: AtomicBool,

    /// Set by [`JobQueue::cancel_all`] under `fifo`, and never cleared.
    cancelled: Atomic<bool>,

    /// All pipeline stages in order: `[WaitingForDeps, WaitingForExec, <driver
    /// stages or Executing>]`. Built once at construction time.
    stages: KVec<StageKind<T>>,

    /// Optional total pipeline deadline. If set, jobs that remain in the
    /// pipeline longer than this are retired with [`ETIMEDOUT`]. The built-in
    /// stages enforce it automatically; driver stages can observe the elapsed
    /// time via [`StageContext::pipeline_elapsed`].
    pipeline_timeout: Option<Jiffies>,

    cancel_timeout: Option<Jiffies>,

    /// Set by [`PipelineBuilder::set_serial_execution`].
    serial_execution: bool,

    /// Delayed work for stage-timer wakeups.
    #[pin]
    stage_timer: DmaFenceDelayedWork<JobQueueInner<T>, 4>,
}

// SAFETY: `JobQueueInner` only contains thread-safe kernel synchronization
// primitives and reference-counted handles, and `QueueOps` requires `Send`.
unsafe impl<T: QueueOps> Send for JobQueueInner<T> {}
// SAFETY: Shared access is synchronized by the contained kernel primitives,
// and `QueueOps` requires `Sync`.
unsafe impl<T: QueueOps> Sync for JobQueueInner<T> {}

#[allow(dead_code)]
struct DepCallback<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
}

impl<T: QueueOps> FenceCallback for DepCallback<T> {
    fn signaled(self, fence: &ARef<PublicDmaFence>) {
        let (ctx, seqno) = trace_dbg::fence_key(fence);
        trace_dbg::cb_fire(trace_dbg::CB_KIND_DEP, ctx, seqno);
        self.inner.maybe_check_progress();
    }
}

#[allow(dead_code)]
struct ProgressCallback<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
}

impl<T: QueueOps> FenceCallback for ProgressCallback<T> {
    fn signaled(self, fence: &ARef<PublicDmaFence>) {
        let (ctx, seqno) = trace_dbg::fence_key(fence);
        trace_dbg::cb_fire(trace_dbg::CB_KIND_PROGRESS, ctx, seqno);
        self.inner.maybe_check_progress();
    }
}

#[allow(dead_code)]
struct StageWakeCallback<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
}

impl<T: QueueOps> FenceCallback for StageWakeCallback<T> {
    fn signaled(self, fence: &ARef<PublicDmaFence>) {
        let (ctx, seqno) = trace_dbg::fence_key(fence);
        trace_dbg::cb_fire(trace_dbg::CB_KIND_STAGE, ctx, seqno);
        self.inner.maybe_check_progress();
    }
}

impl_has_dma_fence_work! {
    impl{T: QueueOps} HasDmaFenceWork<JobQueueInner<T>> for JobQueueInner<T> { self.work }
}

impl_has_dma_fence_work! {
    impl{T: QueueOps} HasDmaFenceWork<JobQueueInner<T>, 3> for JobQueueInner<T> { self.cleanup_work }
}

impl<T: QueueOps> DmaFenceWorkItem for JobQueueInner<T> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.check_progress();
    }
}

impl<T: QueueOps> DmaFenceWorkItem<3> for JobQueueInner<T> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.do_cleanup();
    }
}

impl<T: QueueOps> DmaFenceDelayedWorkItem<4> for JobQueueInner<T> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.check_progress();
    }
}

impl_has_dma_fence_delayed_work! {
    impl{T: QueueOps} HasDmaFenceDelayedWork<JobQueueInner<T>, 4>
        for JobQueueInner<T> { self.stage_timer }
}

impl<T: QueueOps> JobQueueInner<T> {
    /// Pull reserved XArray indices from the inbox into `stage_ranges[0]`.
    ///
    /// Stops at an index that is still reserved. The pipeline retires an entry
    /// that is not live, and cleanup would then free the reservation under the
    /// [`PreparedJob`] that owns it. An index whose [`PreparedJob`] was dropped
    /// holds no entry. It is pulled in like any other, for
    /// [`process_stage`](Self::process_stage) to retire.
    fn drain_inbox(&self, state: &mut PipelineState) {
        let end = self.inbox.lock().cyclic_next;
        while state.submitted_start != end {
            if let Some(XaEntry::Reserved { .. }) =
                self.fifo.lock().get(state.submitted_start as usize)
            {
                return;
            }
            state.stage_ranges[0].push_back();
            state.submitted_start = state.submitted_start.wrapping_add(1);
        }
    }

    /// The main pipeline tick. Runs in process context.
    ///
    /// Drains the inbox, then walks the pipeline with
    /// [`check_stages`](Self::check_stages). Stage transitions are managed in
    /// [`step_stage`](Self::step_stage); helpers only return a [`StageAdvance`]
    /// without touching `PipelineState` themselves.
    fn check_progress(self: &Arc<Self>) {
        trace_dbg::check_progress(trace_dbg::CHECK_REASON_UNKNOWN);

        let mut state = self.state.lock();

        // Drain newly submitted jobs into stage_ranges[0] (DepsStage).
        self.drain_inbox(&mut state);

        self.check_stages(&mut state);

        let needs_cleanup = !state.done_range.is_empty();
        drop(state);
        if needs_cleanup {
            self.schedule_cleanup();
        }
    }

    /// Process every stage below `parked_at`.
    ///
    /// The exec stage runs first and takes jobs from the deps stage one at a
    /// time while it is empty. The later stages run next. If one of them
    /// advanced a job, retry the exec stage, because the job may have freed
    /// resources the exec stage needs. The rest of the deps stage runs last.
    /// A dependency satisfied by a later stage is seen on the next tick.
    fn check_stages(self: &Arc<Self>, state: &mut PipelineState) {
        let park = state.parked_at.unwrap_or(usize::MAX);
        // Set once the deps stage is empty or its front job is blocked.
        let mut deps_blocked = false;
        loop {
            if EXEC_STAGE_IDX < park {
                loop {
                    self.process_stage(state, EXEC_STAGE_IDX);
                    if deps_blocked || !state.stage_ranges[EXEC_STAGE_IDX].is_empty() {
                        break;
                    }
                    deps_blocked = !self.step_stage(state, DEPS_STAGE_IDX);
                }
            }
            let mut advanced = false;
            for stage_i in (EXEC_STAGE_IDX + 1)..self.stages.len().min(park) {
                advanced |= self.process_stage(state, stage_i);
            }
            if !advanced || state.stage_ranges[EXEC_STAGE_IDX].is_empty() {
                break;
            }
        }
        if !deps_blocked && DEPS_STAGE_IDX < park {
            self.process_stage(state, DEPS_STAGE_IDX);
        }
    }

    /// Process the front job at `stage_i` in a loop until the stage empties
    /// or the job blocks. Returns whether any job left the stage.
    fn process_stage(self: &Arc<Self>, state: &mut PipelineState, stage_i: usize) -> bool {
        let mut advanced = false;
        while self.step_stage(state, stage_i) {
            advanced = true;
        }
        advanced
    }

    /// Process the front job at `stage_i`. Returns whether it left the stage.
    fn step_stage(self: &Arc<Self>, state: &mut PipelineState, stage_i: usize) -> bool {
        if state.stage_ranges[stage_i].is_empty() {
            return false;
        }
        let entry_idx = state.stage_ranges[stage_i].start;
        let stage_kind = match &self.stages[stage_i] {
            StageKind::WaitingForDeps => trace_dbg::STAGE_KIND_WAITING_FOR_DEPS,
            StageKind::WaitingForExec => trace_dbg::STAGE_KIND_WAITING_FOR_EXEC,
            StageKind::Executing => trace_dbg::STAGE_KIND_EXECUTING,
            StageKind::Driver(_) => trace_dbg::STAGE_KIND_DRIVER,
        };
        trace_dbg::process_stage_enter(entry_idx, stage_i as u32, stage_kind);

        let mut reset_stage_clock = false;
        let advance = {
            let guard = self.fifo.lock();
            match guard.get(entry_idx as usize) {
                // A reservation dropped before commit leaves no entry behind.
                // Retire the index so it cannot hold up the stage.
                None => StageAdvance::Advance,
                // drain_inbox() never pulls a reserved index in, so this arm
                // is unreachable and purely defensive. If that ever changes,
                // waiting keeps the pipeline from retiring an entry a
                // PreparedJob still owns.
                Some(XaEntry::Reserved { .. }) => {
                    pr_err_once!(
                        "JobQueue: step_stage() BUG: xa_idx={} still reserved\n",
                        entry_idx
                    );
                    StageAdvance::Wait
                }
                // Fast-path for an entry that is already timed out. Skip the
                // stage handler and advance it to the next stage immediately.
                // For driver stages, teardown() is called to release any
                // per-stage resources.
                Some(XaEntry::Live(entry)) if entry.timed_out => {
                    if let StageKind::Driver(stage) = &self.stages[stage_i] {
                        let (job, counter) = (entry.job.clone(), entry.counter);
                        drop(guard);
                        stage.teardown(&job, counter);
                    }
                    StageAdvance::Advance
                }
                Some(XaEntry::Live(_)) => match &self.stages[stage_i] {
                    StageKind::WaitingForDeps => self.process_deps(guard, entry_idx),
                    StageKind::WaitingForExec => self.process_exec(guard, entry_idx),
                    StageKind::Executing => self.process_default_hw_wait(guard, entry_idx),
                    StageKind::Driver(stage) => {
                        reset_stage_clock = true;
                        self.process_driver_stage(guard, &**stage, entry_idx)
                    }
                },
            }
        };

        match advance {
            StageAdvance::Advance => {
                trace_dbg::stage_advance(
                    entry_idx,
                    stage_i as u32,
                    trace_dbg::ADVANCE_KIND_ADVANCE,
                    0,
                );
                state.stage_ranges[stage_i].pop_front();
                if stage_i + 1 < self.stages.len() {
                    state.stage_ranges[stage_i + 1].push_back();
                    // Reset the stage clock for the next stage. The deps and
                    // exec helpers already did it under their own lock.
                    if reset_stage_clock {
                        let mut guard = self.fifo.lock();
                        if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                            entry.stage_entered_at = Instant::now();
                        }
                    }
                } else {
                    state.done_range.push_back();
                }
                true
            }
            StageAdvance::TimedOut(e) => {
                trace_dbg::stage_advance(
                    entry_idx,
                    stage_i as u32,
                    trace_dbg::ADVANCE_KIND_TIMED_OUT,
                    i64::from(e.to_errno()),
                );
                // Set the timed_out flag and advance to the next stage
                // normally. This preserves the contiguous WrapRange
                // invariant: every cursor move is a front-of-stage pop,
                // so done_range.end always equals stage_ranges[N-1].start.
                // The timed-out entry drains silently through subsequent
                // stages via the timed-out fast-path above.
                {
                    let mut guard = self.fifo.lock();
                    if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                        entry.timed_out = true;
                    }
                }
                state.stage_ranges[stage_i].pop_front();
                if stage_i + 1 < self.stages.len() {
                    state.stage_ranges[stage_i + 1].push_back();
                } else {
                    state.done_range.push_back();
                }
                true
            }
            StageAdvance::WaitOn(fence) => {
                trace_dbg::stage_advance(
                    entry_idx,
                    stage_i as u32,
                    trace_dbg::ADVANCE_KIND_WAIT_ON,
                    0,
                );
                let (fence_ctx, fence_seqno) = trace_dbg::fence_key(&fence);
                let uninit_box = {
                    let mut guard = self.fifo.lock();
                    guard
                        .get_mut(entry_idx as usize)
                        .and_then(|e| e.as_live_mut())
                        .and_then(|e| e.prealloc_stage_cb.take())
                };
                let cb = FenceCallbackRegistration::new(
                    &fence,
                    StageWakeCallback {
                        inner: self.clone(),
                    },
                );
                // The first WaitOn uses the prealloc slot. A re-registration
                // falls back to GFP_NOWAIT, never GFP_KERNEL under the state mutex.
                let result = match uninit_box {
                    Some(uninit_box) => uninit_box.write_pin_init(cb),
                    None => KBox::try_pin_init(cb, GFP_NOWAIT),
                };
                match result {
                    Ok(registration) => {
                        trace_dbg::register_cb(
                            entry_idx,
                            trace_dbg::CB_KIND_STAGE,
                            fence_ctx,
                            fence_seqno,
                        );
                        let mut guard = self.fifo.lock();
                        if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                            entry.stage_wake_cb = Some(registration);
                        }
                    }
                    Err(CallbackError::AlreadySignaled(cb)) => {
                        cb.inner.maybe_check_progress();
                    }
                    Err(CallbackError::Other(e)) => {
                        pr_err!(
                            "JobQueue: stage WaitOn cb alloc failed: {:?}, entry {}\n",
                            e,
                            entry_idx
                        );
                    }
                }
                false
            }
            StageAdvance::WaitFor(delay) => {
                trace_dbg::stage_advance(
                    entry_idx,
                    stage_i as u32,
                    trace_dbg::ADVANCE_KIND_WAIT_FOR,
                    delay as i64,
                );
                // SAFETY: The pending work item is an `Arc<Self>` and `self.wq` is an owning
                // `Arc<DmaFenceWorkqueue>` field of `Self`, so the workqueue stays alive while
                // the item is pending.
                let _ = unsafe { self.wq.enqueue_delayed::<Arc<Self>, 4>(self.clone(), delay) };
                false
            }
            StageAdvance::Wait => {
                trace_dbg::stage_advance(
                    entry_idx,
                    stage_i as u32,
                    trace_dbg::ADVANCE_KIND_WAIT,
                    0,
                );
                false
            }
        }
    }

    /// Deps-stage helper: walk dependency fences one at a time.
    ///
    /// Fast-forwards through already-signaled fences, registers a callback on
    /// the next unsignaled one, and returns `Wait`. Returns `Advance` once all
    /// dependencies are met. Drops `guard` before registering a callback.
    fn process_deps<'a>(
        self: &'a Arc<Self>,
        mut guard: FifoGuard<'a, T>,
        entry_idx: u32,
    ) -> StageAdvance {
        loop {
            let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) else {
                pr_err!(
                    "JobQueue: process_deps() BUG: xa_idx={} missing\n",
                    entry_idx
                );
                return StageAdvance::Advance;
            };
            let current_dependency = if entry.deps.current_idx >= entry.deps.fences.len() {
                None // All deps satisfied.
            } else {
                Some(entry.deps.fences[entry.deps.current_idx].clone())
            };

            let Some(dep_fence) = current_dependency else {
                // All deps met — free the allocation and advance.
                let fences = core::mem::take(&mut entry.deps.fences);
                entry.stage_entered_at = Instant::now();
                drop(guard);
                drop(fences);
                return StageAdvance::Advance;
            };
            let is_waiting = entry.deps.active_cb.is_some();
            drop(guard);

            if let Some(advance) = self.watch_dep(entry_idx, dep_fence, is_waiting) {
                return advance;
            }

            guard = self.fifo.lock();
            if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                entry.deps.active_cb = None;
                entry.deps.current_idx += 1;
            }
        }
    }

    /// Wait on `dep_fence`, the current dependency of the job at `entry_idx`.
    ///
    /// Returns `None` if the caller should move on to the next dependency,
    /// i.e. the fence has signaled.
    fn watch_dep(
        self: &Arc<Self>,
        entry_idx: u32,
        dep_fence: ARef<PublicDmaFence>,
        is_waiting: bool,
    ) -> Option<StageAdvance> {
        // Skip an already-signaled dep without consuming a prealloc slot.
        if dep_fence.is_signaled() {
            return None;
        }

        // If a callback is already registered for this dep (re-entrant
        // tick on the same unsignaled fence), wait for it to fire rather
        // than popping another prealloc slot.
        if is_waiting {
            return Some(self.pipeline_wait_or_timeout(entry_idx));
        }

        let callback = DepCallback {
            inner: self.clone(),
        };
        // One prealloc slot per dep callback registration. prepare() sized
        // prealloc_cbs to dep_capacity, so GFP_NOWAIT is only a fallback
        // and stays out of direct reclaim.
        let uninit_box = {
            let mut guard = self.fifo.lock();
            guard
                .get_mut(entry_idx as usize)
                .and_then(|e| e.as_live_mut())
                .and_then(|e| e.deps.prealloc_cbs.pop())
        };
        let (dep_fence_ctx, dep_fence_seqno) = trace_dbg::fence_key(&dep_fence);
        let cb_init = FenceCallbackRegistration::new(&dep_fence, callback);
        let result = match uninit_box {
            Some(uninit_box) => uninit_box.write_pin_init(cb_init),
            None => KBox::try_pin_init(cb_init, GFP_NOWAIT),
        };
        match result {
            Ok(registration) => {
                trace_dbg::register_cb(
                    entry_idx,
                    trace_dbg::CB_KIND_DEP,
                    dep_fence_ctx,
                    dep_fence_seqno,
                );
                {
                    let mut guard = self.fifo.lock();
                    if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                        entry.deps.active_cb = Some(registration);
                    }
                }
                Some(self.pipeline_wait_or_timeout(entry_idx))
            }
            Err(CallbackError::AlreadySignaled(_)) => None,
            Err(CallbackError::Other(e)) => {
                pr_err_once!(
                    "JobQueue: cannot wait on a dependency of entry {}: {:?}, polling\n",
                    entry_idx,
                    e
                );
                let poll = msecs_to_jiffies(DEP_POLL_INTERVAL_MS);
                Some(match self.pipeline_wait_or_timeout(entry_idx) {
                    StageAdvance::Wait => StageAdvance::WaitFor(poll),
                    StageAdvance::WaitFor(delay) => StageAdvance::WaitFor(delay.min(poll)),
                    other => other,
                })
            }
        }
    }

    /// Exec-stage helper: call the driver's submit handler.
    ///
    /// Returns `Advance` on `Submitted`, `Wait` on `NoResources`, `WaitFor` on
    /// `NoResourcesFor`, and `TimedOut(e)` on a driver error. Drops `guard`
    /// before calling the driver.
    fn process_exec(self: &Arc<Self>, mut guard: FifoGuard<'_, T>, entry_idx: u32) -> StageAdvance {
        let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) else {
            pr_err!(
                "JobQueue: process_exec() BUG: xa_idx={} missing\n",
                entry_idx
            );
            return StageAdvance::Advance;
        };

        // Take the fence *before* calling the driver so ownership transfers
        // cleanly on `Submitted`.
        let Some(fence) = entry.submit_fence_drv.take() else {
            // Already submitted — shouldn't happen in normal operation.
            entry.stage_entered_at = Instant::now();
            return StageAdvance::Advance;
        };
        let (job, submit_fence, counter) =
            (entry.job.clone(), entry.submit_fence.clone(), entry.counter);
        let uninit_box = entry.prealloc_progress_cb.take();
        drop(guard);

        let job_ref = JobRef {
            job: &*job,
            submit_fence: &submit_fence,
            counter,
        };

        match self.handler.submit(&job_ref, fence, &self.wq) {
            Ok(SubmitResult::Submitted) => {
                // Register a callback on the public submit fence so that the
                // HW-wait stage wakes up promptly when the driver signals it.
                let cb_init = FenceCallbackRegistration::new(
                    &submit_fence,
                    ProgressCallback {
                        inner: self.clone(),
                    },
                );
                let cb_result = match uninit_box {
                    Some(uninit_box) => uninit_box.write_pin_init(cb_init),
                    None => KBox::try_pin_init(cb_init, GFP_NOWAIT),
                };
                let registration = match cb_result {
                    Ok(registration) => {
                        let (fence_ctx, fence_seqno) = trace_dbg::fence_key(&submit_fence);
                        trace_dbg::register_cb(
                            entry_idx,
                            trace_dbg::CB_KIND_PROGRESS,
                            fence_ctx,
                            fence_seqno,
                        );
                        Some(registration)
                    }
                    Err(CallbackError::AlreadySignaled(cb)) => {
                        cb.inner.maybe_check_progress();
                        None
                    }
                    Err(CallbackError::Other(e)) => {
                        pr_err!(
                            "JobQueue: process_exec() progress cb alloc failed: {:?}, job {}\n",
                            e,
                            counter
                        );
                        None
                    }
                };
                let mut guard = self.fifo.lock();
                if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                    entry.progress_cb = registration;
                    entry.stage_entered_at = Instant::now();
                }
                StageAdvance::Advance
            }
            Ok(SubmitResult::NoResources(fence)) => {
                self.retry_submit(entry_idx, fence, uninit_box, None)
            }
            Ok(SubmitResult::NoResourcesFor(fence, retry)) => {
                self.retry_submit(entry_idx, fence, uninit_box, Some(retry))
            }
            Err(e) => {
                // Driver must have set the error on `fence` before returning
                // Err; if it did not, the fence will be signaled ECANCELED
                // when the driver drops it.
                pr_err!(
                    "JobQueue: process_exec() submit failed: {:?}, job {}\n",
                    e,
                    counter
                );
                StageAdvance::TimedOut(e)
            }
        }
    }

    /// Exec-stage helper: return the fence and the callback storage of a
    /// blocked submit to its entry, and wait for the next attempt, at most
    /// `retry` if given.
    fn retry_submit(
        &self,
        entry_idx: u32,
        fence: DriverDmaFence<T::FenceData, Published>,
        uninit_box: Option<
            KBox<core::mem::MaybeUninit<FenceCallbackRegistration<ProgressCallback<T>>>>,
        >,
        retry: Option<Jiffies>,
    ) -> StageAdvance {
        {
            let mut guard = self.fifo.lock();
            if let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) {
                entry.submit_fence_drv = Some(fence);
                entry.prealloc_progress_cb = uninit_box;
            }
        }
        let wait = self.pipeline_wait_or_timeout(entry_idx);
        let Some(retry) = retry else {
            return wait;
        };
        match wait {
            StageAdvance::Wait => StageAdvance::WaitFor(retry),
            StageAdvance::WaitFor(delay) => StageAdvance::WaitFor(delay.min(retry)),
            other => other,
        }
    }

    /// Default HW-wait helper: advance once the submit fence signals.
    fn process_default_hw_wait(&self, guard: FifoGuard<'_, T>, entry_idx: u32) -> StageAdvance {
        if let Some(XaEntry::Live(entry)) = guard.get(entry_idx as usize) {
            if entry.submit_fence.is_signaled() {
                return StageAdvance::Advance;
            }
        }
        drop(guard);
        self.pipeline_wait_or_timeout(entry_idx)
    }

    /// Returns the appropriate wait advance for a built-in stage that would
    /// otherwise stall indefinitely:
    ///
    /// - [`StageAdvance::TimedOut`] if the pipeline deadline has expired.
    /// - [`StageAdvance::WaitFor(remaining)`] if the deadline is set but has
    ///   not yet expired — the stage timer will re-run the stage at the right
    ///   moment.
    /// - [`StageAdvance::Wait`] if no pipeline timeout is configured.
    fn pipeline_wait_or_timeout(&self, entry_idx: u32) -> StageAdvance {
        let Some(timeout) = self.pipeline_timeout else {
            return StageAdvance::Wait;
        };
        let elapsed = {
            let guard = self.fifo.lock();
            let Some(XaEntry::Live(entry)) = guard.get(entry_idx as usize) else {
                return StageAdvance::Wait;
            };
            msecs_to_jiffies(entry.pipeline_entered_at.elapsed().as_millis().max(0) as u32)
        };
        if elapsed >= timeout {
            StageAdvance::TimedOut(ETIMEDOUT)
        } else {
            StageAdvance::WaitFor(timeout - elapsed)
        }
    }

    /// Driver-stage helper: build a [`StageContext`] and delegate to the
    /// driver's [`StageOps::process`]. Drops `guard` before calling the
    /// driver.
    fn process_driver_stage(
        &self,
        mut guard: FifoGuard<'_, T>,
        stage: &dyn StageOps<T>,
        entry_idx: u32,
    ) -> StageAdvance {
        let (job, submit_fence, counter, stage_entered_at, pipeline_entered_at) = {
            let Some(XaEntry::Live(entry)) = guard.get_mut(entry_idx as usize) else {
                pr_err!(
                    "JobQueue: process_driver_stage() BUG: xa_idx={} missing\n",
                    entry_idx
                );
                return StageAdvance::Advance;
            };
            // Clear any stale wake callback before re-evaluating. The callback
            // may have already fired and triggered this check.
            entry.stage_wake_cb = None;
            (
                entry.job.clone(),
                entry.submit_fence.clone(),
                entry.counter,
                entry.stage_entered_at,
                entry.pipeline_entered_at,
            )
        };
        drop(guard);

        let ctx = StageContext {
            job: &*job,
            counter,
            submit_fence: &submit_fence,
            entered_at: stage_entered_at,
            pipeline_entered_at,
        };
        let (fence_ctx, fence_seqno) = trace_dbg::fence_key(&submit_fence);
        trace_dbg::fence_state(
            entry_idx,
            fence_ctx,
            fence_seqno,
            submit_fence.is_signaled(),
        );
        stage.process(&ctx)
    }

    /// Remove and drop completed entries. Runs in process context.
    fn do_cleanup(self: &Arc<Self>) {
        let mut state = self.state.lock();
        while let Some(idx) = state.done_range.pop_front() {
            let entry = self.fifo.lock().remove(idx as usize);
            drop(entry);
        }
    }

    /// Schedule a pipeline check on the system workqueue, unless suppressed
    /// by an active [`CoalesceGuard`].
    fn maybe_check_progress(self: &Arc<Self>) {
        if !self.coalesce.load(Ordering::Relaxed) {
            let _ = self.wq.enqueue::<Arc<Self>, 0>(self.clone());
        }
    }

    /// Schedule deferred cleanup of completed entries.
    fn schedule_cleanup(self: &Arc<Self>) {
        let _ = self.aux_wq.enqueue::<Arc<Self>, 3>(self.clone());
    }

    /// Marks the queue terminal, so [`JobQueue::commit`] refuses later jobs.
    fn latch_cancelled(&self) {
        let _guard = self.fifo.lock();
        self.cancelled.store(true, Relaxed);
    }

    /// Returns the next in-flight hardware fence of a stage and advances `cur`.
    fn next_hw_fence(&self, stage_i: usize, cur: &mut u32) -> Option<ARef<PublicDmaFence>> {
        loop {
            let state = self.state.lock();
            let range = state.stage_ranges[stage_i];
            if !range.contains(*cur) && *cur != range.end {
                *cur = range.start;
            }
            if *cur == range.end {
                return None;
            }
            let idx = *cur;
            *cur = cur.wrapping_add(1);
            let fence = self
                .fifo
                .lock()
                .get(idx as usize)
                .and_then(|e| e.as_live())
                .map(|e| e.submit_fence.clone());
            if fence.is_some() {
                return fence;
            }
        }
    }

    /// Returns whether submission order meets a dependency on `fence`.
    ///
    /// A fence of the queue exists once its job commits. Jobs commit in prepare
    /// order, so the job that owns the fence precedes every job that has not
    /// committed yet.
    fn in_queue_order(&self, fence: &PublicDmaFence) -> bool {
        self.serial_execution && fence.context() == self.fence_ctx.ctx()
    }

    /// Appends to `dep_vec` the fences that a job prepared with `deps` waits
    /// on.
    ///
    /// With serial execution, the fences of the queue are dropped, and a
    /// `dma_fence_chain` is replaced by its other unsignaled fences. Other
    /// dependencies that reach past `MAX_DEP_WALK` links are kept as they are.
    fn push_deps(
        &self,
        dep_vec: &mut KVVec<ARef<PublicDmaFence>>,
        deps: &[ARef<PublicDmaFence>],
    ) -> Result {
        if !self.serial_execution {
            dep_vec.extend_from_slice(deps, GFP_KERNEL)?;
            return Ok(());
        }
        let mut budget = MAX_DEP_WALK;
        for dep in deps {
            if self.in_queue_order(dep) {
                continue;
            }
            let start = dep_vec.len();
            let walk = dep.for_each_unsignaled(budget, |fence| {
                if !self.in_queue_order(fence) {
                    dep_vec.push(ARef::from(fence), GFP_KERNEL | __GFP_NOWARN)?;
                }
                Ok(())
            })?;
            match walk {
                Some(visited) => budget = budget.saturating_sub(visited),
                None => {
                    dep_vec.truncate(start);
                    dep_vec.push(dep.clone(), GFP_KERNEL | __GFP_NOWARN)?;
                    budget = 0;
                }
            }
        }
        Ok(())
    }
}

/// A process-context job queue that manages job dependencies, driver
/// submission, and hardware completion for GPU jobs.
///
/// Dropping the queue cancels every job, waiting on in-flight hardware
/// fences, and then cancels its work items synchronously. It must not
/// happen inside a dma-fence signalling section or on a worker of either
/// workqueue passed to [`JobQueue::new`].
pub struct JobQueue<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
}

/// A guard that coalesces multiple fence completions into a single pipeline
/// tick. While held, automatic tick scheduling from fence callbacks is
/// suppressed. When dropped, a single tick is performed — either inline
/// (created via [`JobQueue::coalesce_inline`]) or via the workqueue
/// (created via [`JobQueue::coalesce`]).
pub struct CoalesceGuard<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
    /// When true, the tick on drop runs inline in the caller's context.
    /// When false, the tick is dispatched via the system workqueue.
    inline: bool,
}

impl<T: QueueOps> Drop for CoalesceGuard<T> {
    fn drop(&mut self) {
        self.inner.coalesce.store(false, Ordering::Relaxed);
        if self.inline {
            self.inner.check_progress();
        } else {
            self.inner.maybe_check_progress();
        }
    }
}

/// A job that has been fully prepared (all resources allocated) but not yet
/// committed to the pipeline.
///
/// Produced by [`JobQueue::prepare`] and consumed by [`JobQueue::commit`].
///
/// The underlying [`XaEntry::Reserved`] lives in the XArray for the duration
/// between `prepare()` and `commit()`.  Dropping a `PreparedJob` before
/// `commit()` removes the `Reserved` entry from the XArray and kfrees it.
/// Because [`dma_fence_init`](crate::dma_fence) was never called, no seqno
/// was assigned and no fence ever existed — rollback produces no `ECANCELED`
/// signal and leaves no hole in the seqno sequence.
///
/// The reserved XArray index is consumed either way.
/// [`JobQueue::commit`] turns the reservation into a live job, and dropping
/// leaves an empty slot that the pipeline retires without processing it.
/// Until one of the two happens the pipeline runs no job reserved after this
/// one, so code holding a [`PreparedJob`] must not wait on a job committed
/// after it.
pub struct PreparedJob<T: QueueOps> {
    slot: ReservedSlot<T>,
    uninit_fence: UninitDmaFence<T::FenceData>,
}

/// The XArray index reserved for a [`PreparedJob`].
///
/// Dropping it while armed removes the `Reserved` entry.
struct ReservedSlot<T: QueueOps> {
    inner: Arc<JobQueueInner<T>>,
    index: ReservedIndex,
    /// Cleared once [`PreparedJob::commit`] has consumed the entry.
    armed: bool,
}

impl<T: QueueOps> PreparedJob<T> {
    /// Append `fence` to the dependency set of this prepared job.
    ///
    /// The capacity for this push must have been reserved at prepare time
    /// via the `extra_dep_capacity` argument to [`JobQueue::prepare`]; the
    /// push is allocation-free so that it is safe to call inside a
    /// dma-fence signalling section. Returns `ENOSPC` if the caller asked
    /// for too few extra slots, and `EINVAL` if the reserved entry is no
    /// longer `Reserved`. With serial execution, a fence of the queue is
    /// dropped, and the call returns `Ok` before either check.
    pub fn add_dep(&mut self, fence: ARef<PublicDmaFence>) -> Result {
        if self.slot.inner.in_queue_order(&fence) {
            return Ok(());
        }
        let mut guard = self.slot.inner.fifo.lock();
        let Some(XaEntry::Reserved {
            deps, prealloc_cbs, ..
        }) = guard.get_mut(self.slot.index.index())
        else {
            return Err(EINVAL);
        };

        // Bound by the callback slots, since `deps` may have spare capacity.
        if deps.len() >= prealloc_cbs.len() {
            return Err(ENOSPC);
        }
        deps.push_within_capacity(fence).map_err(|_| ENOSPC)
    }

    /// Returns the reserved job, or `None` if the entry is no longer
    /// `Reserved`.
    ///
    /// The driver may use this to populate interior-mutable fields of
    /// the job after prepare has fully succeeded, so a failure earlier in
    /// prepare leaves no partially initialised state behind.
    pub fn job(&self) -> Option<Arc<T::Job>> {
        let guard = self.slot.inner.fifo.lock();
        let XaEntry::Reserved { job, .. } = guard.get(self.slot.index.index())? else {
            return None;
        };
        Some(job.clone())
    }

    /// Commits the job to the queue that prepared it. See [`JobQueue::commit`].
    fn commit(self) -> ARef<PublicDmaFence> {
        let Self {
            mut slot,
            uninit_fence,
        } = self;
        let inner = &slot.inner;
        let index = slot.index.index();

        let (ctx, seqno) = inner.fence_ctx.next_seqno();

        let (submit_fence_drv, submit_fence) = uninit_fence.init(ctx, seqno);

        let refused = {
            let mut guard = inner.fifo.lock();
            let cancelled = inner.cancelled.load(Relaxed);
            let result = match guard.get_mut(index) {
                Some(entry) if !cancelled => entry.make_live(&submit_fence, submit_fence_drv),
                _ => Err(submit_fence_drv),
            };
            if result.is_err() && !cancelled {
                pr_warn_once!("JobQueue: commit() BUG: entry at {} not Reserved\n", index);
            }
            result.err().map(|fence| {
                let reserved = match guard.get(index) {
                    Some(XaEntry::Reserved { .. }) => guard.remove(index),
                    _ => None,
                };
                (fence, reserved)
            })
        };
        slot.armed = false;

        if let Some((fence, reserved)) = refused {
            fence.signal(Err(ECANCELED));
            drop(reserved);
        }

        inner.maybe_check_progress();
        submit_fence
    }
}

impl<T: QueueOps> Drop for ReservedSlot<T> {
    fn drop(&mut self) {
        if self.armed {
            let entry = self.inner.fifo.lock().remove(self.index.index());
            drop(entry);
            // Let the pipeline retire the index and pick up whatever was
            // reserved behind it.
            self.inner.maybe_check_progress();
        }
    }
}

impl<T: QueueOps> JobQueue<T> {
    /// Create a new job queue.
    ///
    /// `handler` is the driver's submission logic.
    /// `wq` is the DMA fence workqueue to schedule pipeline checks on.
    /// `aux_wq` is the workqueue for deferred cleanup; the driver may pass the
    /// same workqueue as `wq` if no separation is needed.
    /// `pipeline` is the set of driver-defined stages jobs pass through after
    /// HW submission (use [`PipelineBuilder::new()`] for no custom stages).
    pub fn new(
        handler: T,
        wq: Arc<DmaFenceWorkqueue>,
        aux_wq: Arc<DmaFenceWorkqueue>,
        mut pipeline: PipelineBuilder<T>,
    ) -> Result<Self> {
        // Build the unified stages vec:
        //   [WaitingForDeps, WaitingForExec, <driver stages or Executing>]
        let mut all_stages: KVec<StageKind<T>> = KVec::new();
        all_stages.push(StageKind::WaitingForDeps, GFP_KERNEL)?;
        all_stages.push(StageKind::WaitingForExec, GFP_KERNEL)?;
        let pipeline_timeout = pipeline.pipeline_timeout;
        let cancel_timeout = pipeline.cancel_timeout;
        let serial_execution = pipeline.serial_execution;
        if serial_execution && pipeline_timeout.is_some() {
            return Err(EINVAL);
        }
        if pipeline.stages.is_empty() {
            all_stages.push(StageKind::Executing, GFP_KERNEL)?;
        } else {
            for s in pipeline.stages.drain_all() {
                all_stages.push(StageKind::Driver(s), GFP_KERNEL)?;
            }
        }
        let pipeline_state = PipelineState::new(all_stages.len())?;
        let lock_classes = T::lock_classes();

        let inner = Arc::pin_init(
            try_pin_init!(JobQueueInner {
                fifo <- XArray::new(AllocKind::Alloc),
                inbox <- Mutex::new(
                    InboxState { cyclic_next: 0 },
                    c_str!("JobQueue::inbox"),
                    ::core::pin::Pin::static_ref(lock_classes.inbox),
                ),
                state <- Mutex::new(
                    pipeline_state,
                    c_str!("JobQueue::state"),
                    ::core::pin::Pin::static_ref(lock_classes.state),
                ),
                handler,
                work <- DmaFenceWork::new(
                    c_str!("JobQueue::work"),
                    ::core::pin::Pin::static_ref(lock_classes.work),
                ),
                cleanup_work <- DmaFenceWork::new(
                    c_str!("JobQueue::cleanup_work"),
                    ::core::pin::Pin::static_ref(lock_classes.cleanup_work),
                ),
                wq,
                aux_wq,
                fence_ctx: DmaFenceContext::new(0),
                job_counter: AtomicU64::new(0),
                coalesce: AtomicBool::new(false),
                cancelled: Atomic::new(false),
                stages: all_stages,
                pipeline_timeout,
                cancel_timeout,
                serial_execution,
                stage_timer <- DmaFenceDelayedWork::new(
                    c_str!("JobQueue::stage_timer"),
                    ::core::pin::Pin::static_ref(lock_classes.stage_work),
                    c_str!("JobQueue::stage_timer_timer"),
                    ::core::pin::Pin::static_ref(lock_classes.stage_timer),
                ),
            }),
            GFP_KERNEL,
        )?;

        Ok(Self { inner })
    }

    /// Prepare a job for submission, allocating all resources upfront.
    ///
    /// `deps` is the fence set known at prepare time. `extra_dep_capacity`
    /// reserves additional dep slots in the internal vector that the caller
    /// may later fill via [`PreparedJob::add_dep`] without allocating, e.g.
    /// to resolve intra-batch fences whose producers have not yet
    /// committed.
    ///
    /// Call [`commit`](Self::commit) to assign the seqno, insert the job into
    /// the pipeline, and receive the public fence. Callers sharing a queue
    /// must serialize prepare and commit as a unit, to keep the ordering
    /// contract on [`JobQueue::commit`].
    pub fn prepare(
        &self,
        job: T::Job,
        deps: &[ARef<PublicDmaFence>],
        extra_dep_capacity: usize,
        fence_data: T::FenceData,
    ) -> Result<PreparedJob<T>> {
        let lock_classes = T::lock_classes();
        let uninit_fence = UninitDmaFence::new(
            fence_data,
            ::core::pin::Pin::static_ref(lock_classes.driver_fence),
        )?;
        let counter = self.inner.job_counter.fetch_add(1, Ordering::SeqCst);
        let job = Arc::new(job, GFP_KERNEL)?;
        let initial_capacity = deps
            .len()
            .checked_add(extra_dep_capacity)
            .ok_or(EOVERFLOW)?;
        let mut dep_vec = KVVec::with_capacity(initial_capacity, GFP_KERNEL | __GFP_NOWARN)?;
        self.inner.push_deps(&mut dep_vec, deps)?;
        let dep_capacity = dep_vec
            .len()
            .checked_add(extra_dep_capacity)
            .ok_or(EOVERFLOW)?;
        dep_vec.reserve(extra_dep_capacity, GFP_KERNEL | __GFP_NOWARN)?;

        // One uninitialised callback slot per dep slot, so that
        // process_deps() can register a callback without allocating under
        // the pipeline state mutex (which would close the
        // state -> dma_fence_map -> fs_reclaim lockdep cycle).
        let mut prealloc_cbs = KVVec::with_capacity(dep_capacity, GFP_KERNEL | __GFP_NOWARN)?;
        for _ in 0..dep_capacity {
            prealloc_cbs.push(KBox::new_uninit(GFP_KERNEL)?, GFP_KERNEL)?;
        }
        let prealloc_progress_cb = Some(KBox::new_uninit(GFP_KERNEL)?);
        let prealloc_stage_cb = Some(KBox::new_uninit(GFP_KERNEL)?);

        // Allocate the XaEntry::Reserved box *before* acquiring xa_lock:
        // KBox::new with GFP_KERNEL may sleep, which is forbidden under the
        // XArray spinlock.  commit() transitions this to Live in-place with
        // no further allocation.
        let entry = KBox::new(
            XaEntry::Reserved {
                job: job.clone(),
                deps: dep_vec,
                prealloc_cbs,
                prealloc_progress_cb,
                prealloc_stage_cb,
                counter,
            },
            GFP_KERNEL,
        )?;

        // Reserve with the inbox mutex dropped. `drain_inbox` takes it from
        // the fence signalling path, and the reservation can sleep in reclaim.
        let expected = self.inner.inbox.lock().cyclic_next;
        let mut next = expected;
        let xa_index = {
            let mut guard = self.inner.fifo.lock();
            // `xa_alloc_cyclic` restarts its scan at the bottom of the limit
            // whenever the scan from `next` fails, and publishes the lower
            // index it finds there. Taking that index would move the cursor
            // backwards and leave the pipeline a whole u32 range to drain,
            // so hand it back and fail the reservation.
            let idx = guard.alloc_cyclic_reserve(XaLimit::LIMIT_32B, &mut next, GFP_KERNEL)?;
            if idx.index() as u32 != expected {
                guard.release(idx);
                return Err(ENOMEM);
            }
            idx
        };

        // Emit before the store so `is_signaled()` runs outside the XArray lock.
        if let XaEntry::Reserved { deps, .. } = &*entry {
            let dep_count = deps.len() as u32;
            for (dep_index, dep) in deps.iter().enumerate() {
                let (fence_ctx, fence_seqno) = trace_dbg::fence_key(dep);
                trace_dbg::prepare_dep(
                    xa_index.index() as u32,
                    dep_index as u32,
                    dep_count,
                    fence_ctx,
                    fence_seqno,
                    dep.is_signaled(),
                );
            }
        }

        // Store the entry and publish the cursor together, so `drain_inbox`
        // never sees an index before its entry is there. Hand the index back
        // when another call already advanced the cursor.
        {
            let mut inbox = self.inner.inbox.lock();
            let mut guard = self.inner.fifo.lock();
            if inbox.cyclic_next != expected {
                guard.release(xa_index);
                return Err(ENOMEM);
            }
            if let Err(store_err) = guard.store_reserved(xa_index, entry) {
                guard.release(xa_index);
                drop(guard);
                drop(store_err);
                return Err(ENOMEM);
            }
            inbox.cyclic_next = next;
        }

        Ok(PreparedJob {
            slot: ReservedSlot {
                inner: self.inner.clone(),
                index: xa_index,
                armed: true,
            },
            uninit_fence,
        })
    }

    /// Commit a prepared job to the pipeline.
    ///
    /// Returns the public submit fence.  This function is infallible: all
    /// failable work (allocation, fence creation) was completed by
    /// [`prepare()`](Self::prepare). The job is committed to the queue that
    /// prepared it.
    ///
    /// Callers must commit jobs in the order they prepared them, and callers
    /// sharing a queue must serialize from prepare to commit. Interleaving
    /// would signal one fence context out of seqno order.
    ///
    /// A queue latched by [`cancel_all`](Self::cancel_all) refuses the job
    /// and returns a fence already signaled with `ECANCELED`.
    ///
    /// A refusal is the one sanctioned break in seqno order. The refused
    /// fence can signal while an earlier fence on the same context is still
    /// pending, so `dma_resv_add_fence` can replace that fence. The drain
    /// signals it before `cancel_all` returns. This is safe only while the
    /// fences carry `BOOKKEEP` usage, which implicit sync never reads. A
    /// caller must not wait on its own reservation object at `BOOKKEEP`.
    pub fn commit(&self, prepared: PreparedJob<T>) -> ARef<PublicDmaFence> {
        prepared.commit()
    }

    /// Coalesce fence completions into a single deferred tick.
    ///
    /// While the returned guard is held, fence callbacks skip scheduling
    /// workqueue ticks. When the guard is dropped, a single tick is
    /// dispatched via the system workqueue.
    ///
    /// This is safe to call from any context (including atomic/IRQ).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let guard = job_queue.coalesce();
    /// hw_fence_1.signal();
    /// hw_fence_2.signal();
    /// drop(guard); // single workqueue tick processes both completions
    /// ```
    pub fn coalesce(&self) -> CoalesceGuard<T> {
        self.inner.coalesce.store(true, Ordering::Relaxed);
        CoalesceGuard {
            inner: self.inner.clone(),
            inline: false,
        }
    }

    /// Coalesce fence completions into a single inline tick.
    ///
    /// Like [`coalesce`](Self::coalesce), but the tick runs inline in
    /// the caller's context when the guard is dropped, avoiding the
    /// workqueue roundtrip. This reduces latency when the caller is
    /// already in process context (e.g. a threaded IRQ handler).
    ///
    /// Must be called from process context (the tick acquires a mutex).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let guard = job_queue.coalesce_inline();
    /// hw_fence_1.signal();
    /// hw_fence_2.signal();
    /// hw_fence_3.signal();
    /// drop(guard); // single inline tick processes all three completions
    /// ```
    pub fn coalesce_inline(&self) -> CoalesceGuard<T> {
        self.inner.coalesce.store(true, Ordering::Relaxed);
        CoalesceGuard {
            inner: self.inner.clone(),
            inline: true,
        }
    }

    /// Park the queue, preventing any further jobs from being submitted to
    /// the driver.
    ///
    /// Jobs already in the exec stage stay there and are not failed; they
    /// will be submitted once `unpark()` is called.
    pub fn park(&self) {
        // WaitingForExec is always at index 1 in the stages vec.
        self.inner.state.lock().parked_at = Some(1);
    }

    /// Unpark the queue, allowing jobs to be submitted to the driver again.
    ///
    /// Immediately schedules a progress check so that any jobs that accumulated
    /// in the exec stage while the queue was parked are drained without delay.
    pub fn unpark(&self) {
        self.inner.state.lock().parked_at = None;
        self.inner.maybe_check_progress();
    }

    /// Schedules a progress check to retry a submit that returned
    /// [`SubmitResult::NoResources`] or [`SubmitResult::NoResourcesFor`].
    ///
    /// Drivers call this when a resource the submit waits for frees up
    /// without a later stage advancing a job. It leaves a park in place, so a
    /// parked queue retries nothing until [`unpark`](Self::unpark). Under an
    /// active [`CoalesceGuard`], the check runs when the guard drops. Safe to
    /// call from any context.
    pub fn wake(&self) {
        self.inner.maybe_check_progress();
    }

    /// Cancel all pending and running jobs, and stop accepting new ones.
    /// Waits for HW jobs to drain.
    ///
    /// The cancel is terminal. Every later [`commit`](Self::commit) is refused.
    /// [`park`](Self::park) and [`unpark`](Self::unpark) are unaffected.
    ///
    /// Must be called from process context and outside any dma-fence
    /// signalling section, since it may wait on hardware fences.
    /// [`PipelineBuilder::set_cancel_timeout`] bounds the wait but does not
    /// make it safe there.
    pub fn cancel_all(&self) {
        self.inner.latch_cancelled();

        let stage_count = self.inner.state.lock().stage_ranges.len();

        // check_progress() takes state from a signalling section, so don't
        // wait on fences while holding it. The range is re-read after each
        // wait, since check_progress() may have advanced the front past `cur`.
        for stage_i in (EXEC_STAGE_IDX + 1)..stage_count {
            let mut cur = self.inner.state.lock().stage_ranges[stage_i].start;
            while let Some(fence) = self.inner.next_hw_fence(stage_i, &mut cur) {
                self.wait_for_hw_fence(&fence);
            }
        }

        let mut state = self.inner.state.lock();
        // Jobs may have been submitted while the lock was dropped, so drain again.
        self.inner.drain_inbox(&mut state);

        for stage_i in 0..state.stage_ranges.len() {
            while let Some(idx) = state.stage_ranges[stage_i].pop_front() {
                let Some(mut xa_entry) = self.inner.fifo.lock().remove(idx as usize) else {
                    continue;
                };
                // Reserved entries were never committed; just drop them.
                let Some(entry) = xa_entry.as_live_mut() else {
                    continue;
                };
                drop(entry.deps.active_cb.take());
                drop(entry.progress_cb.take());
                drop(entry.stage_wake_cb.take());
                if let StageKind::Driver(s) = &self.inner.stages[stage_i] {
                    s.teardown(&*entry.job, entry.counter);
                }
                if let Some(f) = entry.submit_fence_drv.take() {
                    f.signal(Err(Error::from_errno(-(bindings::ECANCELED as i32))));
                }
            }
        }

        while let Some(idx) = state.done_range.pop_front() {
            let entry = self.inner.fifo.lock().remove(idx as usize);
            drop(entry);
        }
    }

    /// Waits for one in-flight hardware fence, bounded by the cancel timeout
    /// when one is set.
    fn wait_for_hw_fence(&self, fence: &PublicDmaFence) {
        match self.inner.cancel_timeout {
            None => {
                let _ = fence.wait();
            }
            Some(timeout) => {
                if let Ok(FenceWaitResult::TimedOut) = fence.wait_timeout(timeout) {
                    pr_warn!("JobQueue: timed out waiting for HW fence during teardown\n");
                }
            }
        }
    }
}

impl<T: QueueOps> Drop for JobQueue<T> {
    fn drop(&mut self) {
        self.cancel_all();
        drop(self.inner.stage_timer.cancel_sync());
        // A pipeline check still running may queue the cleanup work.
        drop(self.inner.work.cancel_sync());
        drop(self.inner.cleanup_work.cancel_sync());
    }
}
