// SPDX-License-Identifier: GPL-2.0 or MIT

//! Scheduler-owned synchronization operation types.
//!
//! Group submission and async VM bind consume parsed sync operations, so
//! the internal sync handle and operation vocabulary lives here instead of
//! in the UAPI parsing layer.

use core::mem::offset_of;

use kernel::{
    dma_buf::{
        dma_fence_chain::FenceChain,
        Fence, //
    },
    drm::{
        job_queue::{
            DependencyAllocation,
            Job,
            JobQueue,
            JobQueueOps, //
        },
        syncobj::SyncObj, //
    },
    prelude::*,
    sync::{
        aref::ARef,
        Arc, //
    },
    transmute::FromBytes,
    uapi, //
};

use crate::{
    driver::TyrDrmDriver,
    file::{
        TyrDrmFile,
        UapiArrayElem,
        UserObjArray, //
    },
    trace, //
};

#[repr(transparent)]
struct RawSyncOp(uapi::drm_panthor_sync_op);

// SAFETY: `RawSyncOp` is `#[repr(transparent)]` over
// `uapi::drm_panthor_sync_op`, which contains only integer fields with no
// interior mutability, so every bit pattern is valid.
unsafe impl FromBytes for RawSyncOp {}

impl UapiArrayElem for RawSyncOp {
    const MIN_SIZE: usize =
        offset_of!(uapi::drm_panthor_sync_op, timeline_value) + size_of::<u64>();
}

#[repr(i32)]
pub(crate) enum SyncOpType {
    Wait = uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_WAIT,
    Signal = uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_SIGNAL,
}

pub(crate) enum SyncHandle {
    Binary { handle: u32 },
    Timeline { handle: u32, timeline_value: u64 },
}

impl SyncHandle {
    pub(crate) fn handle(&self) -> u32 {
        match self {
            Self::Binary { handle } | Self::Timeline { handle, .. } => *handle,
        }
    }

    pub(crate) fn timeline_value(&self) -> u64 {
        match self {
            Self::Binary { .. } => 0,
            Self::Timeline { timeline_value, .. } => *timeline_value,
        }
    }
}

pub(crate) struct SyncOp {
    pub(crate) ty: SyncOpType,
    pub(crate) handle: SyncHandle,
}

/// An entry in `Context`'s per-batch signal registry.
///
/// The `fence` slot starts as the fence the syncobj carries when the
/// entry is created, and the commit of the producing job replaces it.
/// Every entry comes from a SIGNAL syncop, and `Context::push_fences`
/// runs only after every commit in the batch has succeeded. The starting
/// fence is therefore never published back to the syncobj.
enum PendingSignal {
    Binary {
        syncobj: SyncObj<TyrDrmDriver>,
        handle: u32,
        job_idx: usize,
        fence: Option<ARef<Fence>>,
    },
    Timeline {
        syncobj: SyncObj<TyrDrmDriver>,
        handle: u32,
        point: u64,
        job_idx: usize,
        chain: FenceChain,
        fence: Option<ARef<Fence>>,
    },
}

impl PendingSignal {
    fn key(&self) -> (u32, u64) {
        match self {
            Self::Binary { handle, .. } => (*handle, 0),
            Self::Timeline { handle, point, .. } => (*handle, *point),
        }
    }

    /// Index of the first job in the batch that signals this key.
    fn job_idx(&self) -> usize {
        match self {
            Self::Binary { job_idx, .. } | Self::Timeline { job_idx, .. } => *job_idx,
        }
    }

    fn fence(&self) -> Option<&ARef<Fence>> {
        match self {
            Self::Binary { fence, .. } | Self::Timeline { fence, .. } => fence.as_ref(),
        }
    }

    fn set_fence(&mut self, new_fence: ARef<Fence>) {
        match self {
            Self::Binary { fence, .. } | Self::Timeline { fence, .. } => *fence = Some(new_fence),
        }
    }

    fn publish(self) {
        match self {
            Self::Binary {
                syncobj,
                handle,
                fence,
                ..
            } => {
                if let Some(fence) = fence {
                    crate::trace::syncobj_publish(
                        handle,
                        0,
                        fence.context_id(),
                        fence.seqno(),
                        crate::trace::SyncobjPublishKind::Binary,
                    );
                    syncobj.replace_fence(Some(&fence));
                }
            }
            Self::Timeline {
                syncobj,
                handle,
                point,
                chain,
                fence,
                ..
            } => {
                if let Some(fence) = fence {
                    crate::trace::syncobj_publish(
                        handle,
                        point,
                        fence.context_id(),
                        fence.seqno(),
                        crate::trace::SyncobjPublishKind::Timeline,
                    );
                    syncobj.add_point(chain, &fence, point);
                }
            }
        }
    }
}

impl SyncOp {
    pub(crate) fn is_signal(&self) -> bool {
        matches!(self.ty, SyncOpType::Signal)
    }

    pub(crate) fn is_wait(&self) -> bool {
        matches!(self.ty, SyncOpType::Wait)
    }
}

impl TryFrom<&uapi::drm_panthor_sync_op> for SyncOp {
    type Error = Error;

    fn try_from(uapi_sync: &uapi::drm_panthor_sync_op) -> Result<Self> {
        let valid_flags = (uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_SIGNAL
            | uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_WAIT
            | uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_HANDLE_TYPE_MASK)
            as u32;

        if uapi_sync.flags & !valid_flags != 0 {
            return Err(EINVAL);
        }

        let handle_type = uapi_sync.flags
            & uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_HANDLE_TYPE_MASK as u32;

        if handle_type
            != uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_HANDLE_TYPE_SYNCOBJ as u32
            && handle_type
                != uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_HANDLE_TYPE_TIMELINE_SYNCOBJ
                    as u32
        {
            return Err(EINVAL);
        }

        let ty = if uapi_sync.flags
            & uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_SIGNAL as u32
            != 0
        {
            SyncOpType::Signal
        } else {
            SyncOpType::Wait
        };

        let handle = if handle_type
            == uapi::drm_panthor_sync_op_flags_DRM_PANTHOR_SYNC_OP_HANDLE_TYPE_TIMELINE_SYNCOBJ
                as u32
        {
            SyncHandle::Timeline {
                handle: uapi_sync.handle,
                timeline_value: uapi_sync.timeline_value,
            }
        } else {
            if uapi_sync.timeline_value != 0 {
                return Err(EINVAL);
            }

            SyncHandle::Binary {
                handle: uapi_sync.handle,
            }
        };

        Ok(Self { ty, handle })
    }
}

pub(crate) fn append_syncops(
    syncops: &mut KVVec<SyncOp>,
    arr: uapi::drm_panthor_obj_array,
) -> Result {
    for item in UserObjArray::<RawSyncOp>::new(arr)? {
        let sync = item?;
        syncops.push(SyncOp::try_from(&sync.0)?, GFP_KERNEL | __GFP_NOWARN)?;
    }

    Ok(())
}

/// A job whose allocations are done, so that adding its intra-batch
/// dependencies and submitting it cannot fail.
pub(crate) struct PreparedJob<'a, T: JobQueueOps + Send + Sync> {
    job: Job<'a, T>,
    /// Memory for the dependencies `Self::add_dep` adds.
    dep_allocations: KVVec<DependencyAllocation<'a, T>>,
}

impl<'a, T: JobQueueOps + Send + Sync> PreparedJob<'a, T> {
    /// Creates the job for `data` on `queue` behind `deps`, taking `cost` of
    /// the queue's credits, and allocates the memory for `extra_dep_capacity`
    /// more dependencies.
    pub(crate) fn new(
        queue: &'a JobQueue<T>,
        cost: u32,
        data: T::JobDataType,
        deps: &[ARef<Fence>],
        extra_dep_capacity: usize,
    ) -> Result<Self> {
        let mut job = queue.new_job(cost, data)?;
        for fence in deps {
            job.add_dependency(fence)?;
        }

        let mut dep_allocations =
            KVVec::with_capacity(extra_dep_capacity, GFP_KERNEL | __GFP_NOWARN)?;
        for _ in 0..extra_dep_capacity {
            dep_allocations.push(job.new_dependency_allocation()?, GFP_KERNEL)?;
        }

        Ok(Self {
            job,
            dep_allocations,
        })
    }

    /// Adds `fence` to the job's dependencies, in memory allocated by
    /// `Self::new`.
    pub(crate) fn add_dep(&mut self, fence: &Fence) -> Result {
        let allocation = self.dep_allocations.pop().ok_or(EINVAL)?;
        self.job.add_dependency_with(fence, allocation);
        Ok(())
    }

    /// Submits the job and returns its fence.
    pub(crate) fn submit(self) -> ARef<Fence> {
        self.job.submit()
    }
}

/// How one job of a batch reaches its queue.
///
/// A group submit and an async VM bind track dependencies the same way
/// and differ only in the queue a job goes to, so each path implements
/// this and shares `Context`.
///
/// `Context` prepares each job at most once. The caller drives prepare
/// and then commit in ascending job index. The queue fixes the order it
/// runs jobs in, and their fence sequence numbers, at commit time.
pub(crate) trait BatchOps {
    /// Job description the context holds until it is prepared.
    type Job;
    /// Handle to a prepared job, consumed by `Self::commit`.
    type Prepared;

    /// Creates the queue job for `job` behind `deps` and allocates the
    /// memory for `extra_dep_capacity` dependencies for `Self::add_dep`.
    fn prepare(
        &self,
        job: Self::Job,
        deps: &[ARef<Fence>],
        extra_dep_capacity: usize,
    ) -> Result<Self::Prepared>;

    /// Appends `fence` to the dependencies of a prepared job. Must not
    /// allocate. Later calls in a batch can run with earlier fences already
    /// installed in a reservation, i.e. inside a dma-fence signalling
    /// section.
    fn add_dep(&self, prepared: &mut Self::Prepared, fence: ARef<Fence>) -> Result;

    /// Submits a prepared job and returns the fence that gates its
    /// completion. Must not allocate, for the same reason as
    /// `Self::add_dep`.
    fn commit(&self, prepared: Self::Prepared) -> Result<ARef<Fence>>;

    /// Emits the implementor's debug tracepoints for one resolved WAIT
    /// syncop of the job at `job_idx`. The context knows the syncop and
    /// the fence it resolved to, and the implementor knows the job
    /// identity the tracepoints record. Called from `Context::commit`
    /// for intra-batch deps, so it must not allocate. Downstream-only
    /// debug aid.
    fn trace_dep(&self, job_idx: usize, prepared: &Self::Prepared, dep: &ResolvedDep<'_>);
}

/// Names one WAIT syncop of a job.
#[derive(Clone, Copy)]
pub(crate) struct DepKey {
    /// Position of the syncop in its job's syncop list.
    pub(crate) syncop_index: usize,
    /// Syncobj handle the WAIT names.
    pub(crate) handle: u32,
    /// Timeline point the WAIT names, `0` for a binary syncobj.
    pub(crate) point: u64,
}

/// One WAIT syncop and the fence it resolved to, passed to
/// `BatchOps::trace_dep`. Downstream-only debug aid.
pub(crate) struct ResolvedDep<'a> {
    /// The WAIT syncop that produced this dependency.
    pub(crate) key: DepKey,
    /// Whether the fence came from the batch or from outside it.
    pub(crate) source: trace::JobDepSource,
    /// The fence the WAIT resolved to.
    pub(crate) fence: &'a Fence,
}

/// Dependencies collected for one job's WAIT syncops.
struct CollectedDeps {
    /// Fences that already exist when the job is prepared, passed to
    /// `BatchOps::prepare`.
    external: KVVec<ARef<Fence>>,
    /// Keys of the WAITs `external` was resolved from, in the same order.
    external_keys: KVVec<DepKey>,
    /// Keys of WAITs met by a producer earlier in the batch.
    intra_batch: KVVec<DepKey>,
}

/// One SIGNAL syncop held by `Context::collect_signal_ops` while the job
/// list is borrowed, then consumed to build the signal registry.
struct StagedSignal {
    /// Index of the job that carries this syncop.
    job_idx: usize,
    handle: u32,
    point: u64,
}

/// Per-job tracking state inside `Context`.
enum JobState<T: BatchOps> {
    Pending(T::Job),
    Prepared {
        prepared: T::Prepared,
        /// Fences passed to `BatchOps::prepare` and the WAITs they were
        /// resolved from, kept for the `job_dep_added` tracepoint at
        /// commit.
        external_deps: KVVec<ARef<Fence>>,
        external_keys: KVVec<DepKey>,
        /// WAIT syncops resolved at prepare time to a SIGNAL produced
        /// earlier in the same batch. The producer's fence is looked up
        /// from `Context::signals` at commit time and pushed into
        /// `prepared` via `BatchOps::add_dep`.
        intra_batch_deps: KVVec<DepKey>,
    },
}

struct JobContext<T: BatchOps> {
    /// `None` once the job has been moved out by `Context::prepare` or
    /// `Context::commit`.
    state: Option<JobState<T>>,
    /// Shared so `Context::update_job_syncs` can scan the signal ops
    /// while `Context::signals` is borrowed mutably.
    syncops: Arc<KVVec<SyncOp>>,
}

/// Tracks intra-batch dependencies across a single batch of jobs.
///
/// Userspace can submit several jobs in one batch where a later job
/// WAITs on a syncobj a producer earlier in the same batch SIGNALs. The
/// producer's fence does not exist until its own commit returns it, so
/// plain `drm_syncobj_find_fence` at prepare time would return `None`
/// and the wait would fail.
///
/// `Self::add_job` is called for every job in the batch.
/// `Self::collect_signal_ops` registers every (handle, point) the batch
/// SIGNALs. `Self::prepare` resolves each WAIT against that registry
/// first and falls back to `drm_syncobj_find_fence`, stashing the
/// intra-batch hits. `Self::commit` resolves those and appends them to
/// the prepared job in memory allocated at prepare time, so it
/// allocates nothing. `Self::push_fences` publishes the producer fences
/// only once every commit has succeeded.
pub(crate) struct Context<'a, T: BatchOps> {
    file: &'a TyrDrmFile,
    ops: T,
    jobs: KVVec<JobContext<T>>,
    signals: KVVec<PendingSignal>,
}

impl<'a, T: BatchOps> Context<'a, T> {
    pub(crate) fn new(file: &'a TyrDrmFile, ops: T) -> Self {
        Self {
            file,
            ops,
            jobs: KVVec::new(),
            signals: KVVec::new(),
        }
    }

    pub(crate) fn reserve_jobs(&mut self, count: usize) -> Result {
        self.jobs.reserve(count, GFP_KERNEL | __GFP_NOWARN)?;
        Ok(())
    }

    pub(crate) fn add_job(&mut self, job: T::Job, syncops: Arc<KVVec<SyncOp>>) -> Result {
        self.jobs.push(
            JobContext {
                state: Some(JobState::Pending(job)),
                syncops,
            },
            GFP_KERNEL | __GFP_NOWARN,
        )?;
        Ok(())
    }

    /// Builds the per-batch signal registry. Must be called once, after
    /// every `Self::add_job`, and before any `Self::prepare`.
    pub(crate) fn collect_signal_ops(&mut self) -> Result {
        let mut to_add = KVVec::new();
        for (job_idx, job_ctx) in self.jobs.iter().enumerate() {
            for syncop in job_ctx.syncops.iter() {
                if !syncop.is_signal() {
                    continue;
                }
                let staged = StagedSignal {
                    job_idx,
                    handle: syncop.handle.handle(),
                    point: syncop.handle.timeline_value(),
                };
                to_add.push(staged, GFP_KERNEL | __GFP_NOWARN)?;
            }
        }
        for staged in to_add.into_iter() {
            self.add_sync_signal(staged.job_idx, staged.handle, staged.point)?;
        }
        Ok(())
    }

    /// Prepares the job at `job_idx` for submission.
    ///
    /// Resolves WAIT syncops against the in-batch signal registry
    /// (intra-batch) and `drm_syncobj_find_fence` (external), then hands
    /// the job to `BatchOps::prepare` with enough dep capacity reserved
    /// to absorb every intra-batch fence at commit time.
    pub(crate) fn prepare(&mut self, job_idx: usize) -> Result {
        let job = match self.jobs.get_mut(job_idx).ok_or(EINVAL)?.state.take() {
            Some(JobState::Pending(job)) => job,
            _ => return Err(EINVAL),
        };

        let CollectedDeps {
            external: external_deps,
            external_keys,
            intra_batch: intra_batch_deps,
        } = self.collect_job_deps(job_idx)?;

        let prepared = self
            .ops
            .prepare(job, &external_deps, intra_batch_deps.len())?;

        if !external_keys.is_empty()
            && (trace::syncobj_wait_enabled() || trace::vm_bind_wait_fence_enabled())
        {
            for (key, fence) in external_keys.iter().zip(external_deps.iter()) {
                self.ops.trace_dep(
                    job_idx,
                    &prepared,
                    &ResolvedDep {
                        key: *key,
                        source: trace::JobDepSource::External,
                        fence,
                    },
                );
            }
        }

        let (external_deps, external_keys) = if trace::job_dep_added_enabled() {
            (external_deps, external_keys)
        } else {
            (KVVec::new(), KVVec::new())
        };

        self.jobs.get_mut(job_idx).ok_or(EINVAL)?.state = Some(JobState::Prepared {
            prepared,
            external_deps,
            external_keys,
            intra_batch_deps,
        });

        Ok(())
    }

    /// Commits the job at `job_idx` and returns the fence that gates its
    /// completion. This is the same fence wired to the job's signal
    /// syncobjs, so the caller can add it to a reservation object in
    /// agreement with the syncobjs.
    ///
    /// The path is allocation-free, so it may run in a dma-fence
    /// signalling section. Intra-batch fences are appended via
    /// `BatchOps::add_dep` in memory allocated at prepare time, and
    /// `Self::update_job_syncs` only writes into a pre-allocated slot.
    /// Neither caller opens an annotation of its own. Both hold a
    /// reservation lock, and every fence they have already installed
    /// there is in a signalling section from that point on.
    pub(crate) fn commit(&mut self, job_idx: usize) -> Result<ARef<Fence>> {
        let state = self.jobs.get_mut(job_idx).ok_or(EINVAL)?.state.take();
        let (mut prepared, external_deps, external_keys, intra_batch_deps) = match state {
            Some(JobState::Prepared {
                prepared,
                external_deps,
                external_keys,
                intra_batch_deps,
            }) => (prepared, external_deps, external_keys, intra_batch_deps),
            _ => return Err(EINVAL),
        };

        for key in intra_batch_deps.iter() {
            let fence = self
                .search_sync_signal(key.handle, key.point)
                .and_then(PendingSignal::fence)
                .ok_or(EINVAL)?
                .clone();
            self.ops.trace_dep(
                job_idx,
                &prepared,
                &ResolvedDep {
                    key: *key,
                    source: trace::JobDepSource::IntraBatch,
                    fence: &fence,
                },
            );
            self.ops.add_dep(&mut prepared, fence)?;
        }

        let signal_fence = self.ops.commit(prepared)?;

        if trace::job_dep_added_enabled() {
            self.trace_deps_added(
                &signal_fence,
                &external_deps,
                &external_keys,
                &intra_batch_deps,
            );
        }

        self.update_job_syncs(job_idx, signal_fence.clone())?;
        Ok(signal_fence)
    }

    /// Publishes each registered producer fence to its syncobj.
    ///
    /// Must be called only after every `Self::commit` in the batch has
    /// succeeded so an early failure leaves every syncobj untouched.
    pub(crate) fn push_fences(self) {
        for signal in self.signals.into_iter() {
            signal.publish();
        }
    }

    /// Emits `job_dep_added` for each dependency of the job whose fence is
    /// `fence`. Runs before `Self::update_job_syncs`, so `Self::signals`
    /// still holds the fences the intra-batch dependencies resolved to.
    fn trace_deps_added(
        &self,
        fence: &Fence,
        external_deps: &[ARef<Fence>],
        external_keys: &[DepKey],
        intra_batch_deps: &[DepKey],
    ) {
        let (jq_id, seqno) = (fence.context_id(), fence.seqno());

        for (key, dep) in external_keys.iter().zip(external_deps.iter()) {
            trace::job_dep_added(
                jq_id,
                seqno,
                trace::JobDepSource::External,
                key.handle,
                key.point,
                dep.context_id(),
                dep.seqno(),
            );
        }

        for key in intra_batch_deps.iter() {
            let Some(dep) = self
                .search_sync_signal(key.handle, key.point)
                .and_then(PendingSignal::fence)
            else {
                continue;
            };
            trace::job_dep_added(
                jq_id,
                seqno,
                trace::JobDepSource::IntraBatch,
                key.handle,
                key.point,
                dep.context_id(),
                dep.seqno(),
            );
        }
    }

    fn search_sync_signal(&self, handle: u32, point: u64) -> Option<&PendingSignal> {
        self.signals.iter().find(|sig| sig.key() == (handle, point))
    }

    fn add_sync_signal(&mut self, job_idx: usize, handle: u32, point: u64) -> Result {
        if self.search_sync_signal(handle, point).is_some() {
            return Ok(());
        }

        let syncobj =
            SyncObj::<TyrDrmDriver>::lookup_handle(self.file, handle).inspect_err(|e| {
                kernel::pr_warn_once!(
                    "group_submit: lookup_handle failed for syncobj={} err={}\n",
                    handle,
                    e.to_errno(),
                );
            })?;

        // A syncobj the batch signals often carries no fence yet, so a
        // failed lookup is expected and leaves the slot empty.
        let fence = SyncObj::<TyrDrmDriver>::find_fence(self.file, handle, point, 0)
            .ok()
            .flatten();

        let signal = if point > 0 {
            PendingSignal::Timeline {
                syncobj,
                handle,
                point,
                job_idx,
                chain: FenceChain::new()?,
                fence,
            }
        } else {
            PendingSignal::Binary {
                syncobj,
                handle,
                job_idx,
                fence,
            }
        };

        self.signals.push(signal, GFP_KERNEL | __GFP_NOWARN)?;
        Ok(())
    }

    fn collect_job_deps(&self, job_idx: usize) -> Result<CollectedDeps> {
        let mut external = KVVec::new();
        let mut external_keys = KVVec::new();
        let mut intra_batch = KVVec::new();
        let track_external_keys = trace::syncobj_wait_enabled()
            || trace::vm_bind_wait_fence_enabled()
            || trace::job_dep_added_enabled();

        for (syncop_index, syncop) in self
            .jobs
            .get(job_idx)
            .ok_or(EINVAL)?
            .syncops
            .iter()
            .enumerate()
        {
            if !syncop.is_wait() {
                continue;
            }

            let handle = syncop.handle.handle();
            let point = syncop.handle.timeline_value();
            let key = DepKey {
                syncop_index,
                handle,
                point,
            };

            if let Some(signal) = self.search_sync_signal(handle, point) {
                if signal.job_idx() < job_idx {
                    intra_batch.push(key, GFP_KERNEL | __GFP_NOWARN)?;
                    continue;
                }

                // The producer commits at or after this job, so only the
                // fence the syncobj carried at registration can meet
                // the wait.
                external.push(
                    signal.fence().ok_or(EINVAL)?.clone(),
                    GFP_KERNEL | __GFP_NOWARN,
                )?;
                if track_external_keys {
                    external_keys.push(key, GFP_KERNEL | __GFP_NOWARN)?;
                }
                continue;
            }

            let fence = SyncObj::<TyrDrmDriver>::find_fence(self.file, handle, point, 0)?
                .ok_or_else(|| {
                    kernel::pr_warn_once!(
                        "group_submit: wait fence missing for syncobj={} point={}\n",
                        handle,
                        point,
                    );
                    EINVAL
                })?;
            external.push(fence, GFP_KERNEL | __GFP_NOWARN)?;
            if track_external_keys {
                external_keys.push(key, GFP_KERNEL | __GFP_NOWARN)?;
            }
        }

        Ok(CollectedDeps {
            external,
            external_keys,
            intra_batch,
        })
    }

    fn update_job_syncs(&mut self, job_idx: usize, done_fence: ARef<Fence>) -> Result {
        let syncops = self.jobs.get(job_idx).ok_or(EINVAL)?.syncops.clone();

        for syncop in syncops.iter() {
            if !syncop.is_signal() {
                continue;
            }

            let key = (syncop.handle.handle(), syncop.handle.timeline_value());
            let signal = self
                .signals
                .iter_mut()
                .find(|sig| sig.key() == key)
                .ok_or(EINVAL)?;
            signal.set_fence(done_fence.clone());
        }

        Ok(())
    }
}
