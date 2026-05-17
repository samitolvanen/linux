// SPDX-License-Identifier: GPL-2.0 or MIT

use core::cell::Cell;
use core::mem::offset_of;
use core::sync::atomic::{
    AtomicU32,
    AtomicU64,
    Ordering, //
};

use kernel::{
    alloc::KVec,
    c_str,
    capability::{
        capable,
        Capability, //
    },
    device::{
        Bound,
        Device, //
    },
    dma_buf::dma_fence::{
        impl_has_dma_fence_work,
        new_dma_fence_work,
        DmaFenceWork,
        DmaFenceWorkItem,
        PublicDmaFence, //
    },
    dma_buf::DmaResvUsage,
    drm::gem::BaseObject,
    io::Io,
    list::{
        impl_list_arc_safe,
        impl_list_item,
        AtomicTracker,
        ListLinks,
        TryNewListArc, //
    },
    new_mutex, new_spinlock,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        Arc,
        LockedBy,
        Mutex,
        SpinLock, //
    },
    task::{
        Pid,
        TaskComm, //
    },
    uaccess::UserSlice,
    uapi,
    workqueue::{
        impl_has_work,
        new_work,
        Work,
        WorkItem, //
    },
};

use crate::{
    cleanup,
    driver::{
        TyrDrmDevice,
        TyrDrmDeviceData, //
    },
    file::{
        read_padding_zero,
        MemoryStats,
        Stats,
        TyrDrmFile, //
    },
    fw::{
        self,
        global::csg::Priority,
        CsWaitCondition, //
    },
    gem, heap, pool,
    sched::CsgSlotManager,
    slot::Seat,
    trace,
    vm::{Vm, VmFlag, VmMapFlags},
};

use super::{
    deps,
    job::{
        Job,
        QueueSubmit, //
    },
    queue::{
        PreparedQueueJob,
        Queue,
        QueueCreate,
        QueueJob, //
    },
    syncs,
    MaskIdx, //
};

/// Upper bound on queues per group, set by the width of the per-queue
/// bitmasks (`blocked_queues`, `idle_queues`, `fatal_queues`).
pub(crate) const MAX_CS_PER_GROUP: usize = 32;

/// Index of a queue in a group, and of the CS it runs on.
///
/// The five bits cover `0..MAX_CS_PER_GROUP`, so the index is a valid bit
/// in the per-queue masks.
pub(crate) type QueueIdx = MaskIdx<5>;

static_assert!(MAX_CS_PER_GROUP == 1 << 5);

/// Monotonic source for [`Group::uid`]. The pool handle stored in
/// `Group::handle` is reused once a group is destroyed, so a tracepoint
/// keyed on it cannot distinguish two group instances that happened to
/// reuse the same slot. This counter never repeats for the lifetime of
/// the driver, giving each group instance a stable, unambiguous identity
/// across the trace.
static GROUP_UID: AtomicU64 = AtomicU64::new(0);

/// The group's lifecycle state.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[repr(u32)]
pub(crate) enum State {
    Created = 0,
    Active = 1,
    /// Suspended from a CSG slot; may resume.
    Suspended = 2,
    Terminated = 3,
    /// Unknown state, typically after a firmware error.
    Unknown = 4,
}

/// Which scheduler list (idle / runnable / none) a group is currently on.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[repr(u32)]
pub(crate) enum GroupListState {
    None = 0,
    Idle = 1,
    Runnable = 2,
}

/// A snapshot of the scheduler-visible state of a `Group`.
///
/// Lets the rule engine and Tick lifecycle read `can_run`, `is_idle`,
/// and `csg_id` together under a single `inner` lock acquisition.
pub(crate) struct GroupStatus {
    pub(crate) can_run: bool,
    pub(crate) is_idle: bool,
    /// CSG slot id when the group is bound, otherwise `None`.
    pub(crate) csg_id: Option<usize>,
}

/// The pid and command name of the task that created a group.
struct TaskInfo {
    pid: Pid,
    comm: TaskComm,
}

/// Accumulated GPU usage for a group, exposed through fdinfo.
///
/// Filled in by the job completion path from the per-job profiling
/// samples and drained into the per-file stats at fdinfo show time.
#[derive(Default)]
pub(crate) struct FdInfo {
    /// Accumulated GPU cycles across completed jobs.
    pub(crate) cycles: u64,
    /// Accumulated GPU time in timestamp units across completed jobs.
    pub(crate) time: u64,
}

/// The mutable scheduler-visible state for a `Group`.
///
/// Protected by the `inner` mutex on `Group`; access via
/// `Group::with_locked_inner`.
pub(crate) struct GroupInner {
    pub(crate) state: State,
    pub(crate) list_state: GroupListState,
    /// Coarse bound-vs-unbound marker: the slot id when the group is
    /// bound, otherwise `None`. `Group::csg_seat` is the
    /// authoritative slot binding and is only readable under the
    /// slot-manager mutex; this mirror is maintained alongside it and
    /// read under the group inner mutex so the submit path can tell
    /// bound from unbound without acquiring the slot-manager mutex.
    pub(crate) csg_id: Option<usize>,
    blocked_queues: u32,
    idle_queues: u32,
    fatal_queues: u32,
    /// Set once the group must not run again.
    pub(crate) fatal: bool,
    /// Set when a queue job or the CSG progress timer times out, or when a
    /// reset or power-down fails to halt the group or to save its state.
    pub(crate) timedout: bool,
    /// Set with `timedout` when a reset or power-down fails to halt a group
    /// that could still run, or to save its state.
    pub(crate) innocent: bool,
    // Cached from Group::queues.len(); GroupInner has no borrow of Group.
    queue_count: usize,
    /// Set once `Group::schedule_term` has enqueued the per-group
    /// `term_work`. Latches for the remaining
    /// lifetime of the group so duplicate enqueues (e.g. from a
    /// destroy-of-unbound followed by a tick that picks the same
    /// group up after `can_run()` returns false) are dropped on the
    /// floor.
    term_scheduled: bool,
}

impl GroupInner {
    /// Returns false if the group is terminated, in an unknown state, timed
    /// out, or has a fatal error recorded.
    pub(crate) fn can_run(&self) -> bool {
        self.state != State::Terminated
            && self.state != State::Unknown
            && !self.fatal
            && !self.timedout
    }

    /// Records that a timeout forced the group off the GPU.
    pub(crate) fn mark_timedout(&mut self) {
        self.timedout = true;
        self.fatal = true;
    }

    /// Records a timeout eviction, marking the group innocent if it could still run.
    pub(crate) fn mark_evicted_by_timeout(&mut self) {
        if self.can_run() {
            self.innocent = true;
        }
        self.mark_timedout();
    }

    /// Records a timeout eviction and marks the group terminated.
    pub(crate) fn terminate_evicted_by_timeout(&mut self) {
        self.mark_evicted_by_timeout();
        self.state = State::Terminated;
    }

    pub(crate) fn blocked_queues(&self) -> u32 {
        self.blocked_queues
    }

    pub(crate) fn has_blocked_queues(&self) -> bool {
        self.blocked_queues != 0
    }

    pub(crate) fn has_fatal_queues(&self) -> bool {
        self.fatal_queues != 0
    }

    pub(crate) fn fatal_queues(&self) -> u32 {
        self.fatal_queues
    }

    /// Sets a queue as blocked or unblocked.
    pub(crate) fn set_queue_blocked(&mut self, queue_idx: QueueIdx, blocked: bool) {
        let mask = queue_idx.bit();

        if blocked {
            self.blocked_queues |= mask;
        } else {
            self.blocked_queues &= !mask;
        }
    }

    /// Sets a queue as idle or active.
    ///
    /// Returns true if the queue was previously idle.
    pub(crate) fn set_queue_idle(&mut self, queue_idx: QueueIdx, idle: bool) -> bool {
        let mask = queue_idx.bit();
        let was_idle = (self.idle_queues & mask) != 0;

        if idle {
            self.idle_queues |= mask;
        } else {
            self.idle_queues &= !mask;
        }

        was_idle
    }

    pub(crate) fn set_queue_fatal(&mut self, queue_idx: QueueIdx) {
        if (self.fatal_queues & queue_idx.bit()) == 0 {
            self.fatal_queues |= queue_idx.bit();
            self.fatal = true;
        }
    }

    /// Returns true when every queue is either blocked or idle.
    pub(crate) fn is_idle(&self) -> bool {
        let inactive_queues = self.blocked_queues | self.idle_queues;
        inactive_queues.count_ones() == self.queue_count as u32
    }
}

#[pin_data(PinnedDrop)]
pub(crate) struct Group {
    /// The mutable, lock-protected portion of the group state.
    #[pin]
    inner: Mutex<GroupInner>,
    /// Serializes a submit's prepare-to-commit window on this group, so
    /// every queue claims its pipeline slots and fence seqnos in the
    /// same order. `drain_queues` takes it once as a barrier. `submit`
    /// takes `inner` under it to recheck `can_run()`.
    ///
    /// Lock order `submit_lock > {inner, drm_exec, job queue}`, with nothing
    /// else held when it is taken. The window allocates and holds the VM
    /// reservation lock, so the lock is off limits to dma-fence
    /// signalling sections and must not cover a userspace copy.
    #[pin]
    submit_lock: Mutex<()>,
    pub(crate) tiler_oom: Atomic<u32>,
    /// TILER_OOM events recorded and not yet answered, one bit per command
    /// stream. Updated under the firmware interface lock.
    pub(crate) tiler_oom_seen: Atomic<u32>,
    /// Number of scheduler ticks the group has been kept on its
    /// current CSG slot. Reset to 0 when the rule engine binds the
    /// group and incremented when it keeps the binding for another
    /// tick. Frozen at the value seen when the group is evicted; not
    /// reset until the next bind. Used by the
    /// `tyr_tick_decision_per_group` tracepoint as a residency proxy.
    pub(crate) bound_tick_counter: AtomicU32,
    /// Pool handle used as the stable group identifier in tracepoints.
    /// Zero until the group's pool index is reserved.
    handle: AtomicU64,
    /// Reuse-proof per-instance identity, assigned from [`GROUP_UID`] at
    /// creation. Unlike `handle`, it is never reused, so group-keyed
    /// tracepoints can tell two instances apart across handle reuse.
    uid: u64,
    /// CSG slot manager seat for this group.
    ///
    /// The owner is the per-device `CsgSlotManager` mutex. Callers
    /// must hold that lock to look the seat up, e.g.
    /// `group.csg_seat.access(&slot_manager).slot()` to retrieve the
    /// slot index when the seat is currently
    /// `Seat::Active`, or `None` when the
    /// group is idle or has never been bound.
    pub(crate) csg_seat: LockedBy<Seat, CsgSlotManager>,
    /// The group's queues.
    ///
    /// The container is immutable for the lifetime of the group; the
    /// per-queue state inside each `Queue` uses interior mutability so
    /// callers do not need the group's `inner` lock to operate on it.
    pub(crate) queues: KVec<Queue>,
    /// Carries `queues` to the cleanup workqueue when the group drops.
    /// `Some` for the group's whole lifetime, taken by `Drop`.
    queues_handoff: Option<cleanup::Handoff<KVec<Queue>>>,
    /// Worker that drives `Group::cancel_queues` on the device's
    /// `term_wq`.
    ///
    /// Enqueued by `Group::schedule_term` when the tick lifecycle
    /// evicts a group whose `can_run()` is false (fatal error, user
    /// destroy, timeout). The body runs inside the dma-fence
    /// signalling annotation and ends by handing its `Arc<Group>` to
    /// `release_work`.
    #[pin]
    term_work: DmaFenceWork<Group, 1>,
    /// Worker that services this group's pending tiler OOMs on the
    /// device's `heap_alloc_wq`.
    #[pin]
    tiler_oom_work: Work<Group, 2>,
    /// Worker that evaluates the sync waits of the group when that needs a
    /// lock of its client, on the device's `heap_alloc_wq`.
    #[pin]
    syncwait_work: Work<Group, 4>,
    /// Worker that drains the queues and drops the reference `term_work`
    /// ran with, on the cleanup workqueue.
    ///
    /// The drain waits on fences, which is not allowed inside the
    /// signalling annotation.
    ///
    /// The item is embedded in the group, so the enqueue allocates
    /// nothing.
    #[pin]
    release_work: Work<Group, 3>,
    #[pin]
    pub(crate) links: ListLinks,
    #[pin]
    pub(crate) tracker: AtomicTracker<0>,
    #[pin]
    pub(crate) wait_links: ListLinks<1>,
    #[pin]
    pub(crate) wait_tracker: AtomicTracker<1>,
    /// Must drop before `_syncobjs`, which keeps the last reference.
    #[allow(dead_code)]
    pub(super) vm: Arc<Vm>,
    /// Software-visible scheduling priority.
    pub(crate) priority: Priority,
    #[allow(dead_code)]
    pub(super) compute_core_mask: u64,
    #[allow(dead_code)]
    pub(super) fragment_core_mask: u64,
    #[allow(dead_code)]
    pub(super) tiler_core_mask: u64,
    #[allow(dead_code)]
    pub(super) max_compute_cores: u8,
    #[allow(dead_code)]
    pub(super) max_fragment_cores: u8,
    #[allow(dead_code)]
    pub(super) max_tiler_cores: u8,
    #[allow(dead_code)]
    pub(super) suspend_buf: gem::KernelBo,
    #[allow(dead_code)]
    pub(super) protm_suspend_buf: gem::KernelBo,
    _syncobjs: Arc<gem::MappedBo>,
    /// Accumulated GPU usage, filled by the job completion path.
    ///
    /// A spinlock, not a mutex, because the accumulation runs inside the
    /// dma-fence signalling section of the completion path, which may not
    /// sleep.
    #[pin]
    fdinfo: SpinLock<FdInfo>,
    /// Whether the group currently occupies a CSG slot. Set on activate,
    /// cleared on evict. Read by fdinfo to count active memory.
    active: Atomic<bool>,
    /// Combined size of the group's kernel BOs, reported as resident
    /// memory in fdinfo and as active memory while the group is on a
    /// slot. Fixed at creation.
    kbo_sizes: usize,
    task_info: TaskInfo,
    /// Tyr DRM device that owns this group.
    ///
    /// # Invariants
    ///
    /// This field forms a strong refcount cycle: the device owns the
    /// per-priority scheduler lists and the `CsgSlotManager`, both
    /// of which hold `Arc<Group>`, while every `Group` holds an
    /// `ARef<TyrDrmDevice>` here. The cycle
    /// is broken structurally at teardown:
    ///
    /// * On file close, `TyrDrmFileData`'s `PinnedDrop` empties the
    ///   per-file `group::Pool`, releasing the pool's
    ///   `Arc<Group>` references.
    /// * `Group::schedule_term` takes a reference for `term_work`,
    ///   which hands it to `release_work` for the drop on the cleanup
    ///   workqueue.
    /// * Platform unbind flushes `heap_alloc_wq` after quiescing the
    ///   workers that enqueue on it, so no queued `tiler_oom_work` or
    ///   `syncwait_work` holds an `Arc<Group>` past unbind.
    ///
    /// No path waits on the device to release a group, so the cycle does
    /// not pin the device. The last `Arc<Group>` drop can land on the
    /// cleanup workqueue, after the file has closed and the driver has
    /// unbound.
    ///
    /// Declared last, so the device outlives the drop of every other field.
    pub(crate) tdev: ARef<TyrDrmDevice>,
}

impl_list_arc_safe! {
    impl ListArcSafe<0> for Group {
        tracked_by tracker: AtomicTracker<0>;
    }
}

impl_list_item! {
    impl ListItem<0> for Group {
        using ListLinks { self.links };
    }
}

impl_list_arc_safe! {
    impl ListArcSafe<1> for Group {
        tracked_by wait_tracker: AtomicTracker<1>;
    }
}

impl_list_item! {
    impl ListItem<1> for Group {
        using ListLinks { self.wait_links };
    }
}

/// Returns whether `file` is allowed to request `priority`.
///
/// Medium and below are always allowed; high and realtime require
/// `CAP_SYS_NICE` or DRM master; anything beyond realtime is rejected
/// as `EINVAL`.
pub(crate) fn priority_permit(file: &TyrDrmFile, priority: u8) -> Result {
    if priority > uapi::drm_panthor_group_priority_PANTHOR_GROUP_PRIORITY_REALTIME as u8 {
        return Err(EINVAL);
    }

    if priority <= uapi::drm_panthor_group_priority_PANTHOR_GROUP_PRIORITY_MEDIUM as u8 {
        return Ok(());
    }

    if capable(Capability::SYS_NICE) || file.is_current_master() {
        return Ok(());
    }

    Err(EACCES)
}

impl Group {
    fn create(
        ddev: &TyrDrmDevice,
        file: &TyrDrmFile,
        group_args: &uapi::drm_panthor_group_create,
        queue_args: KVec<QueueCreate>,
    ) -> Result<Arc<Self>> {
        if group_args.pad != 0 {
            return Err(EINVAL);
        }

        let queue_count = queue_args.len();
        if queue_count == 0 || queue_count > MAX_CS_PER_GROUP {
            return Err(EINVAL);
        }
        let idle_queues = u32::MAX >> (u32::BITS - queue_count as u32);

        priority_permit(file, group_args.priority)?;

        let priority = Priority::try_from(group_args.priority)?;

        if (group_args.compute_core_mask & !ddev.gpu_info.shader_present) != 0
            || (group_args.fragment_core_mask & !ddev.gpu_info.shader_present) != 0
            || (group_args.tiler_core_mask & !ddev.gpu_info.tiler_present) != 0
        {
            return Err(EINVAL);
        }

        if group_args.compute_core_mask.count_ones() < u32::from(group_args.max_compute_cores)
            || group_args.fragment_core_mask.count_ones() < u32::from(group_args.max_fragment_cores)
            || group_args.tiler_core_mask.count_ones() < u32::from(group_args.max_tiler_cores)
        {
            return Err(EINVAL);
        }

        let vm = file
            .inner()
            .vm_pool()
            .get_vm(group_args.vm_id as usize)
            .ok_or(EINVAL)?;

        let (suspend_buf_size, protm_suspend_buf_size) = ddev.fw.group_suspend_buf_sizes()?;
        let suspend_buf =
            ddev.fw
                .alloc_suspend_buf(ddev, suspend_buf_size as usize, GFP_KERNEL_ACCOUNT)?;
        let protm_suspend_buf =
            ddev.fw
                .alloc_suspend_buf(ddev, protm_suspend_buf_size as usize, GFP_KERNEL_ACCOUNT)?;

        let num_syncs =
            group_args.queues.count as usize * core::mem::size_of::<syncs::SyncObj64b>();
        let flags = VmMapFlags::from(VmFlag::Noexec) | VmMapFlags::from(VmFlag::Uncached);
        let syncobjs = gem::new_kernel_object(
            ddev,
            &vm,
            num_syncs,
            flags,
            ddev.coherent,
            GFP_KERNEL_ACCOUNT,
        )?;

        let vmap = syncobjs.vmap();
        let size = vmap.owner().size();
        // SAFETY: `vmap` owns a valid writable mapping for `size` bytes.
        unsafe { core::ptr::write_bytes(vmap.addr() as *mut u8, 0, size) };

        let mut queues = KVec::new();

        for (cs_id, queue_arg) in queue_args.iter().enumerate() {
            queues.push(
                Queue::new(ddev, queue_arg, vm.clone(), cs_id as u32)?,
                GFP_KERNEL,
            )?;
        }

        let queues_handoff = cleanup::Handoff::new(())?;

        let kbo_sizes = suspend_buf.bo.size()
            + protm_suspend_buf.bo.size()
            + syncobjs.size()
            + queues.iter().map(|q| q.mem_size()).sum::<usize>();

        let leader = ARef::from(current!().group_leader());
        let task_info = TaskInfo {
            pid: leader.pid(),
            comm: leader.comm(),
        };

        Arc::pin_init(
            pin_init!(Self {
                inner <- new_mutex!(GroupInner {
                    state: State::Created,
                    list_state: GroupListState::None,
                    csg_id: None,
                    blocked_queues: 0,
                    idle_queues,
                    fatal_queues: 0,
                    fatal: false,
                    timedout: false,
                    innocent: false,
                    queue_count,
                    term_scheduled: false,
                }),
                submit_lock <- new_mutex!(()),
                tiler_oom: Atomic::new(0),
                tiler_oom_seen: Atomic::new(0),
                bound_tick_counter: AtomicU32::new(0),
                handle: AtomicU64::new(0),
                uid: GROUP_UID.fetch_add(1, Ordering::Relaxed),
                tdev: ddev.into(),
                csg_seat: LockedBy::new(&ddev.csg_slot_manager, Seat::default()),
                queues,
                queues_handoff: Some(queues_handoff),
                term_work <- new_dma_fence_work!("tyr-group-term"),
                tiler_oom_work <- new_work!("tyr-group-tiler-oom"),
                syncwait_work <- new_work!("tyr-group-syncwait"),
                release_work <- new_work!("tyr-group-release"),
                links <- ListLinks::new(),
                tracker <- AtomicTracker::new(),
                wait_links <- ListLinks::new(),
                wait_tracker <- AtomicTracker::new(),
                vm,
                priority,
                compute_core_mask: group_args.compute_core_mask,
                fragment_core_mask: group_args.fragment_core_mask,
                tiler_core_mask: group_args.tiler_core_mask,
                max_compute_cores: group_args.max_compute_cores,
                max_fragment_cores: group_args.max_fragment_cores,
                max_tiler_cores: group_args.max_tiler_cores,
                suspend_buf,
                protm_suspend_buf,
                _syncobjs: syncobjs,
                fdinfo <- new_spinlock!(FdInfo::default()),
                active: Atomic::new(false),
                kbo_sizes,
                task_info,
            }),
            GFP_KERNEL,
        )
    }

    /// Caller must not already hold `inner`.
    pub(crate) fn with_locked_inner<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut GroupInner) -> R,
    {
        let mut inner = self.inner.lock();
        f(&mut inner)
    }

    pub(crate) fn state(&self) -> State {
        self.inner.lock().state
    }

    pub(crate) fn set_state(&self, new_state: State, reason: trace::StateChangeReason) {
        let old_state = self.with_locked_inner(|inner| {
            let old = inner.state;
            inner.state = new_state;
            old
        });
        trace::group_update(self.handle(), self.uid(), new_state as u32);
        trace::group_state_transition(
            self.handle(),
            self.uid(),
            old_state as u32,
            new_state as u32,
            reason,
        );
    }

    pub(crate) fn can_run(&self) -> bool {
        !self.vm.is_unusable() && self.inner.lock().can_run()
    }

    /// Unlike the snapshot-only `GroupInner::is_idle`, each idle-classified
    /// queue's live ring is re-read to catch a job published after the
    /// snapshot. Only meaningful once the group has left `State::Active`.
    pub(crate) fn is_idle_live(&self) -> bool {
        let inner = self.inner.lock();
        if !inner.is_idle() {
            return false;
        }
        for (cs_id, queue) in self.indexed_queues() {
            if inner.blocked_queues() & cs_id.bit() != 0 {
                continue;
            }
            if !queue.is_ringbuf_empty().unwrap_or(false) {
                return false;
            }
        }
        true
    }

    /// Mask of the blocked queues. Zero when any queue in the group is
    /// still active.
    ///
    /// No other queue in an idle group can signal the sync object a
    /// blocked queue waits on. The signal has to come from outside the
    /// group, and the job deadline bounds that wait.
    pub(crate) fn blocked_idle_queues(&self) -> u32 {
        let inner = self.inner.lock();
        if inner.is_idle() {
            inner.blocked_queues()
        } else {
            0
        }
    }

    /// Marks fatal every queue with an unfinished job on its ring, unless the
    /// group has a terminal reason already.
    ///
    /// A group without a terminal reason must be halted, so that no job
    /// finishes after the check.
    pub(crate) fn set_unfinished_queues_fatal(&self) {
        let mut inner = self.inner.lock();
        if inner.fatal {
            return;
        }

        for (cs_id, queue) in self.indexed_queues() {
            let finished = self
                .read_syncobj(cs_id.get())
                .is_ok_and(|syncobj| !queue.has_unfinished_job(syncobj.seqno));
            if !finished {
                inner.set_queue_fatal(cs_id);
            }
        }
    }

    pub(crate) fn status(&self) -> GroupStatus {
        let inner = self.inner.lock();
        GroupStatus {
            can_run: !self.vm.is_unusable() && inner.can_run(),
            is_idle: inner.is_idle(),
            csg_id: inner.csg_id,
        }
    }

    /// Schedules terminal cleanup for the group.
    ///
    /// Called by the tick lifecycle for groups whose `can_run()` is
    /// false at eviction time. Enqueues `term_work` on the device's
    /// `term_wq`. The workqueue holds the `Arc<Group>` for the duration
    /// of the worker's run, so the suspend buffers and syncobj pages
    /// stay live until cancellation has completed.
    ///
    /// Idempotent: a group can be reached by more than one teardown
    /// path (e.g. a destroy-of-unbound that calls `schedule_term`
    /// directly, followed by a later tick that picks the same group
    /// up after `can_run()` returns false). Repeat calls are dropped
    /// via the `term_scheduled` latch in `GroupInner`.
    pub(crate) fn schedule_term(self: &Arc<Self>) {
        let already_scheduled = self.with_locked_inner(|inner| {
            let was = inner.term_scheduled;
            inner.term_scheduled = true;
            was
        });
        if already_scheduled {
            return;
        }
        // The latch makes this the only enqueue of `term_work`, so it
        // cannot find the item pending. `self` keeps the group alive, so
        // dropping the clone returned in the error is not the group's
        // last drop.
        if self
            .tdev
            .term_wq
            .enqueue::<Arc<Self>, 1>(self.clone())
            .is_err()
        {
            pr_err!("Failed to enqueue group term_work\n");
        }
    }

    /// Detaches the group from the scheduler lists and schedules its
    /// terminal cleanup. The caller must have made `can_run()` false.
    pub(crate) fn detach_and_terminate(self: &Arc<Self>) {
        let csg_id = self.tdev.with_locked_scheduler(|sched| {
            sched.detach_group(self);
            Ok(self.with_locked_inner(|inner| inner.csg_id))
        });

        if matches!(csg_id, Ok(Some(_))) {
            // The group is bound. The tick observes `can_run() == false`,
            // stages terminate, evicts, and routes the group through
            // `schedule_term`.
            TyrDrmDeviceData::schedule_tick(&self.tdev);
        } else {
            self.schedule_term();
        }
    }

    /// Leaks `group` after a failed enqueue of `release_work`.
    ///
    /// The failure is not expected. A drop here may release the last
    /// device reference and destroy `term_wq` from its own worker. The
    /// queues stay unparked, so their remaining jobs still fail at submit.
    fn leak_on_release_enqueue_failure(group: Arc<Self>) {
        pr_err!("Failed to enqueue group release_work, leaking the group\n");
        core::mem::forget(group);
    }

    /// Schedules the group's tiler OOM worker. Safe from any context.
    ///
    /// The queued work holds an `Arc<Group>` reference until the worker
    /// runs.
    pub(crate) fn schedule_tiler_oom(self: &Arc<Self>) {
        let _ = self
            .tdev
            .heap_alloc_wq
            .enqueue::<Arc<Self>, 2>(self.clone());
    }

    /// Schedules the group's sync wait worker.
    ///
    /// The queued work holds an `Arc<Group>` reference until the worker
    /// runs.
    pub(super) fn schedule_syncwait(self: &Arc<Self>) {
        let _ = self
            .tdev
            .heap_alloc_wq
            .enqueue::<Arc<Self>, 4>(self.clone());
    }

    /// Parks every queue in the group.
    ///
    /// Must not be called with the scheduler mutex held. Submit takes
    /// the per-queue pipeline lock before that mutex.
    pub(crate) fn park_queues(&self) {
        for queue in self.queues.iter() {
            queue.park();
        }
    }

    /// Releases the park taken by `park_queues`. Same locking rule.
    pub(crate) fn unpark_queues(&self) {
        for queue in self.queues.iter() {
            queue.unpark();
        }
    }

    /// Signals the finished jobs of every queue in the group and cancels the
    /// rest.
    ///
    /// Writes the per-queue terminator syncobj with `status = !0` and
    /// the highest seqno so GPU-side consumers observe the queue as
    /// done.
    pub(crate) fn cancel_queues(self: &Arc<Self>) {
        let (fatal_queues, timedout) =
            self.with_locked_inner(|inner| (inner.fatal_queues(), inner.timedout));

        for (queue_idx, queue) in self.indexed_queues() {
            let err = if fatal_queues & queue_idx.bit() != 0 {
                EINVAL
            } else if timedout {
                ETIMEDOUT
            } else {
                ECANCELED
            };

            // Read the syncobj before the write below publishes the final seqno.
            match self.read_syncobj(queue_idx.get()) {
                Ok(syncobj) => queue.complete_submit_fences(self, syncobj.seqno, syncobj.status),
                Err(e) => pr_err!("queue completion drain failed: {}\n", e.to_errno()),
            }
            queue.cancel(err);

            let seqno = queue.next_seqno();
            let _ = self.write_syncobj(
                queue_idx.get(),
                syncs::SyncObj64b {
                    seqno,
                    status: !0,
                    pad: 0,
                },
            );
        }

        TyrDrmDeviceData::schedule_sync_upd(&self.tdev);
    }

    /// Drains every queue. Same context rule as `Queue::drain`.
    fn drain_queues(&self) {
        // A submit holding the lock commits before the drain gets it. The group
        // can no longer run, so a later submit fails its `can_run()` recheck.
        drop(self.submit_lock.lock());
        for queue in self.queues.iter() {
            queue.drain();
        }
    }

    pub(crate) fn queue_count(&self) -> usize {
        self.queues.len()
    }

    /// Returns the mask of the group's queue indices.
    pub(crate) fn queue_mask(&self) -> u32 {
        self.indexed_queues()
            .fold(0, |mask, (queue_idx, _)| mask | queue_idx.bit())
    }

    /// Returns each queue with its index.
    ///
    /// `Group::create` caps the queue count at `MAX_CS_PER_GROUP`, so every
    /// queue gets an index.
    pub(crate) fn indexed_queues(&self) -> impl Iterator<Item = (QueueIdx, &Queue)> {
        QueueIdx::all().zip(self.queues.iter())
    }

    /// Stops the off-slot credit of every queue and rechecks its pipeline,
    /// so the jobs time out while a failed resume keeps the device down.
    pub(super) fn stop_suspend_credit(&self) {
        for queue in self.queues.iter() {
            queue.stop_suspend_credit();
            queue.wake();
        }
    }

    /// Undoes `Self::stop_suspend_credit` once the device resumes.
    pub(super) fn restart_suspend_credit(&self) {
        for queue in self.queues.iter() {
            queue.restart_suspend_credit();
        }
    }

    pub(crate) fn task_pid(&self) -> Pid {
        self.task_info.pid
    }

    pub(crate) fn task_comm(&self) -> &TaskComm {
        &self.task_info.comm
    }

    /// Pool handle assigned when the group's pool index is reserved.
    /// Returns `0` before that.
    pub(crate) fn handle(&self) -> u64 {
        self.handle.load(Ordering::Relaxed)
    }

    /// Reuse-proof per-instance identity assigned at creation. Fixed for
    /// the group's lifetime and never reused.
    pub(crate) fn uid(&self) -> u64 {
        self.uid
    }

    fn set_handle(&self, handle: u64) {
        self.handle.store(handle, Ordering::Relaxed);
    }

    /// Evaluates whether the queue at `queue_idx`'s captured sync-wait
    /// is satisfied.
    ///
    /// Reads the queue's `SyncWait` snapshot, looks up the awaited
    /// sync object via the group's `_syncobjs` pool when the address
    /// lies inside it or via a `Vm::get_bo_for_va` walk plus
    /// `gem::MappedUserBo` vmap otherwise, and applies the captured
    /// comparison.
    ///
    /// On error the caller unblocks the queue so the group does not stall.
    /// The firmware still evaluates the wait itself.
    ///
    /// Unless `may_wait`, returns `None` if the evaluation needs a lock that a
    /// client can hold for long.
    ///
    /// First-time foreign-BO resolutions are memoized on the
    /// `SyncWait` snapshot via `QueueData::cache_syncwait_bo` so
    /// subsequent re-evaluations skip the gpuvm walk. The cache is
    /// keyed by its own `(gpu_va, sync64)` and the snapshot's live
    /// fields can move on without the cache being touched; this
    /// helper falls through to a rebuild when the keys no longer
    /// match.
    ///
    /// Must not be called from a dma-fence signalling section:
    /// the foreign-BO path takes `dma_resv_lock` and `GFP_KERNEL`-vmaps.
    pub(crate) fn eval_syncwait(
        &self,
        dev: &Device<Bound>,
        queue_idx: usize,
        may_wait: bool,
    ) -> Result<Option<bool>> {
        let queue = self.queues.get(queue_idx).ok_or(EINVAL)?;
        let syncwait = queue.syncwait_snapshot();

        // The firmware preserves CS_STATUS_WAIT_SYNC_POINTER across
        // CS state transitions, so the snapshot captured by an
        // earlier sync_csg_slot_queues_state pass can outlive the
        // wait itself. Re-read the firmware's current
        // CS_STATUS_BLOCKED_REASON to confirm the wait is still live
        // before resolving the awaited address.
        let csg_id = self.with_locked_inner(|inner| inner.csg_id);
        if let Some(csg_id) = csg_id {
            let still_waiting =
                self.tdev
                    .fw
                    .with_csg_mut(csg_id, |csg| match csg.cs_mut(queue_idx) {
                        Some(cs) => {
                            Ok(cs.read_status_blocked_reason()? == fw::CsBlockedReason::SyncWait)
                        }
                        None => Ok(true),
                    });
            if matches!(still_waiting, Ok(false)) {
                return Ok(Some(true));
            }
        }

        // A reserved condition leaves the queue blocked until the job times out.
        let Some(condition) = syncwait.condition else {
            return Ok(Some(false));
        };

        let syncobjs_va = self._syncobjs.kernel_va().ok_or(EINVAL)?;

        // Resolve the awaited sync object's CPU mapping.
        let value = if syncwait.gpu_va >= syncobjs_va.start && syncwait.gpu_va < syncobjs_va.end {
            let offset = (syncwait.gpu_va - syncobjs_va.start) as usize;
            if syncwait.sync64 {
                syncs::SyncObj64b::read_seqno(&self._syncobjs, offset)?
            } else {
                u64::from(syncs::SyncObj32b::read_seqno(&self._syncobjs, offset)?)
            }
        } else if let Some(cached) = syncwait
            .cached
            .as_ref()
            .filter(|c| c.gpu_va == syncwait.gpu_va && c.sync64 == syncwait.sync64)
        {
            if !may_wait && syncs::needs_sync(&cached.bo) {
                return Ok(None);
            }
            syncs::sync_seqno_for_cpu(dev, &cached.bo, cached.offset, syncwait.sync64)?;
            if syncwait.sync64 {
                syncs::SyncObj64b::read_seqno(&cached.bo, cached.offset)?
            } else {
                u64::from(syncs::SyncObj32b::read_seqno(&cached.bo, cached.offset)?)
            }
        } else if !may_wait {
            return Ok(None);
        } else {
            let (bo, bo_offset) = self.vm.get_bo_for_va(syncwait.gpu_va).ok_or(EINVAL)?;
            let mapped_bo = gem::MappedUserBo::new(&bo)?;
            let bo_offset = bo_offset as usize;

            // Memoize the resolved BO so subsequent re-evaluations
            // of the same wait take the cached-BO path.
            // `cache_syncwait_bo` re-checks that the snapshot still
            // names the same `(gpu_va, sync64)` before installing
            // the cache; if it returns false, `set_syncwait` ran
            // concurrently and changed either the address or the
            // sync-object width, so abandon this evaluation and let
            // the next cycle handle the new wait rather than reading
            // from a stale BO or with the wrong type.
            if !queue.cache_syncwait_bo(
                syncwait.gpu_va,
                syncwait.sync64,
                mapped_bo.clone(),
                bo_offset,
            ) {
                return Ok(Some(false));
            }

            syncs::sync_seqno_for_cpu(dev, &mapped_bo, bo_offset, syncwait.sync64)?;
            if syncwait.sync64 {
                syncs::SyncObj64b::read_seqno(&mapped_bo, bo_offset)?
            } else {
                u64::from(syncs::SyncObj32b::read_seqno(&mapped_bo, bo_offset)?)
            }
        };

        let satisfied = match condition {
            CsWaitCondition::Le => value <= syncwait.ref_val,
            CsWaitCondition::Gt => value > syncwait.ref_val,
            CsWaitCondition::Ge => value >= syncwait.ref_val,
        };
        if satisfied {
            // Drop the cached BO resolution so the next wait does a
            // fresh gpuvm walk.
            drop(queue.take_syncwait_bo());
        }
        Ok(Some(satisfied))
    }

    fn syncobj_offset(&self, queue_index: usize) -> Result<usize> {
        if queue_index >= self.queues.len() {
            return Err(EINVAL);
        }

        Ok(queue_index * core::mem::size_of::<syncs::SyncObj64b>())
    }

    /// GPU virtual address of the per-queue syncobj for `queue_index`.
    ///
    /// Errors with `EINVAL` if `queue_index` is out of range or the
    /// syncobjs BO has no kernel-side VA bound.
    pub(super) fn syncobj_va(&self, queue_index: usize) -> Result<u64> {
        let offset = self.syncobj_offset(queue_index)?;
        let syncobjs_va = self._syncobjs.kernel_va().ok_or(EINVAL)?;
        Ok(syncobjs_va.start + offset as u64)
    }

    pub(super) fn read_syncobj(&self, queue_index: usize) -> Result<syncs::SyncObj64b> {
        syncs::SyncObj64b::read(&self._syncobjs, self.syncobj_offset(queue_index)?)
    }

    pub(super) fn write_syncobj(&self, queue_index: usize, value: syncs::SyncObj64b) -> Result {
        syncs::SyncObj64b::write(&self._syncobjs, self.syncobj_offset(queue_index)?, value)
    }

    /// Adds GPU usage deltas to the group's fdinfo accumulator.
    ///
    /// Spinlock-only and allocation-free, so it is safe to call from the
    /// dma-fence signalling section of the job completion path.
    pub(in crate::sched) fn accumulate_fdinfo(&self, cycles: u64, time: u64) {
        let mut fdinfo = self.fdinfo.lock();
        fdinfo.cycles = fdinfo.cycles.wrapping_add(cycles);
        fdinfo.time = fdinfo.time.wrapping_add(time);
    }

    /// Drains the group's fdinfo accumulator into `stats`, resetting it.
    fn drain_fdinfo(&self, stats: &mut Stats) {
        let mut fdinfo = self.fdinfo.lock();
        stats.cycles = stats.cycles.wrapping_add(fdinfo.cycles);
        stats.time = stats.time.wrapping_add(fdinfo.time);
        fdinfo.cycles = 0;
        fdinfo.time = 0;
    }

    /// Records whether the group currently occupies a CSG slot.
    pub(super) fn set_active(&self, active: bool) {
        self.active.store(active, Relaxed);
    }

    /// Non-blocking variant of `Vm::heap_pool` for use from dma-fence
    /// signalling sections.
    pub(super) fn try_get_heap_pool(&self) -> Option<Arc<heap::Pool>> {
        self.vm.try_heap_pool()
    }

    pub(super) fn submit(
        self: &Arc<Self>,
        dev: &Device<Bound>,
        queue_submits: KVVec<QueueSubmit>,
        file: &TyrDrmFile,
    ) -> Result {
        let cant_run = self.with_locked_inner(|inner| {
            if inner.can_run() {
                None
            } else {
                Some((inner.state, inner.fatal, inner.csg_id))
            }
        });
        if let Some((state, has_fatal, csg_id)) = cant_run {
            kernel::pr_warn!(
                "group_submit: can_run() == false on group {}: state={:?} fatal={} csg_id={:?}\n",
                self.handle(),
                state,
                has_fatal,
                csg_id,
            );
            return Err(EINVAL);
        }

        let jobs = Job::from_queue_submits(queue_submits)?;
        let job_count = jobs.len();
        let mut ctx =
            deps::Context::new(file, SubmitOps::new(self.clone(), self.tdev.profile_mask()));

        let mut batch_queues = 0;
        for (job, syncs) in jobs.into_iter() {
            batch_queues |= QueueIdx::new(job.queue_index()).ok_or(EINVAL)?.bit();
            ctx.add_job(job, Arc::new(syncs, GFP_KERNEL)?)?;
        }

        ctx.collect_signal_ops()?;

        let _submit_lock = self.submit_lock.lock();

        if !self.can_run() {
            return Err(EINVAL);
        }

        for idx in 0..job_count {
            ctx.prepare(idx)?;
        }

        self.vm
            .with_prepared_vm(dev, batch_queues.count_ones(), |vm_exec| {
                let res = (0..job_count).try_for_each(|idx| ctx.commit(idx).map(|_| ()));

                let queues = self
                    .indexed_queues()
                    .filter(|(idx, _)| batch_queues & idx.bit() != 0);
                for fence in queues.filter_map(|(_, queue)| queue.last_job_fence()) {
                    vm_exec.resv_add_fence(&fence, DmaResvUsage::Bookkeep, DmaResvUsage::Bookkeep);
                }

                res
            })?;

        ctx.push_fences();

        Ok(())
    }
}

/// A submit job that has claimed its slot on a queue.
struct PreparedSubmit {
    queue_index: usize,
    queue_job: PreparedQueueJob,
    has_stream: bool,
    /// Queue seqno the job completes at, carried so the per-dep tracepoints
    /// can name the job. Downstream-only debug aid.
    job_counter: u64,
}

/// Runs the jobs of a group submit through `deps::Context`.
struct SubmitOps {
    group: Arc<Group>,
    /// Device profile mask snapshotted at submit time and baked into
    /// every wrapped stream this batch prepares.
    profile_mask: u32,
    /// Stream jobs prepared so far on each queue, so `prepare` can name a
    /// job by the seqno it completes at. Downstream-only debug aid.
    prepared_streams: [Cell<u64>; MAX_CS_PER_GROUP],
}

impl SubmitOps {
    fn new(group: Arc<Group>, profile_mask: u32) -> Self {
        Self {
            group,
            profile_mask,
            prepared_streams: Default::default(),
        }
    }
}

impl deps::BatchOps for SubmitOps {
    type Job = Job;
    type Prepared = PreparedSubmit;

    /// Allocates the wrapped command stream and hands the job to its queue.
    fn prepare(
        &self,
        job: Job,
        deps: &[ARef<PublicDmaFence>],
        extra_dep_capacity: usize,
    ) -> Result<PreparedSubmit> {
        let queue_index = QueueIdx::new(job.queue_index()).ok_or(EINVAL)?;
        let queue = self.group.queues.get(queue_index.get()).ok_or(EINVAL)?;
        let has_stream = job.has_stream();
        let prepared_streams = self.prepared_streams.get(queue_index.get()).ok_or(EINVAL)?;
        if has_stream {
            prepared_streams.set(prepared_streams.get() + 1);
        }
        let job_counter = queue.next_seqno() + prepared_streams.get();

        trace::job_status(
            job_counter,
            self.group.handle(),
            queue_index.get() as u32,
            c_str!("prepared"),
        );

        // The wrapped stream samples into slot 0, and the exec stage points its
        // ring copy at the job's slot. A stream-less job emits no GPU work and
        // no samples, so it carries no slot.
        let (wrapped, profiling_relocs, profiling_mask) = if has_stream {
            let sync_va = self.group.syncobj_va(queue_index.get())?;
            let profiling_va = if self.profile_mask != 0 {
                queue.profiling_slot_va(0)?
            } else {
                0
            };
            let (wrapped, relocs) = job.build_wrapped_stream(
                &self.group,
                sync_va,
                profiling_va,
                self.profile_mask,
                job_counter,
            )?;
            (wrapped, relocs, self.profile_mask)
        } else {
            (KVec::new(), KVec::new(), 0)
        };

        let prepared = queue.prepare_job(
            QueueJob::new(
                wrapped,
                self.group.clone(),
                queue_index,
                profiling_mask,
                profiling_relocs,
            ),
            deps,
            extra_dep_capacity,
        )?;

        Ok(PreparedSubmit {
            queue_index: queue_index.get(),
            queue_job: prepared,
            has_stream,
            job_counter,
        })
    }

    fn add_dep(&self, prepared: &mut PreparedSubmit, fence: ARef<PublicDmaFence>) -> Result {
        prepared.queue_job.add_dep(fence)
    }

    fn commit(&self, prepared: PreparedSubmit) -> Result<ARef<PublicDmaFence>> {
        let PreparedSubmit {
            queue_index,
            queue_job,
            has_stream,
            job_counter: _,
        } = prepared;

        let queue = self.group.queues.get(queue_index).ok_or(EINVAL)?;
        let job = queue_job.job().ok_or(EINVAL)?;

        let done_seqno = if has_stream {
            queue.claim_seqno()
        } else {
            queue.next_seqno()
        };
        job.set_done_seqno(done_seqno);

        Ok(queue.commit_job(queue_job))
    }

    fn trace_dep(&self, _job_idx: usize, prepared: &PreparedSubmit, dep: &deps::ResolvedDep<'_>) {
        // SAFETY: `dep.fence.raw()` is a valid `struct dma_fence` pointer
        // for the lifetime of the borrow.
        let (dep_ctx, dep_seqno) =
            unsafe { ((*dep.fence.raw()).context, (*dep.fence.raw()).seqno) };
        let group_id = self.group.handle();
        let queue_index = prepared.queue_index as u32;

        match dep.source {
            trace::JobDepSource::External => trace::syncobj_wait(
                group_id,
                queue_index,
                prepared.job_counter,
                dep.key.handle,
                dep.key.point,
                dep_ctx,
                dep_seqno,
                dep.fence.is_signaled(),
            ),
            trace::JobDepSource::IntraBatch => trace::intra_batch_dep_resolved(
                group_id,
                queue_index,
                prepared.job_counter,
                dep.key.handle,
                dep.key.point,
                dep_ctx,
                dep_seqno,
                dep.fence.is_signaled(),
            ),
        }

        trace::job_dep_added(
            group_id,
            queue_index,
            prepared.job_counter,
            dep.source,
            dep.key.handle,
            dep.key.point,
            dep_ctx,
            dep_seqno,
        );
    }
}

#[pinned_drop]
impl PinnedDrop for Group {
    fn drop(self: Pin<&mut Self>) {
        let this = self.project();
        if let Some(handoff) = this.queues_handoff.take() {
            handoff.spawn(core::mem::take(this.queues), drop);
        }
    }
}

impl_has_dma_fence_work! {
    impl HasDmaFenceWork<Group, 1> for Group {
        self.term_work
    }
}

impl_has_work! {
    impl HasWork<Group, 2> for Group {
        self.tiler_oom_work
    }
    impl HasWork<Group, 3> for Group {
        self.release_work
    }
    impl HasWork<Group, 4> for Group {
        self.syncwait_work
    }
}

impl DmaFenceWorkItem<1> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("term_work"));
        this.cancel_queues();

        // The `term_scheduled` latch makes this the only enqueue of
        // `release_work`, so it cannot find the item pending.
        if let Err(group) = cleanup::enqueue::<Arc<Self>, 3>(this) {
            Self::leak_on_release_enqueue_failure(group);
        }
    }
}

impl WorkItem<3> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        this.drain_queues();
        drop(this);
    }
}

impl WorkItem<4> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("syncwait_work"));
        // SAFETY: Only the sync-update worker enqueues this work. Unbind stops
        // that worker and then flushes `heap_alloc_wq` before the device
        // unbinds. A failed probe has no groups.
        let dev = unsafe { this.tdev.as_ref().as_ref().as_bound() };
        TyrDrmDeviceData::evaluate_syncwaits(&this.tdev, dev, Some(&this));
    }
}

/// Maximum number of live groups per file.
const MAX_GROUPS_PER_POOL: u32 = 128;

pub(crate) struct Pool(pool::Pool<Group>);

impl Pool {
    pub(crate) fn create() -> Result<Self> {
        Ok(Self(pool::Pool::create(MAX_GROUPS_PER_POOL)?))
    }

    pub(crate) fn create_group(
        &self,
        ddev: &TyrDrmDevice,
        groupcreate: &mut uapi::drm_panthor_group_create,
        file: &TyrDrmFile,
    ) -> Result {
        if groupcreate.queues.count == 0 || groupcreate.queues.count as usize > MAX_CS_PER_GROUP {
            return Err(EINVAL);
        }

        if groupcreate.queues.count > ddev.csif_info.lock().cs_slot_count {
            return Err(EINVAL);
        }

        static_assert!(
            size_of::<uapi::drm_panthor_queue_create>()
                == offset_of!(uapi::drm_panthor_queue_create, ringbuf_size) + size_of::<u32>()
        );
        let min_size = offset_of!(uapi::drm_panthor_queue_create, ringbuf_size) + size_of::<u32>();
        let stride = groupcreate.queues.stride as usize;
        if stride < min_size {
            return Err(EINVAL);
        }

        let mut reader = UserSlice::new(
            UserPtr::from_addr(groupcreate.queues.array as usize),
            stride
                .checked_mul(groupcreate.queues.count as usize)
                .ok_or(EINVAL)?,
        )
        .reader();

        let mut queue_args = KVec::new();

        for _ in 0..groupcreate.queues.count {
            let queue: QueueCreate = reader.read()?;
            read_padding_zero(&mut reader, stride - min_size)?;
            queue.validate()?;
            queue_args.push(queue, GFP_KERNEL)?;
        }

        let group = Group::create(ddev, file, groupcreate, queue_args)?;
        let reservation = self.0.reserve()?;

        // Publish the pool handle on the group and its queues before
        // any code path that can emit a tracepoint. `add_group` below
        // takes the scheduler lock and fires `trace::group_list`; the
        // per-queue trace wrappers in `QueueData` read `group_id`
        // unsynchronized.
        let handle = reservation.index();
        group.set_handle(handle as u64);
        for queue in group.queues.iter() {
            queue.set_group_id(handle as u64, group.uid());
        }

        if let Err(e) = ddev.with_locked_scheduler(|sched| {
            if ddev.is_unusable() {
                return Err(ENODEV);
            }

            sched.add_group(group.clone())
        }) {
            reservation.release();
            return Err(e);
        }

        groupcreate.group_handle = reservation.store(group)? as u32;
        Ok(())
    }

    pub(crate) fn group(&self, index: usize) -> Option<Arc<Group>> {
        self.0.get(index)
    }

    /// Drains every group's profiling samples into `stats`.
    pub(crate) fn gather_stats(&self, stats: &mut Stats) {
        let _ = self.0.for_each(|_, group| {
            group.drain_fdinfo(stats);
            Ok(())
        });
    }

    /// Sums each group's kernel BOs into `stats`, counting the groups on
    /// a CSG slot as active.
    pub(crate) fn gather_mem_info(&self, stats: &mut MemoryStats) {
        let _ = self.0.for_each(|_, group| {
            stats.resident += group.kbo_sizes as u64;
            if group.active.load(Relaxed) {
                stats.active += group.kbo_sizes as u64;
            }
            Ok(())
        });
    }

    pub(crate) fn submit_group(
        &self,
        dev: &Device<Bound>,
        groupsubmit: &uapi::drm_panthor_group_submit,
        file: &TyrDrmFile,
    ) -> Result {
        if groupsubmit.pad != 0 {
            return Err(EINVAL);
        }

        if groupsubmit.queue_submits.count == 0 {
            return Ok(());
        }

        let group = self
            .group(groupsubmit.group_handle as usize)
            .ok_or(EINVAL)?;

        let mut queue_submits = KVVec::new();

        super::job::append_queue_submits(
            &mut queue_submits,
            groupsubmit.queue_submits.array,
            groupsubmit.queue_submits.count,
            groupsubmit.queue_submits.stride,
            group.queue_count(),
        )?;

        group.submit(dev, queue_submits, file)
    }

    pub(crate) fn get_group_state(
        &self,
        groupgetstate: &mut uapi::drm_panthor_group_get_state,
    ) -> Result {
        if groupgetstate.pad != 0 {
            return Err(EINVAL);
        }

        let group = self
            .group(groupgetstate.group_handle as usize)
            .ok_or(EINVAL)?;

        let (timedout, innocent, fatal_queues) =
            group.with_locked_inner(|inner| (inner.timedout, inner.innocent, inner.fatal_queues()));

        *groupgetstate = Default::default();

        if timedout {
            groupgetstate.state |=
                uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_TIMEDOUT;
        }

        if fatal_queues != 0 {
            groupgetstate.state |=
                uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_FATAL_FAULT;
            groupgetstate.fatal_queues = fatal_queues;
        }

        if innocent && fatal_queues == 0 {
            groupgetstate.state |=
                uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_INNOCENT;
        }

        trace::group_state_query(
            group.vm.handle(),
            group.handle(),
            groupgetstate.state,
            groupgetstate.fatal_queues,
        );

        Ok(())
    }

    fn destroy_group_index(&self, index: usize) -> Result {
        let group = self.0.remove(index)?;

        group.with_locked_inner(|inner| {
            inner.fatal = true;
        });

        group.detach_and_terminate();

        Ok(())
    }

    pub(crate) fn destroy_group(&self, groupdestroy: &uapi::drm_panthor_group_destroy) -> Result {
        if groupdestroy.pad != 0 {
            return Err(EINVAL);
        }

        self.destroy_group_index(groupdestroy.group_handle as usize)
    }

    pub(crate) fn destroy_all(&self) -> Result {
        self.0.for_each(|index, _| {
            let _ = self.destroy_group_index(index);

            Ok(())
        })
    }
}
