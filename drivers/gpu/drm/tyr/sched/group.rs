// SPDX-License-Identifier: GPL-2.0 or MIT

use core::{
    cell::Cell,
    num::NonZero, //
};

use kernel::{
    c_str,
    capability::{
        capable,
        Capability, //
    },
    device::{
        Bound,
        Device, //
    },
    dma_buf::{
        fence_work::{
            impl_has_dma_fence_delayed_work,
            impl_has_dma_fence_work,
            new_dma_fence_delayed_work,
            new_dma_fence_work,
            DmaFenceDelayedWork,
            DmaFenceDelayedWorkItem,
            DmaFenceWork,
            DmaFenceWorkItem,
            DmaFenceWorkqueue, //
        },
        DmaResvUsage,
        Fence,
        FenceStatus, //
    },
    drm::gem::BaseObject,
    io::IoBase,
    list::{
        impl_list_arc_safe,
        impl_list_item,
        AtomicTracker,
        ListLinks,
        TryNewListArc, //
    },
    new_mutex,
    new_spinlock,
    num::casts::FromSafeCast,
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
    time::{
        msecs_to_jiffies,
        Delta, //
    },
    uapi,
    workqueue::{
        impl_has_work,
        new_work,
        Work,
        WorkItem, //
    }, //
};

use crate::{
    cleanup,
    driver::{
        TyrDrmDevice,
        TyrDrmDeviceData,
        TyrDrmRegistrationData, //
    },
    file::{
        MemoryStats,
        Stats,
        TyrDrmFile,
        UserObjArray, //
    },
    fw::{
        global::csg::Priority,
        CsBlockedReason,
        CsWaitCondition,
        Firmware, //
    },
    gem,
    gpu::CsifInfo,
    heap,
    mask::MaskIdx,
    pool,
    sched::CsgSlotManager,
    slot::Seat,
    trace,
    vm::{
        Vm,
        VmFlag,
        VmMapFlags, //
    }, //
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
        QueueJob,
        JOB_TIMEOUT_MS, //
    },
    syncs, //
};

/// Per-group work-slot identifiers used as the `WORK_ID` const generic
/// on this group's work-item fields and their `HasWork` /
/// `HasDmaFenceWork` impls.
pub(crate) mod work_id {
    /// Terminal cancellation worker.
    pub(crate) const TERM: u64 = 1;
    /// Final release worker on the cleanup workqueue.
    pub(crate) const RELEASE: u64 = 2;
    /// Tiler heap out-of-memory growth worker.
    pub(crate) const TILER_OOM: u64 = 3;
    /// Job timeout worker.
    pub(crate) const TIMEOUT: u64 = 4;
}

/// Upper bound on queues per group, set by the width of the per-queue
/// bitmasks (`blocked_queues`, `idle_queues`, and `GroupDeath::FatalFault`).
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
static GROUP_UID: Atomic<u64> = Atomic::new(0);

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

/// Terminal fault or eviction reason recorded on a `Group`.
///
/// The `INNOCENT` and `FATAL_FAULT` UAPI flags are mutually exclusive, and
/// `FATAL_FAULT` always carries at least one queue bit.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum GroupDeath {
    /// Permanently unrunnable without a timeout or per-queue fault, such as
    /// after user destroy, firmware error, or device teardown.
    Fatal,
    /// Timed out or evicted on a failed halt or suspend, with no per-queue
    /// fatal fault recorded.
    TimedOut { innocent: bool },
    /// At least one queue suffered a fatal fault, optionally accompanied by a
    /// timeout.
    FatalFault {
        queues: NonZero<u32>,
        timedout: bool,
    },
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
/// Protected by the `inner` mutex on `Group`. Access via
/// `Group::with_locked_inner`.
pub(crate) struct GroupInner {
    pub(crate) state: State,
    pub(crate) list_state: GroupListState,
    /// Coarse bound-vs-unbound marker. Holds the slot id when the
    /// group is bound, otherwise `None`. `Group::csg_seat` is the
    /// authoritative slot binding and is only readable under the
    /// slot-manager mutex. This mirror is maintained alongside it and
    /// read under the group inner mutex so the submit path can tell
    /// bound from unbound without acquiring the slot-manager mutex.
    pub(crate) csg_id: Option<usize>,
    blocked_queues: u32,
    idle_queues: u32,
    /// Terminal reason once the group is permanently unrunnable.
    death: Option<GroupDeath>,
    // Cached from Group::queues.len(). GroupInner has no borrow of Group.
    queue_count: usize,
    /// Set once `Group::schedule_term` has enqueued `term_work`. Latches
    /// for the rest of the group's life, so a second teardown path finds
    /// the enqueue done.
    term_scheduled: bool,
}

impl GroupInner {
    /// Returns false if the group is terminated, in an unknown state, or has
    /// a terminal condition recorded.
    pub(crate) fn can_run(&self) -> bool {
        self.death.is_none() && !matches!(self.state, State::Terminated | State::Unknown)
    }

    /// Returns true once a terminal condition has been recorded.
    pub(crate) fn is_dead(&self) -> bool {
        self.death.is_some()
    }

    /// Returns true if a timeout has been recorded on the group.
    fn is_timedout(&self) -> bool {
        matches!(
            self.death,
            Some(GroupDeath::TimedOut { .. } | GroupDeath::FatalFault { timedout: true, .. })
        )
    }

    /// Marks the group permanently unrunnable without overwriting a more
    /// specific terminal reason.
    pub(crate) fn mark_fatal(&mut self) {
        self.death.get_or_insert(GroupDeath::Fatal);
    }

    /// Records that a timeout forced the group off the GPU.
    pub(crate) fn mark_timedout(&mut self) {
        self.death = Some(match self.death {
            None | Some(GroupDeath::Fatal) => GroupDeath::TimedOut { innocent: false },
            Some(GroupDeath::TimedOut { innocent }) => GroupDeath::TimedOut { innocent },
            Some(GroupDeath::FatalFault { queues, .. }) => GroupDeath::FatalFault {
                queues,
                timedout: true,
            },
        });
    }

    /// Records a timeout eviction, marking the group innocent if it could still run.
    pub(crate) fn mark_evicted_by_timeout(&mut self) {
        if self.can_run() {
            self.death = Some(GroupDeath::TimedOut { innocent: true });
        } else {
            self.mark_timedout();
        }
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
        matches!(self.death, Some(GroupDeath::FatalFault { .. }))
    }

    fn fatal_queues(&self) -> u32 {
        match self.death {
            Some(GroupDeath::FatalFault { queues, .. }) => queues.get(),
            _ => 0,
        }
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
        let Some(bit) = NonZero::new(queue_idx.bit()) else {
            self.mark_fatal();
            return;
        };
        self.death = Some(match self.death {
            None | Some(GroupDeath::Fatal) => GroupDeath::FatalFault {
                queues: bit,
                timedout: false,
            },
            Some(GroupDeath::TimedOut { .. }) => GroupDeath::FatalFault {
                queues: bit,
                timedout: true,
            },
            Some(GroupDeath::FatalFault { queues, timedout }) => GroupDeath::FatalFault {
                queues: queues | bit,
                timedout,
            },
        });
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
    /// that a queue's fences reach the VM reservation in sequence number
    /// order and each replaces the one before it, and so that
    /// `Group::drain_queues` waits out a submit in progress and finds its
    /// last job.
    ///
    /// Lock order `submit_lock > {inner, drm_exec, job queue}`, with nothing
    /// else held when it is taken. The window allocates and holds the VM
    /// reservation lock, so the lock is off limits to dma-fence
    /// signalling sections and must not cover a userspace copy.
    #[pin]
    submit_lock: Mutex<()>,
    /// Pending TILER_OOM events, one bit per command stream.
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
    pub(crate) bound_tick_counter: Atomic<u32>,
    /// Pool handle used as the stable group identifier in tracepoints.
    /// Zero until the group's pool index is reserved.
    handle: Atomic<u64>,
    /// Reuse-proof per-instance identity, assigned from [`GROUP_UID`] at
    /// creation. Unlike `handle`, it is never reused, so group-keyed
    /// tracepoints can tell two instances apart across handle reuse.
    uid: u64,
    /// Tyr DRM device that owns this group.
    ///
    /// # Invariants
    ///
    /// The device reaches groups through the scheduler lists and the
    /// `CsgSlotManager`, and every group holds an `ARef` back, so the
    /// refcounts form a cycle. Three paths break it without waiting on
    /// the device:
    ///
    /// * File close empties the per-file `group::Pool`.
    /// * `Group::schedule_term` takes a reference for `term_work`,
    ///   which hands it to `release_work` for the drop on the cleanup
    ///   workqueue.
    /// * Unbind flushes `heap_alloc_wq` after quiescing its producers,
    ///   so no `tiler_oom_work` outlives it.
    pub(crate) tdev: ARef<TyrDrmDevice>,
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
    /// The container is immutable for the lifetime of the group. The
    /// per-queue state inside each `Queue` uses interior mutability so
    /// callers do not need the group's `inner` lock to operate on it.
    pub(crate) queues: KVec<Queue>,
    /// Passes `queues` to the cleanup workqueue when the group drops.
    /// `Some` for the group's whole lifetime, taken by `Drop`.
    queues_handoff: Option<cleanup::Handoff<KVec<Queue>>>,
    /// Worker that drives `Group::cancel_queues` on the device's
    /// `term_wq`.
    ///
    /// Enqueued by `Group::schedule_term` when the tick lifecycle
    /// evicts a group whose `can_run()` is false (fatal error, user
    /// destroy, timeout). The body runs inside the dma-fence
    /// signalling annotation and ends by handing its `Arc<Group>`
    /// to `release_work`.
    #[pin]
    term_work: DmaFenceWork<Group, { work_id::TERM }>,
    /// Worker that drains the queues and drops the reference `term_work`
    /// ran with, on the cleanup workqueue.
    ///
    /// The drain waits on fences, which is not allowed inside the
    /// signalling annotation.
    ///
    /// The item is embedded in the group, so the enqueue allocates nothing.
    #[pin]
    release_work: Work<Group, { work_id::RELEASE }>,
    /// Worker that services this group's pending tiler OOMs on the
    /// device's `heap_alloc_wq`.
    #[pin]
    tiler_oom_work: Work<Group, { work_id::TILER_OOM }>,
    /// Worker that terminates the group of a job that has run for longer
    /// than `JOB_TIMEOUT_MS`, and completes jobs whose sync-update IRQ was
    /// missed.
    ///
    /// Armed by `arm_timeout` on a push, when the group's slot goes Active, on
    /// unpark and after each run. Canceled by `release_work`.
    /// Runs on `wq`.
    #[pin]
    timeout_work: DmaFenceDelayedWork<Group, { work_id::TIMEOUT }>,
    /// The workqueue the group's queues run their jobs on.
    wq: Arc<DmaFenceWorkqueue>,
    #[pin]
    pub(crate) links: ListLinks,
    #[pin]
    pub(crate) tracker: AtomicTracker<0>,
    #[pin]
    pub(crate) wait_links: ListLinks<1>,
    #[pin]
    pub(crate) wait_tracker: AtomicTracker<1>,
    /// Must drop before `syncobjs`, which keeps the last `Vm` reference.
    pub(super) vm: Arc<Vm>,
    /// Software-visible scheduling priority.
    pub(crate) priority: Priority,
    pub(super) compute_core_mask: u64,
    pub(super) fragment_core_mask: u64,
    pub(super) tiler_core_mask: u64,
    pub(super) max_compute_cores: u8,
    pub(super) max_fragment_cores: u8,
    pub(super) max_tiler_cores: u8,
    pub(super) suspend_buf: gem::KernelBo,
    pub(super) protm_suspend_buf: gem::KernelBo,
    syncobjs: Arc<gem::MappedBo>,
    /// Accumulated GPU usage, filled by the job completion path.
    ///
    /// Taken under a queue's pending-submit-fences spinlock on the
    /// completion path, so it must be a spinlock.
    #[pin]
    fdinfo: SpinLock<FdInfo>,
    /// Combined size of the group's kernel BOs, reported as resident
    /// memory in fdinfo and as active memory while the group is on a
    /// slot. Fixed at creation.
    kbo_sizes: usize,
    task_info: TaskInfo,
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
/// Medium and below are always allowed. High and realtime require
/// `CAP_SYS_NICE` or DRM master. Anything beyond realtime is rejected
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
        reg_data: &TyrDrmRegistrationData<'_>,
        file: &TyrDrmFile,
        group_args: &uapi::drm_panthor_group_create,
        queue_args: KVec<QueueCreate>,
    ) -> Result<Arc<Self>> {
        if group_args.pad != 0 {
            return Err(EINVAL);
        }

        priority_permit(file, group_args.priority)?;

        let priority = Priority::try_from(group_args.priority)?;

        if (group_args.compute_core_mask & !reg_data.gpu_info.shader_present) != 0
            || (group_args.fragment_core_mask & !reg_data.gpu_info.shader_present) != 0
            || (group_args.tiler_core_mask & !reg_data.gpu_info.tiler_present) != 0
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

        let _fw_awake = ddev.resume_for_vm_update(reg_data, reg_data.fw.vm_as_data())?;
        let _vm_awake = ddev.resume_for_vm_update(reg_data, &vm.as_data)?;

        let (suspend_buf_size, protm_suspend_buf_size) = reg_data.fw.group_suspend_buf_sizes()?;
        let suspend_buf =
            reg_data
                .fw
                .alloc_suspend_buf(ddev, suspend_buf_size as usize, GFP_KERNEL_ACCOUNT)?;
        let protm_suspend_buf = reg_data.fw.alloc_suspend_buf(
            ddev,
            protm_suspend_buf_size as usize,
            GFP_KERNEL_ACCOUNT,
        )?;

        let num_syncs =
            group_args.queues.count as usize * core::mem::size_of::<syncs::SyncObj64b>();
        let flags = VmMapFlags::from(VmFlag::Noexec) | VmMapFlags::from(VmFlag::Uncached);
        let dev = reg_data.pdev.as_ref();
        let syncobjs = gem::new_kernel_object(
            dev,
            ddev,
            &vm,
            num_syncs,
            flags,
            ddev.coherent,
            GFP_KERNEL_ACCOUNT,
            c"Group sync objects",
        )?;

        let vmap = syncobjs.vmap();
        let size = vmap.owner().size();
        // SAFETY: `vmap` owns a valid writable mapping for `size` bytes.
        unsafe { core::ptr::write_bytes(vmap.as_view().as_ptr().cast::<u8>(), 0, size) };

        let mut queues = KVec::new();

        for (cs_id, queue_arg) in queue_args.iter().enumerate() {
            queues.push(
                Queue::new(ddev, reg_data, queue_arg, vm.clone(), cs_id as u32)?,
                GFP_KERNEL,
            )?;
        }

        let queue_count = queues.len();
        let queues_handoff = cleanup::Handoff::new(())?;

        let kbo_sizes = suspend_buf.bo().size()
            + protm_suspend_buf.bo().size()
            + syncobjs.size()
            + queues.iter().map(|q| q.mem_size()).sum::<usize>();

        let current = current!();
        let leader = current.group_leader();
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
                    idle_queues: QueueIdx::mask_below(queue_count),
                    death: None,
                    queue_count,
                    term_scheduled: false,
                }),
                submit_lock <- new_mutex!(()),
                tiler_oom: Atomic::new(0),
                tiler_oom_seen: Atomic::new(0),
                bound_tick_counter: Atomic::new(0),
                handle: Atomic::new(0),
                uid: GROUP_UID.fetch_add(1, Relaxed),
                tdev: ddev.into(),
                csg_seat: LockedBy::new(&ddev.csg_slot_manager, Seat::default()),
                queues,
                queues_handoff: Some(queues_handoff),
                term_work <- new_dma_fence_work!("tyr-group-term"),
                release_work <- new_work!("tyr-group-release"),
                tiler_oom_work <- new_work!("tyr-group-tiler-oom"),
                timeout_work <- new_dma_fence_delayed_work!("tyr-group-timeout"),
                wq: reg_data.wq.clone(),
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
                syncobjs,
                fdinfo <- new_spinlock!(FdInfo::default()),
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
    /// The call is idempotent, since more than one teardown path can
    /// reach a group. A destroy of an unbound group calls
    /// `schedule_term` directly, and a later tick can pick the same
    /// group up after `can_run()` returns false. The `term_scheduled`
    /// latch in `GroupInner` drops repeat calls.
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
            .enqueue::<Arc<Self>, { work_id::TERM }>(self.clone())
            .is_err()
        {
            dev_err!(self.tdev.as_ref(), "Failed to enqueue group term_work\n");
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
        dev_err!(
            group.tdev.as_ref(),
            "Failed to enqueue group release_work, leaking the group\n"
        );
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
            .enqueue::<Arc<Self>, { work_id::TILER_OOM }>(self.clone());
    }

    /// Parks every queue in the group.
    ///
    /// Must not be called with the scheduler, slot-manager or firmware
    /// interface mutex held. Parking waits for a job being handed to the
    /// firmware, which takes all three.
    pub(crate) fn park_queues(&self) {
        for queue in self.queues.iter() {
            queue.park();
        }
    }

    /// Releases the park taken by `park_queues`, and re-arms
    /// `timeout_work` for the jobs on the queues. Same locking rule.
    pub(crate) fn unpark_queues(self: &Arc<Self>) {
        for queue in self.queues.iter() {
            queue.unpark();
        }
        self.arm_timeout();
    }

    /// Cancels every queue in the group.
    ///
    /// Writes the per-queue terminator syncobj with `status = !0` and
    /// the highest seqno so GPU-side consumers observe the queue as
    /// done.
    pub(crate) fn cancel_queues(self: &Arc<Self>) {
        for (queue_idx, queue) in self.indexed_queues() {
            queue.cancel(self.queue_error(queue_idx));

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

    /// Arms `timeout_work` for the group's earliest job deadline, unless the
    /// group has timed out or every queue with a job is suspended. Suspended
    /// queues count, since a later arm cannot move a pending timer earlier.
    pub(super) fn arm_timeout(self: &Arc<Self>) {
        if self.with_locked_inner(|inner| inner.is_timedout()) {
            return;
        }

        let Some((delay, true)) = self
            .queues
            .iter()
            .filter_map(|queue| {
                let (_, remaining, ..) = queue.oldest_job_deadline()?;
                Some((remaining, !queue.timeout_suspended()))
            })
            .reduce(|(a, a_running), (b, b_running)| (a.min(b), a_running || b_running))
        else {
            return;
        };
        let delay = msecs_to_jiffies(delay.as_millis().clamp(1, JOB_TIMEOUT_MS.into()) as u32);

        // SAFETY: The group holds a reference to `self.wq` and the work
        // item holds a reference to the group, so the workqueue lives until
        // the item has run or been canceled.
        let _ = unsafe {
            self.wq
                .enqueue_delayed::<Arc<Self>, { work_id::TIMEOUT }>(self.clone(), delay)
        };
    }

    /// Stops the off-slot credit of every queue and arms `timeout_work`, so
    /// the jobs time out while a failed resume keeps the device down.
    pub(super) fn stop_suspend_credit(self: &Arc<Self>) {
        for queue in self.queues.iter() {
            queue.stop_suspend_credit();
        }
        self.arm_timeout();
    }

    /// Undoes `Self::stop_suspend_credit` once the device resumes.
    pub(super) fn restart_suspend_credit(&self) {
        for queue in self.queues.iter() {
            queue.restart_suspend_credit();
        }
    }

    /// Terminates the group once the oldest job of a queue has run for
    /// longer than `JOB_TIMEOUT_MS`, not counting time its queue spent
    /// suspended off a CSG slot. Completes the jobs the syncobjs show
    /// complete first, as a backstop for a missed sync-update IRQ.
    /// Re-arms `timeout_work` for the next deadline.
    fn check_timeouts(self: &Arc<Self>) {
        if self.with_locked_inner(|inner| inner.is_timedout()) {
            return;
        }

        for (queue_idx, queue) in self.indexed_queues() {
            let Some((done_seqno, ..)) = queue.oldest_job_deadline() else {
                continue;
            };
            queue.complete_from_syncobj(self, queue_idx, done_seqno);

            let Some((done_seqno, remaining, elapsed_ms, allowance_ms)) =
                queue.oldest_job_deadline()
            else {
                continue;
            };
            trace::deadline_check(
                self.handle(),
                queue_idx.get() as u32,
                elapsed_ms,
                allowance_ms,
                remaining <= Delta::ZERO,
            );
            if remaining > Delta::ZERO {
                continue;
            }

            dev_warn!(
                self.tdev.as_ref(),
                "job timeout: pid={}, comm={}, seqno={}\n",
                self.task_pid(),
                self.task_comm(),
                done_seqno
            );
            trace::group_timedout(self.handle());
            self.with_locked_inner(|inner| inner.mark_timedout());
            self.detach_and_terminate();
        }

        self.arm_timeout();
    }

    /// Returns the error the pushed jobs of queue `queue_idx` fail with once
    /// the group can no longer run.
    pub(super) fn queue_error(&self, queue_idx: QueueIdx) -> Error {
        let (fatal_queues, timedout) =
            self.with_locked_inner(|inner| (inner.fatal_queues(), inner.is_timedout()));

        if fatal_queues & queue_idx.bit() != 0 {
            EINVAL
        } else if timedout {
            ETIMEDOUT
        } else {
            ECANCELED
        }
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
        QueueIdx::mask_below(self.queues.len())
    }

    /// Returns each queue with its index.
    ///
    /// `Pool::create_group` caps the queue count at `MAX_CS_PER_GROUP`, so
    /// every queue gets an index.
    pub(crate) fn indexed_queues(&self) -> impl Iterator<Item = (QueueIdx, &Queue)> {
        QueueIdx::all().zip(self.queues.iter())
    }

    pub(crate) fn task_pid(&self) -> Pid {
        self.task_info.pid
    }

    pub(crate) fn task_comm(&self) -> &TaskComm {
        &self.task_info.comm
    }

    /// Pool handle assigned when the index is reserved. Returns `0`
    /// before the reservation.
    pub(crate) fn handle(&self) -> u64 {
        self.handle.load(Relaxed)
    }

    /// Reuse-proof per-instance identity assigned at creation. Fixed for
    /// the group's lifetime and never reused.
    pub(crate) fn uid(&self) -> u64 {
        self.uid
    }

    fn set_handle(&self, handle: u64) {
        self.handle.store(handle, Relaxed);
    }

    /// Evaluates whether the queue at `queue_idx`'s captured sync-wait
    /// is satisfied.
    ///
    /// Reads the queue's `SyncWait` snapshot and applies the captured
    /// comparison. The awaited object sits either in the group's own
    /// `syncobjs` or in a foreign BO reached through `Vm::get_bo_for_va`.
    ///
    /// On error the caller unblocks the queue so the group does not stall.
    /// The firmware still evaluates the wait itself.
    ///
    /// A foreign-BO resolution is memoized on the `SyncWait` snapshot,
    /// keyed by its own `(gpu_va, sync64)`, so a later evaluation skips
    /// the gpuvm walk and rebuilds only when the key stops matching.
    ///
    /// Must not be called from a dma-fence signalling section. The
    /// foreign-BO path takes `dma_resv_lock` and `GFP_KERNEL`-vmaps.
    pub(crate) fn eval_syncwait(
        &self,
        dev: &Device<Bound>,
        fw: &Firmware<'_>,
        queue_idx: usize,
    ) -> Result<bool> {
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
            let still_waiting = fw.with_csg_mut(csg_id, |csg| match csg.cs_mut(queue_idx) {
                Some(cs) => Ok(cs.read_status_blocked_reason()? == CsBlockedReason::SyncWait),
                None => Ok(true),
            });
            if matches!(still_waiting, Ok(false)) {
                return Ok(true);
            }
        }

        // A reserved condition leaves the queue blocked until the job times out.
        let Some(condition) = syncwait.condition else {
            return Ok(false);
        };

        let syncobjs_va = self.syncobjs.kernel_va().ok_or(EINVAL)?;

        // Resolve the awaited sync object's CPU mapping.
        let value = if syncwait.gpu_va >= syncobjs_va.start && syncwait.gpu_va < syncobjs_va.end {
            let offset = (syncwait.gpu_va - syncobjs_va.start) as usize;
            if syncwait.sync64 {
                syncs::SyncObj64b::read_seqno(&self.syncobjs, offset)?
            } else {
                u64::from(syncs::SyncObj32b::read_seqno(&self.syncobjs, offset)?)
            }
        } else if let Some(cached) = syncwait
            .cached
            .as_ref()
            .filter(|c| c.gpu_va == syncwait.gpu_va && c.sync64 == syncwait.sync64)
        {
            syncs::sync_seqno_for_cpu(dev, &cached.bo, cached.offset, syncwait.sync64)?;
            if syncwait.sync64 {
                syncs::SyncObj64b::read_seqno(&cached.bo, cached.offset)?
            } else {
                u64::from(syncs::SyncObj32b::read_seqno(&cached.bo, cached.offset)?)
            }
        } else {
            let (bo, bo_offset) = self.vm.get_bo_for_va(syncwait.gpu_va).ok_or(EINVAL)?;
            let mapped_bo = Arc::new(gem::BoVmap::new(&bo)?, GFP_KERNEL)?;
            let bo_offset = bo_offset as usize;

            // Memoize the resolved BO so subsequent re-evaluations
            // of the same wait take the cached-BO path.
            // `cache_syncwait_bo` re-checks that the snapshot still
            // names the same `(gpu_va, sync64)` before installing
            // the cache. If it returns false, `set_syncwait` ran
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
                return Ok(false);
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
        Ok(satisfied)
    }

    fn syncobj_offset(&self, queue_index: usize) -> Result<usize> {
        if queue_index >= self.queues.len() {
            return Err(EINVAL);
        }

        queue_index
            .checked_mul(core::mem::size_of::<syncs::SyncObj64b>())
            .ok_or(EINVAL)
    }

    /// GPU virtual address of the per-queue syncobj for `queue_index`.
    ///
    /// Errors with `EINVAL` if `queue_index` is out of range or the
    /// syncobjs BO has no kernel-side VA bound.
    pub(super) fn syncobj_va(&self, queue_index: usize) -> Result<u64> {
        let offset = self.syncobj_offset(queue_index)?;
        let syncobjs_va = self.syncobjs.kernel_va().ok_or(EINVAL)?;
        Ok(syncobjs_va.start + offset as u64)
    }

    /// The tracepoints report the status word alongside the seqno. It is read
    /// only while one of them is enabled, and is 0 otherwise.
    pub(super) fn read_syncobj_raw(&self, queue_index: usize) -> Result<(u64, u32)> {
        let offset = self.syncobj_offset(queue_index)?;
        if trace::syncobj_status_enabled() {
            syncs::SyncObj64b::read_seqno_status(&self.syncobjs, offset)
        } else {
            Ok((syncs::SyncObj64b::read_seqno(&self.syncobjs, offset)?, 0))
        }
    }

    pub(super) fn write_syncobj(&self, queue_index: usize, value: syncs::SyncObj64b) -> Result {
        syncs::SyncObj64b::write(&self.syncobjs, self.syncobj_offset(queue_index)?, value)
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

    /// Non-blocking variant of `Vm::heap_pool` for use from
    /// dma-fence signalling sections. Returns `None` both when no
    /// pool is bound and when the heap_pool mutex is contended.
    pub(super) fn try_get_heap_pool(&self) -> Option<Arc<heap::Pool>> {
        self.vm.try_heap_pool()
    }

    pub(super) fn submit(
        self: &Arc<Self>,
        reg_data: &TyrDrmRegistrationData<'_>,
        queue_submits: KVVec<QueueSubmit>,
        file: &TyrDrmFile,
    ) -> Result {
        let cant_run = self.with_locked_inner(|inner| {
            if inner.can_run() {
                None
            } else {
                Some((inner.state, inner.is_dead(), inner.csg_id))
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

        let _awake = self.tdev.resume_for_vm_update(reg_data, &self.vm.as_data)?;

        let jobs = Job::from_queue_submits(queue_submits)?;
        let job_count = jobs.len();
        let mut ctx = deps::Context::new(
            file,
            SubmitOps::new(self, reg_data.csif_info, self.tdev.profile_mask()),
        );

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

        let num_slots = batch_queues.count_ones();
        let dev = reg_data.pdev.as_ref();
        self.vm.with_prepared_vm(dev, num_slots, |vm_exec| {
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

/// A submit job whose allocations on its queue are done.
struct PreparedSubmit<'a> {
    queue_index: usize,
    queue_job: PreparedQueueJob<'a>,
    /// Seqno the job's fence takes at commit, carried so the per-dep
    /// tracepoints can name the job. Downstream-only debug aid.
    job_counter: u64,
}

/// Runs the jobs of a group submit through `deps::Context`.
struct SubmitOps<'a> {
    group: &'a Arc<Group>,
    /// CSIF information snapshotted at submit time and used to size the
    /// wrapper's working registers.
    csif: CsifInfo,
    /// Device profile mask snapshotted at submit time and baked into
    /// every wrapped stream this batch prepares.
    profile_mask: u32,
    /// Jobs prepared so far on each queue, so `prepare` can name a job by
    /// the seqno its fence takes at commit. Downstream-only debug aid.
    prepared_jobs: [Cell<u64>; MAX_CS_PER_GROUP],
}

impl<'a> SubmitOps<'a> {
    fn new(group: &'a Arc<Group>, csif: CsifInfo, profile_mask: u32) -> Self {
        Self {
            group,
            csif,
            profile_mask,
            prepared_jobs: Default::default(),
        }
    }
}

impl<'a> deps::BatchOps for SubmitOps<'a> {
    type Job = Job;
    type Prepared = PreparedSubmit<'a>;

    /// Allocates the wrapped command stream and hands the job to its queue.
    fn prepare(
        &self,
        job: Job,
        deps: &[ARef<Fence>],
        extra_dep_capacity: usize,
    ) -> Result<PreparedSubmit<'a>> {
        let group = self.group;
        let queue_index = QueueIdx::new(job.queue_index()).ok_or(EINVAL)?;
        let queue = group.queues.get(queue_index.get()).ok_or(EINVAL)?;
        let prepared_jobs = self.prepared_jobs.get(queue_index.get()).ok_or(EINVAL)?;
        prepared_jobs.set(prepared_jobs.get() + 1);
        let job_counter = if trace::job_status_enabled()
            || trace::wrapper_call_enabled()
            || trace::syncobj_wait_enabled()
            || trace::intra_batch_dep_resolved_enabled()
        {
            queue.last_fence_seqno() + prepared_jobs.get()
        } else {
            0
        };

        trace::job_status(
            job_counter,
            self.group.handle(),
            queue_index.get() as u32,
            c_str!("prepared"),
        );

        // The wrapped stream samples into slot 0, and `TyrQueueOps::run_job`
        // points its ring copy at the job's slot. A stream-less job emits no
        // GPU work and no samples, so it carries no slot.
        let (wrapped, profiling_relocs, profiling_mask) = if job.has_stream() {
            let sync_va = group.syncobj_va(queue_index.get())?;
            let profiling_va = if self.profile_mask != 0 {
                queue.profiling_slot_va(0)?
            } else {
                0
            };
            let (wrapped, relocs) = job.build_wrapped_stream(
                &self.csif,
                self.group,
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
                queue,
                group.clone(),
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
            job_counter,
        })
    }

    fn add_dep(&self, prepared: &mut PreparedSubmit<'a>, fence: ARef<Fence>) -> Result {
        prepared.queue_job.add_dep(&fence)
    }

    fn commit(&self, prepared: PreparedSubmit<'a>) -> Result<ARef<Fence>> {
        let queue = self.group.queues.get(prepared.queue_index).ok_or(EINVAL)?;
        Ok(queue.commit_job(prepared.queue_job))
    }

    fn trace_dep(
        &self,
        _job_idx: usize,
        prepared: &PreparedSubmit<'a>,
        dep: &deps::ResolvedDep<'_>,
    ) {
        let enabled = match dep.source {
            trace::JobDepSource::External => trace::syncobj_wait_enabled(),
            trace::JobDepSource::IntraBatch => trace::intra_batch_dep_resolved_enabled(),
        };
        if !enabled {
            return;
        }

        let (dep_ctx, dep_seqno) = (dep.fence.context_id(), dep.fence.seqno());
        let dep_signaled = !matches!(dep.fence.status(), FenceStatus::Unsignaled);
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
                dep_signaled,
            ),
            trace::JobDepSource::IntraBatch => trace::intra_batch_dep_resolved(
                group_id,
                queue_index,
                prepared.job_counter,
                dep.key.handle,
                dep.key.point,
                dep_ctx,
                dep_seqno,
                dep_signaled,
            ),
        }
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
    impl HasDmaFenceWork<Group, { work_id::TERM }> for Group {
        self.term_work
    }
}

impl_has_dma_fence_delayed_work! {
    impl HasDmaFenceDelayedWork<Group, { work_id::TIMEOUT }> for Group {
        self.timeout_work
    }
}

impl DmaFenceDelayedWorkItem<{ work_id::TIMEOUT }> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("group_timeout"));
        this.check_timeouts();
    }
}

impl_has_work! {
    impl HasWork<Group, { work_id::RELEASE }> for Group {
        self.release_work
    }
    impl HasWork<Group, { work_id::TILER_OOM }> for Group {
        self.tiler_oom_work
    }
}

impl DmaFenceWorkItem<{ work_id::TERM }> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("term_work"));
        this.cancel_queues();

        // The `term_scheduled` latch makes this the only enqueue of
        // `release_work`, so it cannot find the item pending.
        if let Err(group) = cleanup::enqueue::<Arc<Self>, { work_id::RELEASE }>(this) {
            Self::leak_on_release_enqueue_failure(group);
        }
    }
}

impl WorkItem<{ work_id::RELEASE }> for Group {
    type Pointer = Arc<Self>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("release_work"));
        this.drain_queues();
        // The queues have no job left, so nothing arms it again.
        drop(this.timeout_work.cancel_sync());
        drop(this);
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
        reg_data: &TyrDrmRegistrationData<'_>,
        groupcreate: &mut uapi::drm_panthor_group_create,
        file: &TyrDrmFile,
    ) -> Result {
        if groupcreate.queues.count == 0 || groupcreate.queues.count as usize > MAX_CS_PER_GROUP {
            return Err(EINVAL);
        }

        if groupcreate.queues.count > reg_data.csif_info.cs_slot_count {
            return Err(EINVAL);
        }

        let queue_reader = UserObjArray::<QueueCreate>::new(groupcreate.queues)?;
        let mut queue_args = KVec::new();

        for item in queue_reader {
            let queue = item?;
            queue.validate()?;
            queue_args.push(queue, GFP_KERNEL)?;
        }

        let group = Group::create(ddev, reg_data, file, groupcreate, queue_args)?;
        let reservation = self.0.reserve()?;

        // Publish the pool handle on the group and its queues before
        // any code path that can emit a tracepoint. `add_group` below
        // takes the scheduler lock and fires `trace::group_list`; the
        // per-queue trace wrappers in `QueueData` read `group_id`
        // unsynchronised, so the store has to happen first.
        let handle = reservation.index();
        group.set_handle(handle as u64);
        for queue in group.queues.iter() {
            queue.set_group_id(handle as u64, group.uid());
        }

        ddev.with_locked_scheduler(|sched| {
            if ddev.is_unusable() {
                return Err(ENODEV);
            }

            sched.add_group(group.clone())
        })?;

        groupcreate.group_handle = reservation.store(group)? as u32;
        Ok(())
    }

    pub(crate) fn group(&self, index: usize) -> Option<Arc<Group>> {
        self.0.get(index)
    }

    /// Calls `f` with the handle and the group of each group in the pool.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn for_each(&self, f: impl FnMut(usize, Arc<Group>) -> Result) -> Result {
        self.0.for_each(f)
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
            stats.resident += u64::from_safe_cast(group.kbo_sizes);
            if group.with_locked_inner(|inner| inner.csg_id.is_some()) {
                stats.active += u64::from_safe_cast(group.kbo_sizes);
            }
            Ok(())
        });
    }

    pub(crate) fn submit_group(
        &self,
        reg_data: &TyrDrmRegistrationData<'_>,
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
            groupsubmit.queue_submits,
            group.queue_count(),
        )?;

        group.submit(reg_data, queue_submits, file)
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

        let death = group.with_locked_inner(|inner| inner.death);

        *groupgetstate = Default::default();

        match death {
            None | Some(GroupDeath::Fatal) => {}
            Some(GroupDeath::TimedOut { innocent }) => {
                groupgetstate.state |=
                    uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_TIMEDOUT;
                if innocent {
                    groupgetstate.state |=
                        uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_INNOCENT;
                }
            }
            Some(GroupDeath::FatalFault { queues, timedout }) => {
                if timedout {
                    groupgetstate.state |=
                        uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_TIMEDOUT;
                }
                groupgetstate.state |=
                    uapi::drm_panthor_group_state_flags_DRM_PANTHOR_GROUP_STATE_FATAL_FAULT;
                groupgetstate.fatal_queues = queues.get();
            }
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
            inner.mark_fatal();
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
