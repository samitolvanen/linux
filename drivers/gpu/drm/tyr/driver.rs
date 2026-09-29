// SPDX-License-Identifier: GPL-2.0 or MIT

use core::fmt::Write;
use core::num::NonZero;

use kernel::{
    bindings,
    c_str,
    clk::{
        Clk,
        OptionalClk, //
    },
    device,
    device::{
        Bound,
        Core,
        Device, //
    },
    devres::{
        self,
        Devres, //
    },
    dma::{
        Device as DmaDevice,
        DmaMask, //
    },
    dma_buf::dma_fence::{
        impl_has_dma_fence_work,
        new_dma_fence_work,
        DmaFenceWork,
        DmaFenceWorkItem,
        DmaFenceWorkqueue, //
    },
    drm,
    drm::{
        driver::Registration,
        ioctl,
        UnregisteredDevice, //
    },
    error::to_result,
    list::{
        List,
        ListArc, //
    },
    math64::div_u64_rem,
    new_condvar,
    new_mutex,
    new_spinlock,
    of,
    platform,
    platform::{
        AttributeGroups,
        DeviceAttribute, //
    },
    pm::{
        self,
        PMConfig,
        PMContext,
        PMProfile,
        RuntimePMState, //
    },
    prelude::*,
    regulator,
    shrinker::ShrinkerRegistration,
    sizes::SZ_2M,
    str::Formatter,
    sync::{
        aref::ARef,
        atomic::{
            Acquire,
            Atomic,
            AtomicFlag,
            Full,
            Relaxed,
            Release, //
        },
        Arc,
        Completion,
        CondVar,
        Mutex,
        SetOnce,
        SpinLock, //
    },
    time::{
        arch_timer_get_rate,
        msecs_to_jiffies,
        Jiffies,
        NSEC_PER_SEC, //
    },
    types::ScopeGuard,
    workqueue::{
        self,
        impl_has_delayed_work,
        DelayedWork,
        OwnedQueue,
        Queue,
        Work,
        WorkItem, //
    }, //
};
use pin_init::pin_init_scope;

use crate::{
    cleanup,
    devfreq::{
        self,
        TyrDevfreq,
        TyrDevfreqData, //
    },
    file::TyrDrmFileData,
    fw::{
        irq::{
            job_irq_enable,
            job_irq_init,
            JobIrq, //
        },
        Firmware, //
    },
    gem::{
        BoData,
        KernelBoCleanup, //
    },
    gpu,
    gpu::{
        irq::GpuIrq,
        GpuInfo,
        HwOps,
        SocData, //
    },
    irq::IrqSlot,
    mmap,
    mmu::{
        self,
        irq::{
            mmu_irq_init,
            MmuIrq, //
        },
        Mmu, //
    },
    pm::{
        TyrPmOps,
        AUTOSUSPEND_DELAY_MS, //
    },
    pwr::{
        self,
        PwrIrq, //
    },
    reclaim::{
        self,
        GemShrinker,
        Reclaim, //
    },
    regs::gpu_control::*,
    reset, //
    sched::{
        group::Group,
        CsgSlotManager,
        CsgSlotOps,
        Scheduler,
        SchedulerState,
        SubmitTick,
        MAX_CSGS, //
    },
    slot::SlotManager,
    trace,
    vm::VmExec, //
};

#[cfg(CONFIG_DEBUG_FS)]
use crate::debugfs::{
    GemRegistry,
    GemsFile,
    GpuvasFile,
    ShrinkAttr,
    TyrDebugfs,
    VmRegistry, //
};

pub(crate) type IoMem = kernel::io::mem::IoMem<SZ_2M>;

/// Period of the downstream-debug heap-state dump worker.
const HEAP_DUMP_INTERVAL_MS: u32 = 1000;

/// Upper bound on the number of groups snapshotted per heap-dump pass.
///
/// The snapshot buffer is preallocated outside the scheduler and
/// slot-manager mutexes so the under-lock walk stays allocation-free.
/// Groups beyond this bound are skipped; this is a debug aid, so a
/// best-effort snapshot is fine.
const HEAP_DUMP_MAX_GROUPS: usize = 64;

pub(crate) struct TyrDrmDriver;

/// Convenience type alias for the DRM device type for this driver.
pub(crate) type TyrDrmDevice<Ctx = drm::Registered> = drm::Device<TyrDrmDriver, Ctx>;

/// `TyrDrmDeviceData::profile_mask` bit selecting GPU cycle-count
/// sampling around each job.
pub(crate) const DEVICE_PROFILING_CYCLES: u32 = 1 << 0;
/// `TyrDrmDeviceData::profile_mask` bit selecting GPU timestamp
/// sampling around each job.
pub(crate) const DEVICE_PROFILING_TIMESTAMP: u32 = 1 << 1;
/// All profiling bits, used to decide whether any per-group samples
/// need draining at fdinfo show time.
pub(crate) const DEVICE_PROFILING_ALL: u32 = DEVICE_PROFILING_CYCLES | DEVICE_PROFILING_TIMESTAMP;

/// Interval between firmware liveness pings.
const PING_INTERVAL_MS: u32 = 12_000;

/// Time the firmware is given to acknowledge a ping before the watchdog
/// triggers a GPU reset.
const PING_TIMEOUT_MS: u32 = 100;

/// Interval between syncwait polls of evicted groups.
const SYNCWAIT_POLL_MS: u32 = 10;

/// Per-device work-slot identifiers used as the `WORK_ID` const
/// generic on this device's work-item fields and their `HasWork` /
/// `HasDelayedWork` impls.
pub(crate) mod work_id {
    /// Scheduler tick worker.
    pub(crate) const TICK: u64 = 1;
    /// Group sync-update worker.
    pub(crate) const SYNC_UPD: u64 = 3;
    /// Periodic re-arming of the scheduler tick.
    pub(crate) const PERIODIC_TICK: u64 = 4;
    /// Firmware liveness ping watchdog.
    pub(crate) const FW_PING: u64 = 5;
    /// Syncwait poll of evicted groups.
    pub(crate) const SYNCWAIT_POLL: u64 = 6;
    /// Retry of the dead mappings.
    pub(crate) const DEAD_MAPPINGS: u64 = 7;
    /// Periodic 1Hz heap-state dump (downstream debug only).
    pub(crate) const HEAP_DUMP: u64 = 8;
}

/// Work left by an unmap, retried after a reset, suspend, resume or unbind.
pub(crate) enum DeadMapping {
    /// The whole VA range of a killed VM.
    Vm(Arc<VmExec>),
    /// The VA range of a dropped kernel BO.
    KernelBo(KernelBoCleanup),
}

/// Work left by unmaps.
#[derive(Default)]
struct DeadMappings {
    /// Killed VMs, linked through their own list links.
    vms: List<VmExec>,
    /// Dropped kernel BOs.
    kernel_bos: KVec<KernelBoCleanup>,
}

/// Only a kernel BO allocates. A failed allocation drops the BO after the unlock, since its drop
/// can take the lock.
fn push_dead_mapping(list: &Mutex<DeadMappings>, mapping: DeadMapping) -> Result {
    match mapping {
        DeadMapping::Vm(exec) => {
            // An `Err` means the VM is listed or under retry.
            if let Ok(exec) = ListArc::try_from_arc(exec) {
                list.lock().vms.push_back(exec);
            }
        }
        DeadMapping::KernelBo(cleanup) => {
            let mut list = list.lock();
            list.kernel_bos.reserve(1, GFP_KERNEL)?;
            list.kernel_bos.push(cleanup, GFP_KERNEL)?;
        }
    }
    Ok(())
}

pub(crate) struct TyrPlatformDriverData {
    /// GEM shrinker registration, taken by `unbind` first so that running
    /// scans finish before any teardown.
    shrinker: Pin<KBox<Mutex<Option<ShrinkerRegistration<GemShrinker>>>>>,

    /// Devfreq registration, `None` on devices without an OPP table.
    devfreq_registration: Arc<Mutex<Option<TyrDevfreq>>>,

    /// Runtime PM registration. Owns the callback payload and disables
    /// runtime PM on unbind. Held only for its `Drop`.
    #[expect(dead_code)]
    pm: pm::Registration<TyrPmOps>,

    /// Debugfs reset knobs, removed when this struct is dropped at unbind.
    #[cfg(CONFIG_DEBUG_FS)]
    _debugfs: TyrDebugfs,

    /// DRM registration, taken by `unbind` to unplug the device after the halt.
    drm_registration: Pin<KBox<Mutex<Option<Registration<TyrDrmDriver>>>>>,

    pub(crate) device: ARef<TyrDrmDevice>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeState {
    Probing,
    Ready,
    Failed,
}

/// Holds file opens until probe finishes.
#[pin_data]
pub(crate) struct ProbeGate {
    #[pin]
    state: Mutex<ProbeState>,
    #[pin]
    done: CondVar,
}

impl ProbeGate {
    fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- new_mutex!(ProbeState::Probing),
                done <- new_condvar!(),
            }),
            GFP_KERNEL,
        )
    }

    fn finish(&self, state: ProbeState) {
        *self.state.lock() = state;
        self.done.notify_all();
    }

    /// Waits for probe to finish. Fails with `ENODEV` if probe failed, or
    /// `ERESTARTSYS` on a signal.
    pub(crate) fn wait(&self) -> Result {
        let mut state = self.state.lock();
        while *state == ProbeState::Probing {
            if self.done.wait_interruptible(&mut state) {
                return Err(ERESTARTSYS);
            }
        }
        if *state == ProbeState::Failed {
            return Err(ENODEV);
        }
        Ok(())
    }
}

#[pin_data]
pub(crate) struct TyrDrmDeviceData {
    // A clone reachable through the MMU outlives this field, so dropping it
    // here does not bound the worker.
    pub(crate) reset: reset::ResetHandle,

    pub(crate) pdev: ARef<platform::Device>,

    pub(crate) mmu: Arc<Mmu>,

    /// MMU IRQ registration slot, set during probe and revoked by devres at unbind.
    #[pin]
    pub(crate) mmu_irq: IrqSlot<MmuIrq>,

    /// Job IRQ registration slot, set during probe and revoked by devres at unbind.
    #[pin]
    pub(crate) job_irq: IrqSlot<JobIrq>,

    /// GPU IRQ registration slot, set during probe and revoked by devres at unbind.
    #[pin]
    pub(crate) gpu_irq: IrqSlot<GpuIrq>,

    /// Second registration slot on the "gpu" interrupt line, for the PWR
    /// block. `None` on hardware without PWR_CONTROL.
    pub(crate) pwr_irq: Option<Pin<KBox<IrqSlot<PwrIrq>>>>,

    pub(crate) iomem: Arc<Devres<IoMem>>,

    pub(crate) mmio_phys_addr: u64,

    /// Whether the device is reported as DMA-coherent by firmware.
    ///
    /// Cached at probe via `device_get_dma_attr()`. Drives the BO
    /// cacheability policy in `crate::gem::should_map_wc`.
    pub(crate) coherent: bool,

    /// Coherency protocol selected at probe.
    pub(crate) coherency: CoherencyMode,

    /// Per-SoC match data selected by the device-tree compatible.
    pub(crate) soc_data: SocData,

    pub(crate) hw_ops: HwOps,

    pub(crate) fw: Arc<Firmware>,

    pub(crate) wq: Arc<DmaFenceWorkqueue>,

    /// Dedicated DMA-fence-constrained workqueue for the scheduler
    /// bottom half. `DmaFenceWorkqueue::new_unbound` builds it as an
    /// unbound, mem-reclaim queue so the scheduler can ack firmware
    /// events under memory pressure.
    pub(crate) sched_wq: Arc<DmaFenceWorkqueue>,

    /// Dedicated unbound workqueue for the per-group `term_work`. Flushed
    /// at unbind. It sits on the device because a file release can
    /// terminate groups after unbind.
    pub(crate) term_wq: DmaFenceWorkqueue,

    /// Dedicated unbound workqueue for the per-group tiler OOM and sync wait
    /// workers. Heap growth allocates with `GFP_KERNEL` and can block in
    /// reclaim, and a sync wait worker can wait for a lock of its client,
    /// so these workers get their own queue rather than sharing the
    /// system workqueues.
    pub(crate) heap_alloc_wq: OwnedQueue,

    /// Some information on the GPU.
    ///
    /// This is mainly queried by userspace, i.e.: Mesa.
    pub(crate) gpu_info: GpuInfo,

    #[pin]
    pub(crate) csif_info: Mutex<gpu::CsifInfo>,

    /// The scheduler logic.
    #[pin]
    sched: Mutex<SchedulerState>,

    /// Set while the scheduler-level runtime suspend is in effect, from the
    /// start of the tick suspend until resume. Written under the scheduler
    /// mutex, so tick paths re-check it there.
    pub(crate) sched_suspended: Atomic<bool>,

    /// Set when a resident group may have become idle. The submit path then
    /// ticks immediately to re-evaluate residency. Recomputed from each
    /// tick's idle-group count.
    pub(crate) might_have_idle_groups: Atomic<bool>,

    /// Whether a group is on the scheduler wait list. Set under the
    /// slot-manager mutex when a status update adds a group, and refreshed
    /// on each scheduler unlock.
    pub(crate) waiting_groups: Atomic<bool>,

    /// Number of `SYNC_UPDATE` events handled while `waiting_groups` was
    /// clear. Incremented under the slot-manager mutex.
    pub(crate) skipped_sync_updates: Atomic<u32>,

    /// Slot manager for the firmware-visible CSG slots.
    ///
    /// Pinned at probe time with `MAX_CSGS` as an upper bound so the
    /// per-group `Seat` field
    /// (`LockedBy<Seat, CsgSlotManager>`) has a stable owner address
    /// from the moment the device data is initialized. The actual
    /// hardware slot count, which is only known after firmware boot,
    /// is applied by `Scheduler::init` via
    /// `SlotManager::set_slot_count`.
    ///
    /// The lock ordering is `sched > csg_slot_manager`: callers that
    /// hold `sched` may acquire this mutex, but not the
    /// other way round.
    #[pin]
    pub(crate) csg_slot_manager: Mutex<CsgSlotManager>,

    /// Initialized first and declared after every field whose drop needs the
    /// clocks, such as `fw`, `heap_alloc_wq` and `csg_slot_manager`.
    #[pin]
    pub(crate) clks: Mutex<Clocks>,

    /// Outstanding firmware-events bits accumulated by IRQ handlers.
    ///
    /// Producers OR new status bits in via `fw_events_or` from any
    /// context; the consumer reads-and-clears with `fw_events_take`.
    fw_events: Atomic<u32>,

    /// Scheduler tick worker. Enqueued on `sched_wq`.
    #[pin]
    tick_work: DmaFenceWork<TyrDrmDevice, { work_id::TICK }>,

    /// Group sync-update worker on `system_unbound()`: unblocks queues
    /// whose syncwait is satisfied.
    ///
    /// It serves every client, so it must not wait for a lock that one of them
    /// can hold for long. Plain Work, not DmaFenceWork, since it allocates,
    /// which is forbidden on the signalling path.
    #[pin]
    sync_upd_work: Work<TyrDrmDevice, { work_id::SYNC_UPD }>,

    /// Dedup gate paired with `sync_upd_work`. The IRQ side claims it
    /// with xchg and enqueues the worker only if it was false, and the
    /// worker flips it back to false at the start of its run.
    /// Coalesces a burst of CSG SYNC_UPDATE acks into a single
    /// re-evaluation pass while leaving any IRQ that races the
    /// snapshot free to schedule the next one.
    sync_upd_pending: AtomicFlag,

    /// Periodic re-arm worker for `tick_work`.
    ///
    /// Enqueued on `system_unbound()` rather than `sched_wq`
    /// so a long-delay timer expiry does not hold a scheduler worker.
    #[pin]
    periodic_tick_work: DelayedWork<TyrDrmDevice, { work_id::PERIODIC_TICK }>,

    /// Firmware liveness ping watchdog on `system_unbound()`.
    #[pin]
    fw_ping_work: DelayedWork<TyrDrmDevice, { work_id::FW_PING }>,

    /// Syncwait poll of evicted groups, on a freezable queue so it does not
    /// run during system sleep.
    #[pin]
    syncwait_poll_work: DelayedWork<TyrDrmDevice, { work_id::SYNCWAIT_POLL }>,

    /// Shut by unbind or a failed probe to stop the scheduler tick, the
    /// sync-update sweep and its poll, the periodic tick re-arm and the
    /// firmware ping.
    #[pin]
    system_work_closed: SpinLock<bool>,
    /// Remaining ping failures to inject, armed through the `fail_ping`
    /// debugfs knob. While non-zero, the watchdog decrements it and
    /// treats the ping as failed without calling the firmware.
    pub(crate) fail_ping_count: Atomic<u32>,

    /// Completed once unbind or a failed probe has halted the firmware.
    #[pin]
    unbind_halted: Completion,

    /// Work left by unmaps, retried by `dead_mapping_work` and at unbind.
    #[pin]
    dead_mappings: Mutex<DeadMappings>,

    /// Retries `dead_mappings` on the cleanup workqueue.
    #[pin]
    dead_mapping_work: Work<TyrDrmDevice, { work_id::DEAD_MAPPINGS }>,

    /// Device-wide job profiling enablement bitmask, a combination of
    /// `DEVICE_PROFILING_*`. Read at job submit time and baked into the
    /// wrapped command stream. `0` (the default) disables profiling.
    profile_mask: Atomic<u32>,

    /// Maximum GPU frequency in Hz, reported as `drm-maxfreq-panthor` in
    /// fdinfo. Captured from the floor-of-max OPP at devfreq setup, after
    /// the device data is finalized, so it needs the atomic. `0` until then.
    max_freq: Atomic<u64>,

    /// State the devfreq callbacks reach through their `data` argument,
    /// shared with the devfreq registration via the `Arc`.
    pub(crate) devfreq_data: Arc<TyrDevfreqData>,

    /// Runtime PM context, `None` until the end of probe.
    pub(crate) pm: SetOnce<PMContext<TyrPmOps>>,

    /// LRUs of the BOs and the VMs that the shrinker scans, set once the
    /// device is registered. Revoked at unbind, which drops the device
    /// reference that they hold.
    pub(crate) reclaim: SetOnce<Devres<Arc<Reclaim>>>,

    /// Set once runtime suspend can no longer fail and cleared when resume
    /// brings the hardware back, a different window from the mmap `powered`
    /// state. Written by the runtime PM callbacks and by unbind, and read
    /// without a lock from dma-fence signalling paths. The clearing store
    /// releases so a reader that sees the device powered also sees the
    /// hardware bring-up, and the load acquires to match. `sched_suspended`
    /// cannot be used instead, since the reset worker clears it.
    pub(crate) pm_powered_down: Atomic<bool>,

    /// Set when unbind takes over the device power state, and never
    /// cleared. Runtime resume refuses while it is set. `pm_powered_down`
    /// cannot serve instead, since resume clears it.
    pub(crate) unbinding: Atomic<bool>,

    /// Set when a GPU reset fails, or at unbind, and never cleared.
    /// `Relaxed` suffices, since `create_group` reads it under the scheduler
    /// lock that orders it against the group sweep.
    unusable: Atomic<bool>,

    pub(crate) probe_gate: Arc<ProbeGate>,

    #[pin]
    pub(crate) user_mmio: Mutex<mmap::UserMmio>,

    /// Periodic 1Hz heap-state dump for the `tyr_heap_context_dump` /
    /// `tyr_heap_chunk_dump` tracepoints, which are off by default. While
    /// one is enabled, the tick arms the dump and each run re-arms it.
    ///
    /// Downstream-only debug aid; not for upstream.
    #[pin]
    heap_dump_work: DelayedWork<TyrDrmDevice, { work_id::HEAP_DUMP }>,

    /// Device-wide registry of live BOs backing the `gems` debugfs file.
    ///
    /// Declare after every field that owns BOs, so drop order keeps the
    /// registry alive while their free hooks deregister.
    #[cfg(CONFIG_DEBUG_FS)]
    #[pin]
    gem_registry: GemRegistry,

    /// Device-wide registry of live VMs backing the `gpuvas` debugfs file.
    ///
    /// Like `gem_registry`, this must be declared after every field owning a
    /// VM so drop order keeps it alive while their free hooks deregister.
    #[cfg(CONFIG_DEBUG_FS)]
    #[pin]
    vm_registry: VmRegistry,

    /// Declared last, so that module exit waits for every other field to drop.
    _live: cleanup::LiveDevice,
}

impl TyrDrmDeviceData {
    pub(crate) fn with_locked_core_clk<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Clk) -> R,
    {
        let clks = self.clks.lock();
        f(&clks.core)
    }

    pub(crate) fn with_locked_scheduler<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Scheduler) -> Result<R>,
    {
        self.with_enabled_scheduler(f).unwrap_or(Err(EINVAL))
    }

    /// Runs `f` under the scheduler mutex, or returns `None` before probe
    /// enables the scheduler.
    pub(crate) fn with_enabled_scheduler<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut Scheduler) -> R,
    {
        let mut guard = self.sched.lock();
        let sched = guard.enabled_mut().ok()?;
        let ret = f(sched);
        self.waiting_groups
            .store(sched.has_waiting_groups(), Relaxed);
        Some(ret)
    }

    /// Returns whether a failed reset or unbind has left the device unusable.
    pub(crate) fn is_unusable(&self) -> bool {
        self.unusable.load(Relaxed)
    }

    /// Marks the device unusable. Never undone.
    pub(crate) fn mark_unusable(&self) {
        self.unusable.store(true, Relaxed);
    }

    /// Returns the device-wide job profiling enablement bitmask.
    pub(crate) fn profile_mask(&self) -> u32 {
        self.profile_mask.load(Relaxed)
    }

    /// Sets the device-wide job profiling enablement bitmask.
    pub(crate) fn set_profile_mask(&self, mask: u32) {
        self.profile_mask.store(mask, Relaxed);
    }

    /// Returns the maximum GPU frequency in Hz.
    pub(crate) fn max_freq(&self) -> u64 {
        self.max_freq.load(Relaxed)
    }

    /// Sets the maximum GPU frequency in Hz.
    pub(crate) fn set_max_freq(&self, hz: u64) {
        self.max_freq.store(hz, Relaxed);
    }

    /// Returns the device-wide BO registry backing the `gems` debugfs file.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn gem_registry(&self) -> &GemRegistry {
        &self.gem_registry
    }

    /// Returns the device-wide VM registry backing the `gpuvas` debugfs file.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn vm_registry(&self) -> &VmRegistry {
        &self.vm_registry
    }

    /// Accumulates `bits` into the firmware-events word.
    ///
    /// Safe to call from any context, including threaded IRQ handlers.
    /// `Release` pairs with the `Acquire` in `fw_events_take` so the
    /// drain side observes any state the producer wrote before raising
    /// the bit.
    pub(crate) fn fw_events_or(&self, bits: u32) {
        let mut old = self.fw_events.load(Relaxed);

        while let Err(current) = self.fw_events.cmpxchg(old, old | bits, Release) {
            old = current;
        }
    }

    /// Atomically reads and clears the firmware-events word, returning
    /// the bits that were set.
    pub(crate) fn fw_events_take(&self) -> u32 {
        self.fw_events.xchg(0, Acquire)
    }

    /// Returns whether any firmware-events bits are pending, a hint for the
    /// tick to process them. The processing itself synchronizes through
    /// `fw_events_take`.
    pub(crate) fn fw_events_pending(&self) -> bool {
        self.fw_events.load(Relaxed) != 0
    }

    /// Runs `f` unless unbind has stopped the work items it gates.
    ///
    /// `f` enqueues one of them under a spinlock, so callers must be
    /// preemptible and `f` must not sleep.
    fn enqueue_system_work<F: FnOnce()>(&self, f: F) {
        let closed = self.system_work_closed.lock();
        if !*closed {
            f();
        }
    }

    /// Schedules the sync-update worker.
    ///
    /// `sync_upd_pending` short-circuits a SYNC_UPDATE storm before it
    /// reaches `queue_work`'s per-pool spinlock, coalescing the burst into
    /// one re-evaluation pass.
    pub(crate) fn schedule_sync_upd(tdev: &ARef<TyrDrmDevice>) {
        if tdev.sync_upd_pending.xchg(true, Full) {
            return;
        }
        tdev.enqueue_system_work(|| {
            let _ = workqueue::system_unbound()
                .enqueue::<ARef<TyrDrmDevice>, { work_id::SYNC_UPD }>(tdev.clone());
        });
    }

    /// Schedules an immediate scheduler tick on
    /// `sched_wq`.
    ///
    /// Safe to call from the threaded IRQ handler. Repeated calls coalesce
    /// in the workqueue: a second `schedule_tick` while a tick is already
    /// pending is a no-op.
    pub(crate) fn schedule_tick(tdev: &ARef<TyrDrmDevice>) {
        tdev.enqueue_system_work(|| {
            let _ = tdev
                .sched_wq
                .enqueue::<ARef<TyrDrmDevice>, { work_id::TICK }>(tdev.clone());
        });
    }

    /// Waits for any in-flight scheduler tick to finish. The tick runs in a
    /// dma-fence signalling section, so a fence's completion path can wait
    /// for it.
    ///
    /// Must not be called while holding the scheduler or CSG slot-manager
    /// mutex. The tick worker takes both, so flushing under either would
    /// deadlock. A page-table update calls this with `gpuvm_unique` held,
    /// so the tick must not take that lock.
    pub(crate) fn flush_tick(&self) {
        let _ = workqueue::flush_work::<TyrDrmDevice, TyrDrmDeviceData, { work_id::TICK }>(self);
    }

    /// Waits for the tick and sync-update workers to finish.
    ///
    /// Both block bounded. Not callable under the scheduler, CSG
    /// slot-manager or per-VM gpuvm mutexes, nor with a BO reservation
    /// lock held, nor from a reclaim worker, nor in a dma-fence
    /// signalling section. The per-group tiler OOM and sync wait workers
    /// are not flushed. The former re-check slot ownership and read the
    /// acknowledgment from the live interface under the scheduler mutex
    /// before writing to the firmware. Both can still queue a fresh
    /// tick after this returns, so callers gate the tick first.
    pub(crate) fn drain_sched_work(&self) {
        trace::pm_hw(trace::PmHwStep::DrainWorkBegin, 0);
        self.flush_tick();
        let _ =
            workqueue::flush_work::<TyrDrmDevice, TyrDrmDeviceData, { work_id::SYNC_UPD }>(self);
        trace::pm_hw(trace::PmHwStep::DrainWorkEnd, 0);
    }

    /// Re-arms the scheduler tick `delay` jiffies from now.
    ///
    /// If a periodic tick is already pending, `delay` is ignored:
    /// `queue_delayed_work_on` will not shorten an in-flight delay.
    /// To force an earlier tick, call `schedule_tick`
    /// directly.
    pub(crate) fn schedule_periodic_tick(tdev: &ARef<TyrDrmDevice>, delay: Jiffies) {
        tdev.enqueue_system_work(|| {
            let _ = workqueue::system_unbound()
                .enqueue_delayed::<ARef<TyrDrmDevice>, { work_id::PERIODIC_TICK }>(
                    tdev.clone(),
                    delay,
                );
        });
    }

    /// Arms the syncwait poll `SYNCWAIT_POLL_MS` from now. A pending poll
    /// keeps its deadline.
    pub(crate) fn schedule_syncwait_poll(tdev: &ARef<TyrDrmDevice>) {
        tdev.enqueue_system_work(|| {
            let _ = workqueue::system_freezable_power_efficient()
                .enqueue_delayed::<ARef<TyrDrmDevice>, { work_id::SYNCWAIT_POLL }>(
                    tdev.clone(),
                    msecs_to_jiffies(SYNCWAIT_POLL_MS),
                );
        });
    }

    /// Arms the firmware ping watchdog `PING_INTERVAL_MS` from now.
    ///
    /// Called at global-interface enable and re-arm, so the watchdog only
    /// runs while the firmware interface is live.
    pub(crate) fn arm_fw_ping(tdev: &ARef<TyrDrmDevice>) {
        tdev.enqueue_system_work(|| {
            let _ = workqueue::system_unbound()
                .enqueue_delayed::<ARef<TyrDrmDevice>, { work_id::FW_PING }>(
                    tdev.clone(),
                    msecs_to_jiffies(PING_INTERVAL_MS),
                );
        });
    }

    /// Cancels the firmware ping watchdog and waits for an in-flight ping.
    ///
    /// Called before the firmware is halted for a suspend, a reset or
    /// unbind so no ping reaches a stopped MCU. Must run in process
    /// context.
    pub(crate) fn cancel_fw_ping(&self) {
        let _ = self.fw_ping_work.cancel_sync();
    }

    /// Cancels the pending periodic tick and waits for an in-flight one.
    /// Must run in process context.
    pub(crate) fn cancel_periodic_tick(&self) {
        let _ = self.periodic_tick_work.cancel_sync();
    }

    /// Stops the gated work items and waits for the in-flight runs.
    ///
    /// The gate is shut and released before the cancels, since a running
    /// ping re-arms itself under the gate. Must run in process context.
    /// Same lock rules as `drain_sched_work`.
    pub(crate) fn stop_system_work(&self) {
        *self.system_work_closed.lock() = true;
        let _ = self.tick_work.cancel_sync();
        let _ = self.sync_upd_work.cancel_sync();
        let _ = self.periodic_tick_work.cancel_sync();
        let _ = self.syncwait_poll_work.cancel_sync();
        self.cancel_fw_ping();
    }

    /// Defers a failed unmap to a later retry.
    pub(crate) fn defer_unmap(tdev: &ARef<TyrDrmDevice>, mapping: DeadMapping) {
        if push_dead_mapping(&tdev.dead_mappings, mapping).is_err() {
            return;
        }
        // A reset may have released the address space since the unmap failed.
        Self::schedule_dead_mappings(tdev);
    }

    /// Retries the dead mappings on the cleanup workqueue and releases the mappings kept for a
    /// failed flush, after a reset, resume or L2 power-off that may have released their address
    /// spaces or cleared `Mmu::flush_owed`.
    pub(crate) fn schedule_dead_mappings(tdev: &ARef<TyrDrmDevice>) {
        let _ = cleanup::enqueue::<ARef<TyrDrmDevice>, { work_id::DEAD_MAPPINGS }>(tdev.clone());
    }

    /// Retries the dead mappings inline at unbind, after their address spaces are released. A
    /// queued retry would hold a device reference and delay the release of the clocks the device
    /// data owns.
    pub(crate) fn unbind_dead_mappings(&self) {
        let _ = self.dead_mapping_work.cancel_sync();
        self.retry_dead_mappings();
    }

    /// Retries each dead mapping, keeping those that need another retry. A retry or its drop
    /// can take the lock, so the retries run on a private batch.
    fn retry_dead_mappings(&self) {
        let mut batch = core::mem::take(&mut *self.dead_mappings.lock());
        batch.kernel_bos.retain(|cleanup| cleanup.retry_unmap());
        let mut blocked = List::new();
        while let Some(exec) = batch.vms.pop_front() {
            if exec.unmap_all().is_err() {
                blocked.push_back(exec);
            }
        }
        batch.vms = blocked;
        let mut raced = core::mem::replace(&mut *self.dead_mappings.lock(), batch);
        self.dead_mappings.lock().vms.push_all_back(&mut raced.vms);
        for cleanup in raced.kernel_bos {
            let _ = push_dead_mapping(&self.dead_mappings, DeadMapping::KernelBo(cleanup));
        }
    }

    /// Waits for unbind to halt the firmware and evict the resident groups if
    /// unbind has stopped the tick. The halt waits for driver workers and PM
    /// callbacks, so callers must not run in them or hold a lock it takes.
    pub(crate) fn wait_unbind_halt(&self) {
        let closed = *self.system_work_closed.lock();
        if closed {
            self.unbind_halted.wait_for_completion();
        }
    }

    /// Cancels the periodic heap-state dump and waits for an in-flight run.
    ///
    /// Must run in process context, after `stop_system_work` has stopped the
    /// tick that arms the dump. Downstream-only debug aid; not for upstream.
    fn cancel_heap_dump(&self) {
        let _ = self.heap_dump_work.cancel_sync();
    }

    /// Arms the periodic heap-state dump `delay` jiffies from now. A pending
    /// dump keeps its deadline.
    ///
    /// Downstream-only debug aid; not for upstream.
    fn schedule_heap_dump(tdev: &ARef<TyrDrmDevice>, delay: Jiffies) {
        let _ = workqueue::system_unbound()
            .enqueue_delayed::<ARef<TyrDrmDevice>, { work_id::HEAP_DUMP }>(tdev.clone(), delay);
    }
}

impl_has_dma_fence_work! {
    impl HasDmaFenceWork<TyrDrmDevice, { work_id::TICK }> for TyrDrmDeviceData { self.tick_work }
}

kernel::impl_has_work! {
    impl HasWork<TyrDrmDevice, { work_id::SYNC_UPD }> for TyrDrmDeviceData { self.sync_upd_work }
}

impl_has_delayed_work! {
    impl HasDelayedWork<TyrDrmDevice, { work_id::PERIODIC_TICK }> for TyrDrmDeviceData { self.periodic_tick_work }
}

kernel::impl_has_work! {
    impl HasWork<TyrDrmDevice, { work_id::DEAD_MAPPINGS }> for TyrDrmDeviceData { self.dead_mapping_work }
}

impl_has_delayed_work! {
    impl HasDelayedWork<TyrDrmDevice, { work_id::FW_PING }> for TyrDrmDeviceData { self.fw_ping_work }
}

impl_has_delayed_work! {
    impl HasDelayedWork<TyrDrmDevice, { work_id::SYNCWAIT_POLL }> for TyrDrmDeviceData { self.syncwait_poll_work }
}

impl_has_delayed_work! {
    impl HasDelayedWork<TyrDrmDevice, { work_id::HEAP_DUMP }> for TyrDrmDeviceData { self.heap_dump_work }
}

impl DmaFenceWorkItem<{ work_id::TICK }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("tick_work"));
        if trace::heap_dump_enabled() {
            Self::schedule_heap_dump(&this, msecs_to_jiffies(HEAP_DUMP_INTERVAL_MS));
        }

        if let Err(err) = crate::sched::tick::tick_step(&this) {
            pr_err!("tick_step failed: {:?}\n", err);
        }
    }
}

impl WorkItem<{ work_id::SYNC_UPD }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    /// Drains the completions, then re-evaluates the wait list.
    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("sync_upd_work"));
        let tdev = &*this;

        // Reset the dedup gate before reading any state so a
        // SYNC_UPDATE that fires after the snapshot re-arms the worker
        // for the next pass; clearing at the end would silently drop
        // IRQs racing the snapshot.
        let _ = tdev.sync_upd_pending.xchg(false, Full);

        Scheduler::drain_resident_queue_completions(tdev);

        // SAFETY: `stop_system_work` cancels this worker and shuts its gate
        // before the device unbinds, both at unbind and on a failed probe.
        let dev = unsafe { tdev.as_ref().as_bound() };
        Self::evaluate_syncwaits(&this, dev, None);
    }
}

impl TyrDrmDeviceData {
    /// Re-evaluates the wait list in three phases: snapshot under the
    /// scheduler mutex, evaluate without it (so gpuvm_unique and dma_resv_lock
    /// stay outside the mutex), then apply, re-validating against the live wait
    /// list before promoting groups.
    ///
    /// With `only`, evaluates just that group and waits for the locks of its
    /// client. Otherwise leaves each evaluation that needs such a lock to the
    /// sync wait worker of the group.
    pub(crate) fn evaluate_syncwaits(
        this: &ARef<TyrDrmDevice>,
        dev: &Device<Bound>,
        only: Option<&Arc<Group>>,
    ) {
        let tdev = &**this;

        let (snapshot, waiting) = tdev
            .with_locked_scheduler(|sched| {
                Ok((
                    sched.collect_syncwait_candidates(only),
                    sched.has_waiting_groups(),
                ))
            })
            .unwrap_or_default();
        // Test the list, not the snapshot, so a failed allocation still
        // reaches the poll re-arm below.
        if !waiting {
            return;
        }

        let results = Scheduler::evaluate_syncwait_candidates(dev, snapshot, only.is_some());

        let (tick, poll) = tdev
            .with_locked_scheduler(|sched| {
                let tick = sched.apply_syncwait_results(tdev, &results);
                Ok((tick, sched.needs_syncwait_poll()))
            })
            .unwrap_or((SubmitTick::None, false));
        drop(results);

        tick.dispatch(this);
        if poll {
            Self::schedule_syncwait_poll(this);
        }
    }
}

impl WorkItem<{ work_id::PERIODIC_TICK }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("periodic_tick_work"));
        Self::schedule_tick(&this);
    }
}

impl WorkItem<{ work_id::SYNCWAIT_POLL }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("syncwait_poll_work"));
        Self::schedule_sync_upd(&this);
    }
}

impl WorkItem<{ work_id::DEAD_MAPPINGS }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        this.mmu.release_removed();
        this.retry_dead_mappings();
    }
}

impl WorkItem<{ work_id::HEAP_DUMP }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        trace::work_run(c_str!("heap_dump_work"));
        let tdev = &*this;

        if !trace::heap_dump_enabled() {
            return;
        }

        // Preallocate the snapshot buffer before taking any lock so the
        // under-lock walk in `collect_heap_pools_for_trace` only bumps
        // refcounts and never reclaims. The scheduler mutex is also held
        // inside the tick worker's dma-fence signalling section, so an
        // allocation under it would close a circular lock dependency.
        let Ok(mut groups) = KVec::with_capacity(HEAP_DUMP_MAX_GROUPS, GFP_KERNEL) else {
            Self::schedule_heap_dump(&this, msecs_to_jiffies(HEAP_DUMP_INTERVAL_MS));
            return;
        };

        let _ = tdev.with_locked_scheduler(|sched| {
            sched.collect_heap_pools_for_trace(tdev, &mut groups);
            Ok(())
        });

        Scheduler::dump_heap_pools_for_trace(&groups);

        Self::schedule_heap_dump(&this, msecs_to_jiffies(HEAP_DUMP_INTERVAL_MS));
    }
}
impl WorkItem<{ work_id::FW_PING }> for TyrDrmDeviceData {
    type Pointer = ARef<TyrDrmDevice>;

    fn run(this: Self::Pointer) {
        let tdev = &*this;

        // A reset is in progress and owns the firmware interface, so skip
        // the ping and the re-arm. The reset path re-arms the watchdog
        // when it re-enables the global interface.
        if tdev.reset.in_progress() {
            trace::fw_ping(trace::FwPingEvent::SkipReset, 0);
            return;
        }

        // The device is runtime suspended (or a transition is in flight),
        // so the clocks are gated and the firmware MMIO is unreachable.
        // The resume path re-arms the watchdog.
        if !tdev.pm_active() {
            trace::fw_ping(trace::FwPingEvent::SkipInactive, 0);
            return;
        }

        let mut armed = tdev.fail_ping_count.load(Relaxed);
        while armed > 0 {
            match tdev.fail_ping_count.cmpxchg(armed, armed - 1, Relaxed) {
                Ok(_) => {
                    dev_info!(tdev.pdev.as_ref(), "debug: injecting ping failure\n");
                    tdev.reset.schedule();
                    return;
                }
                Err(current) => armed = current,
            }
        }

        let ping_res = tdev.fw.ping(PING_TIMEOUT_MS);
        trace::fw_ping(
            trace::FwPingEvent::Result,
            ping_res.as_ref().err().map_or(0, |e| e.to_errno()),
        );
        if ping_res.is_err() {
            dev_err!(tdev.pdev.as_ref(), "FW ping timeout, scheduling a reset\n");
            trace::reset_request(trace::ResetReason::FwPingTimeout);
            tdev.reset.schedule();
            return;
        }

        Self::arm_fw_ping(&this);
    }
}

kernel::of_device_table!(
    OF_TABLE,
    MODULE_OF_TABLE,
    <TyrPlatformDriverData as platform::Driver>::IdInfo,
    [
        (
            of::DeviceId::new(c"mediatek,mt8196-mali"),
            SocData {
                asn_hash: Some([0xb, 0xe, 0x0]),
            }
        ),
        (
            of::DeviceId::new(c"rockchip,rk3588-mali"),
            SocData { asn_hash: None }
        ),
        (
            of::DeviceId::new(c"arm,mali-valhall-csf"),
            SocData { asn_hash: None }
        )
    ]
);

struct ProfilingAttr;

impl DeviceAttribute for ProfilingAttr {
    const NAME: &'static CStr = c"profiling";

    fn show(dev: &device::Device<Bound>, writer: &mut Formatter<'_>) -> Result {
        let data = dev.drvdata::<TyrPlatformDriverData>()?;
        writeln!(writer, "{}", data.device.profile_mask())?;
        Ok(())
    }

    fn store(dev: &device::Device<Bound>, buf: &CStr) -> Result {
        let data = dev.drvdata::<TyrPlatformDriverData>()?;
        let mut value = 0;
        // SAFETY: `buf` is a NUL-terminated string that outlives the call, and
        // `value` is a live `u32` that `kstrtouint()` may write.
        to_result(unsafe { bindings::kstrtouint(buf.as_char_ptr(), 0, &mut value) })?;
        if value & !(DEVICE_PROFILING_CYCLES | DEVICE_PROFILING_TIMESTAMP) != 0 {
            return Err(EINVAL);
        }
        data.device.set_profile_mask(value);
        Ok(())
    }
}

kernel::device_attribute_groups!(TYR_GROUPS, [ProfilingAttr]);

/// Halts the GPU after a failed probe, before the device data drops.
fn halt_failed_probe(dev: &device::Device<Bound>, tdev: &TyrDrmDeviceData) {
    tdev.fw.stop_mcu();
    tdev.mmu.suspend();
    tdev.hw_ops.power_off_or_reset(dev, &tdev.iomem);
    mmu::unbind(&tdev.mmu);
}

impl TyrPlatformDriverData {
    fn new(pdev: &platform::Device<Core>, info: Option<&SocData>) -> Result<Self> {
        let core_clk = Clk::get(pdev.as_ref(), None)?;
        let stacks_clk = OptionalClk::get(pdev.as_ref(), Some(c"stacks"))?;
        let coregroup_clk = OptionalClk::get(pdev.as_ref(), Some(c"coregroup"))?;

        let mut clks = Clocks {
            core: core_clk,
            stacks: stacks_clk,
            coregroup: coregroup_clk,
            gated: true,
        };
        clks.ungate()?;

        pm::attach_domains(pdev.as_ref(), pm::DomainAttachFlags::DEV_LINK_ON)?;

        match regulator::devm_enable_optional(pdev.as_ref(), c"mali") {
            Ok(()) => {}
            Err(e) if e == ENODEV => {}
            Err(e) => return Err(e),
        }

        let request = pdev.io_request_by_index(0).ok_or(ENODEV)?;
        let mmio_phys_addr = request.start();
        let iomem = Arc::pin_init(request.iomap_sized::<SZ_2M>(), GFP_KERNEL)?;

        let coherent = pdev.as_ref().dma_coherent();
        let coherency = gpu::select_coherency(pdev.as_ref(), &iomem, coherent)?;
        let soc_data = info.copied().unwrap_or_default();

        let hw_ops = HwOps::bind(pdev.as_ref(), &iomem)?;
        hw_ops.reset(pdev.as_ref(), &iomem, coherency, soc_data)?;

        let power_iomem = iomem.clone();
        let power_guard = ScopeGuard::new(move || {
            let _ = hw_ops.l2_power_off(pdev.as_ref(), &power_iomem);
        });

        let pwr_irq = match hw_ops {
            HwOps::V14 { .. } => Some(KBox::pin_init(IrqSlot::new(), GFP_KERNEL)?),
            HwOps::V10 => None,
        };

        let gpu_info = GpuInfo::new(pdev.as_ref(), &iomem, coherency)?;
        gpu_info.log(pdev.as_ref());
        gpu_info.check_l2_line_size(pdev.as_ref())?;

        let pa_bits = MMU_FEATURES::from_raw(gpu_info.mmu_features)
            .pa_bits()
            .get();
        // SAFETY: No concurrent DMA allocations or mappings can be made because
        // the device is still being probed and therefore isn't being used by
        // other threads of execution.
        unsafe {
            pdev.dma_set_max_seg_size(u32::MAX);
            pdev.dma_set_mask_and_coherent(DmaMask::try_new(pa_bits)?)?;
        }

        dev_info!(pdev, "dma_coherent = {}\n", coherent);

        let uninit_ddev = UnregisteredDevice::<TyrDrmDriver>::new(pdev.as_ref())?;

        let platform: ARef<platform::Device> = pdev.into();
        let reset = reset::ResetHandle::new(platform.clone(), iomem.clone())?;

        let mmu = Mmu::new(pdev, iomem.as_arc_borrow(), &gpu_info, reset.clone())?;

        let firmware = Firmware::new(
            pdev,
            iomem.clone(),
            &uninit_ddev,
            mmu.as_arc_borrow(),
            &gpu_info,
            coherent,
        )?;

        let wq = Arc::new(
            DmaFenceWorkqueue::new_unbound(c"tyr-dma-fence")?,
            GFP_KERNEL,
        )?;

        let sched_wq = Arc::new(DmaFenceWorkqueue::new_unbound(c"tyr-sched")?, GFP_KERNEL)?;

        let term_wq = DmaFenceWorkqueue::new_unbound(c"tyr-group-term")?;

        let heap_alloc_wq = Queue::new_unbound().build(c"tyr-heap-alloc")?;

        let csg_slot_ops = CsgSlotOps::new(firmware.clone())?;
        let csg_slot_manager = SlotManager::<CsgSlotOps, MAX_CSGS>::new(csg_slot_ops, MAX_CSGS)?;

        let devfreq_data = Arc::pin_init(TyrDevfreqData::new(), GFP_KERNEL)?;

        let probe_gate = ProbeGate::new()?;
        let probe_guard = ScopeGuard::new_with_data(probe_gate.clone(), |gate| {
            gate.finish(ProbeState::Failed);
        });

        let user_mmio = mmap::UserMmio::new()?;

        // Nothing may fail between this and `reg_guard`, or the page tables of a
        // stuck address space are freed while the GPU can still walk them.
        firmware.activate_vm(pdev.as_ref(), hw_ops, &mmu)?;

        // The clocks move into the data below.
        power_guard.dismiss();

        let data = try_pin_init!(TyrDrmDeviceData {
                clks <- new_mutex!(clks),
                pdev: platform.clone(),
                mmu,
                mmu_irq <- IrqSlot::new(),
                job_irq <- IrqSlot::new(),
                gpu_irq <- IrqSlot::new(),
                pwr_irq,
                iomem: iomem.clone(),
                mmio_phys_addr,
                coherent,
                coherency,
                soc_data,
                hw_ops,
                fw: firmware,
                wq,
                sched_wq,
                term_wq,
                heap_alloc_wq,
                reset,
                gpu_info,
                csif_info <- new_mutex!(gpu::CsifInfo::default()),
                sched <- new_mutex!(SchedulerState::Disabled),
                sched_suspended: Atomic::new(false),
                might_have_idle_groups: Atomic::new(false),
                waiting_groups: Atomic::new(false),
                skipped_sync_updates: Atomic::new(0),
                csg_slot_manager <- new_mutex!(csg_slot_manager),
                fw_events: Atomic::new(0),
                tick_work <- new_dma_fence_work!("TyrDrmDeviceData::tick_work"),
                sync_upd_work <- kernel::new_work!("TyrDrmDeviceData::sync_upd_work"),
                sync_upd_pending: AtomicFlag::new(false),
                periodic_tick_work <- kernel::new_delayed_work!("TyrDrmDeviceData::periodic_tick_work"),
                fw_ping_work <- kernel::new_delayed_work!("TyrDrmDeviceData::fw_ping_work"),
                syncwait_poll_work <- kernel::new_delayed_work!("TyrDrmDeviceData::syncwait_poll_work"),
                system_work_closed <- new_spinlock!(false),
                unbind_halted <- Completion::new(),
                dead_mappings <- new_mutex!(DeadMappings::default()),
                dead_mapping_work <- kernel::new_work!("TyrDrmDeviceData::dead_mapping_work"),
                fail_ping_count: Atomic::new(0),
                profile_mask: Atomic::new(0),
                max_freq: Atomic::new(0),
                devfreq_data,
                pm: SetOnce::new(),
                reclaim: SetOnce::new(),
                pm_powered_down: Atomic::new(false),
                unbinding: Atomic::new(false),
                unusable: Atomic::new(false),
                probe_gate,
                user_mmio <- new_mutex!(user_mmio),
                heap_dump_work <- kernel::new_delayed_work!("TyrDrmDeviceData::heap_dump_work"),
                #[cfg(CONFIG_DEBUG_FS)]
                gem_registry <- GemRegistry::new(),
                #[cfg(CONFIG_DEBUG_FS)]
                vm_registry <- VmRegistry::new(),
                _live: cleanup::LiveDevice::new(),
        });

        if cfg!(CONFIG_TRANSPARENT_HUGEPAGE) {
            match uninit_ddev.create_huge_mnt(c"within_size") {
                Ok(()) => dev_info!(pdev, "Using transparent huge pages.\n"),
                Err(e) => dev_warn!(pdev, "Can't use transparent huge pages: {:?}\n", e),
            }
        }

        let ddev = ARef::from(&*uninit_ddev);
        let reg_guard = ScopeGuard::new(|| {
            if let Some(data) = ddev.data() {
                halt_failed_probe(pdev.as_ref(), data);
            }
        });

        // SAFETY: `unbind` drops the registration, and a failed probe drops it
        // when this function returns. Both happen before `pdev` releases its
        // devres resources.
        let registration = unsafe { Registration::new(pdev.as_ref(), uninit_ddev, data, 0)? };
        let tdev: ARef<TyrDrmDevice> = registration.device().into();
        let drm_registration = KBox::pin_init(new_mutex!(Some(registration)), GFP_KERNEL)?;

        let hw_guard = ScopeGuard::new(|| {
            tdev.stop_system_work();
            tdev.cancel_heap_dump();
            halt_failed_probe(pdev.as_ref(), &tdev);
            tdev.unbind_dead_mappings();
            tdev.unbind_halted.complete_all();
        });
        reg_guard.dismiss();

        // Devres drops this reference after the entries below that hold the device.
        devres::register(pdev.as_ref(), tdev.clone(), GFP_KERNEL)?;

        tdev.reset
            .set_device(Devres::new(pdev.as_ref(), tdev.clone())?);

        let reclaim = Arc::pin_init(Reclaim::new(&tdev), GFP_KERNEL)?;
        let reclaim_res = Devres::new(pdev.as_ref(), reclaim.clone())?;
        if !tdev.reclaim.populate(reclaim_res) {
            return Err(EBUSY);
        }

        let shrinker = KBox::pin_init(
            new_mutex!(Some(reclaim::register_shrinker(reclaim)?)),
            GFP_KERNEL,
        )?;

        let gpu_irq = Arc::pin_init(
            gpu::irq::gpu_irq_init(tdev.clone(), pdev, tdev.iomem.clone())?,
            GFP_KERNEL,
        )?;
        tdev.gpu_irq.publish(Devres::new(pdev.as_ref(), gpu_irq)?);
        tdev.gpu_irq
            .reset_resume(&tdev.iomem, gpu::irq::gpu_irq_enable);

        if let Some(pwr_irq) = &tdev.pwr_irq {
            let reg = Arc::pin_init(
                pwr::pwr_irq_init(tdev.clone(), pdev, tdev.iomem.clone())?,
                GFP_KERNEL,
            )?;
            pwr_irq.publish(Devres::new(pdev.as_ref(), reg)?);
            pwr_irq.reset_resume(&tdev.iomem, pwr::pwr_irq_enable);
        }

        let mmu_irq = Arc::pin_init(
            mmu_irq_init(
                tdev.clone(),
                pdev,
                tdev.iomem.clone(),
                tdev.mmu.fault_mask.clone(),
            )?,
            GFP_KERNEL,
        )?;
        tdev.mmu_irq.publish(Devres::new(pdev.as_ref(), mmu_irq)?);
        tdev.mmu_irq
            .reset_resume(&tdev.iomem, |io| tdev.mmu.enable_irq(io));

        let job_irq = Arc::pin_init(
            job_irq_init(tdev.clone(), pdev, tdev.iomem.clone(), tdev.fw.irq_state())?,
            GFP_KERNEL,
        )?;
        tdev.job_irq.publish(Devres::new(pdev.as_ref(), job_irq)?);
        tdev.job_irq.reset_resume(&tdev.iomem, job_irq_enable);

        let devfreq_registration = devfreq::init(&tdev, pdev.as_ref())?;
        let devfreq_registration = Arc::pin_init(new_mutex!(devfreq_registration), GFP_KERNEL)?;

        tdev.fw.boot()?;
        tdev.fw
            .wait_ready(1000)
            .inspect_err(|_| pr_err!("Timed out waiting for firmware to be ready.\n"))?;
        tdev.fw.enable_global_interface(&tdev)?;

        let scheduler = Scheduler::init(&tdev)?;
        tdev.sched.lock().enable(scheduler);

        let mut pm_configs = KVec::<PMConfig>::with_capacity(1, GFP_KERNEL)?;
        pm_configs.push(PMConfig::AutoSuspendDelay(AUTOSUSPEND_DELAY_MS), GFP_KERNEL)?;

        let pm_registration = pm::Registration::<TyrPmOps>::new(
            pdev.as_ref(),
            None,
            Some(pm_configs),
            Some(devfreq_registration.clone()),
        )?;
        let pm = pm_registration.ctx().clone();

        // The device is already powered, so runtime PM starts resumed.
        pm.enable(RuntimePMState::RESUMED)?;

        drop(pm.get(PMProfile::new().auto())?);

        if !tdev.pm.populate(pm) {
            return Err(EBUSY);
        }

        tdev.reset.set_ready();

        TyrDrmDeviceData::schedule_tick(&tdev);

        #[cfg(CONFIG_DEBUG_FS)]
        {
            tdev.fw.register_gems(tdev.gem_registry());
            tdev.fw.register_vm(tdev.vm_registry());
            tdev.debugfs_add_file::<GemsFile>();
            tdev.debugfs_add_file::<GpuvasFile>();
            tdev.debugfs_add_attribute::<ShrinkAttr>(c"shrink");
        }

        #[cfg(CONFIG_DEBUG_FS)]
        let debugfs = TyrDebugfs::new(tdev.clone())?;

        // We need this to be dev_info!() because dev_dbg!() does not work at
        // all in Rust for now, and we need to see whether probe succeeded.
        dev_info!(pdev, "Tyr initialized correctly.\n");
        hw_guard.dismiss();
        probe_guard.dismiss().finish(ProbeState::Ready);
        Ok(TyrPlatformDriverData {
            shrinker,
            devfreq_registration,
            pm: pm_registration,
            #[cfg(CONFIG_DEBUG_FS)]
            _debugfs: debugfs,
            drm_registration,
            device: tdev,
        })
    }
}

impl platform::Driver for TyrPlatformDriverData {
    type IdInfo = SocData;
    const OF_ID_TABLE: Option<of::IdTable<Self::IdInfo>> = Some(&OF_TABLE);
    const PM_OPS: Option<&'static bindings::dev_pm_ops> = Some(&PMContext::<TyrPmOps>::PM_OPS);
    const DEV_GROUPS: Option<&'static dyn AttributeGroups> = Some(&TYR_GROUPS);

    fn probe(
        pdev: &platform::Device<Core>,
        info: Option<&Self::IdInfo>,
    ) -> impl PinInit<Self, Error> {
        // A failed driver data allocation gets no unbind, so bring the device
        // up only once the allocation has succeeded.
        pin_init_scope(move || Ok(Self::new(pdev, info)))
    }

    fn unbind(pdev: &platform::Device<Core>, this: Pin<&Self>) {
        // Free the shrinker first, so the scans in flight finish before any
        // teardown.
        drop(this.shrinker.lock().take());
        // Runtime PM outlives unbind, so refuse resumes before the rest of
        // the teardown.
        this.device.set_unbinding();
        this.device.stop_system_work();
        this.device.cancel_heap_dump();
        this.device.reset.unbind();
        drop(this.devfreq_registration.lock().take());
        Self::suspend_at_unbind(pdev, this);
        let _ = this.device.with_locked_scheduler(|sched| {
            this.device.mark_unusable();
            sched.fail_all_groups(&this.device);
            Ok(())
        });
        this.device.unbind_halted.complete_all();
        // An ioctl in flight can wait for the halt above, so unplug only now.
        let reg = this.drm_registration.lock().take();
        drop(reg);
        // The workers that enqueue on this queue are drained and their
        // gates reject later runs, so the queue stays empty from here.
        this.device.heap_alloc_wq.flush();
        // Let the queued terminations hand their groups to the cleanup
        // workqueue before the module can exit.
        this.device.term_wq.flush();
    }
}

// We need to retain the name "panthor" to achieve drop-in compatibility with
// the C driver in the userspace stack.
//
// Version history:
// - 1.0 - initial interface
// - 1.1 - adds DEV_QUERY_TIMESTAMP_INFO query
// - 1.2 - adds DEV_QUERY_GROUP_PRIORITIES_INFO query
//       - adds PANTHOR_GROUP_PRIORITY_REALTIME priority
// - 1.3 - adds DRM_PANTHOR_GROUP_STATE_INNOCENT flag
// - 1.4 - adds DRM_IOCTL_PANTHOR_BO_SET_LABEL ioctl
// - 1.5 - adds DRM_PANTHOR_SET_USER_MMIO_OFFSET ioctl
// - 1.6 - enables GLB_COUNTER_EN
// - 1.7 - adds DRM_PANTHOR_BO_WB_MMAP flag
//       - adds DRM_IOCTL_PANTHOR_BO_SYNC ioctl
//       - adds DRM_IOCTL_PANTHOR_BO_QUERY_INFO ioctl
//       - adds drm_panthor_gpu_info::selected_coherency
// - 1.8 - extends DEV_QUERY_TIMESTAMP_INFO with flags
const INFO: drm::DriverInfo = drm::DriverInfo {
    major: 1,
    minor: 8,
    patchlevel: 0,
    name: c"panthor",
    desc: c"ARM Mali Tyr DRM driver",
};

#[vtable]
impl drm::Driver for TyrDrmDriver {
    type Data = TyrDrmDeviceData;
    type File = TyrDrmFileData;
    type Object<R: drm::DeviceContext> = drm::gem::shmem::Object<BoData>;

    const INFO: drm::DriverInfo = INFO;

    kernel::declare_drm_ioctls! {
        (PANTHOR_DEV_QUERY, drm_panthor_dev_query, ioctl::RENDER_ALLOW, TyrDrmFileData::dev_query),
        (PANTHOR_VM_CREATE, drm_panthor_vm_create, ioctl::RENDER_ALLOW, TyrDrmFileData::vm_create),
        (PANTHOR_VM_DESTROY, drm_panthor_vm_destroy, ioctl::RENDER_ALLOW, TyrDrmFileData::vm_destroy),
        (PANTHOR_VM_BIND, drm_panthor_vm_bind, ioctl::RENDER_ALLOW, TyrDrmFileData::vm_bind),
        (PANTHOR_VM_GET_STATE, drm_panthor_vm_get_state, ioctl::RENDER_ALLOW, TyrDrmFileData::vm_get_state),
        (PANTHOR_BO_CREATE, drm_panthor_bo_create, ioctl::RENDER_ALLOW, TyrDrmFileData::bo_create),
        (PANTHOR_BO_MMAP_OFFSET, drm_panthor_bo_mmap_offset, ioctl::RENDER_ALLOW, TyrDrmFileData::bo_mmap_offset),
        (PANTHOR_GROUP_CREATE, drm_panthor_group_create, ioctl::RENDER_ALLOW, TyrDrmFileData::group_create),
        (PANTHOR_GROUP_DESTROY, drm_panthor_group_destroy, ioctl::RENDER_ALLOW, TyrDrmFileData::group_destroy),
        (PANTHOR_GROUP_SUBMIT, drm_panthor_group_submit, ioctl::RENDER_ALLOW, TyrDrmFileData::group_submit),
        (PANTHOR_GROUP_GET_STATE, drm_panthor_group_get_state, ioctl::RENDER_ALLOW, TyrDrmFileData::group_get_state),
        (PANTHOR_TILER_HEAP_CREATE, drm_panthor_tiler_heap_create, ioctl::RENDER_ALLOW, TyrDrmFileData::heap_create),
        (PANTHOR_TILER_HEAP_DESTROY, drm_panthor_tiler_heap_destroy, ioctl::RENDER_ALLOW, TyrDrmFileData::heap_destroy),
        (PANTHOR_BO_SET_LABEL, drm_panthor_bo_set_label, ioctl::RENDER_ALLOW, TyrDrmFileData::bo_set_label),
        (PANTHOR_SET_USER_MMIO_OFFSET, drm_panthor_set_user_mmio_offset, ioctl::RENDER_ALLOW, TyrDrmFileData::set_user_mmio_offset),
        (PANTHOR_BO_SYNC, drm_panthor_bo_sync, ioctl::RENDER_ALLOW, TyrDrmFileData::bo_sync),
        (PANTHOR_BO_QUERY_INFO, drm_panthor_bo_query_info, ioctl::RENDER_ALLOW, TyrDrmFileData::bo_query_info),
    }

    fn mmap(
        device: &TyrDrmDevice,
        file: &drm::File<TyrDrmFileData>,
        vma: &kernel::mm::virt::VmaNew,
    ) -> Option<Result>
    where
        Self: Sized,
    {
        crate::mmap::mmap(device, &file.inner(), vma)
    }

    fn show_fdinfo(
        device: &TyrDrmDevice,
        printer: &drm::printer::Printer,
        file: &drm::File<TyrDrmFileData>,
    ) where
        Self: Sized,
    {
        use kernel::drm::printer::drm_printf;

        let inner = file.inner();
        let profile_mask = device.profile_mask();

        if profile_mask & DEVICE_PROFILING_ALL != 0 {
            inner.gather_group_samples();
        }

        let stats = inner.stats_snapshot();

        if profile_mask & DEVICE_PROFILING_TIMESTAMP != 0 {
            if let Some(rate) = arch_timer_get_rate().and_then(NonZero::new) {
                let nsec_per_sec = NSEC_PER_SEC as u64;
                let (secs, rem) = div_u64_rem(stats.time, rate);
                let (frac, frac_rem) = div_u64_rem(u64::from(rem) * nsec_per_sec, rate);
                let ns = secs
                    .saturating_mul(nsec_per_sec)
                    .saturating_add(frac + u64::from(frac_rem != 0));
                drm_printf!(printer, "drm-engine-panthor:\t{} ns\n", ns);
            }
        }

        if profile_mask & DEVICE_PROFILING_CYCLES != 0 {
            drm_printf!(printer, "drm-cycles-panthor:\t{}\n", stats.cycles);
        }

        drm_printf!(printer, "drm-maxfreq-panthor:\t{} Hz\n", device.max_freq());
        drm_printf!(
            printer,
            "drm-curfreq-panthor:\t{} Hz\n",
            devfreq::cur_freq(device)
        );

        let mem = inner.gather_mem_info();
        printer.fdinfo_print_size(c"panthor", c"resident", c"memory", mem.resident);
        printer.fdinfo_print_size(c"panthor", c"active", c"memory", mem.active);
        file.show_memory_stats(printer);
    }
}

pub(crate) struct Clocks {
    pub(crate) core: Clk,
    stacks: OptionalClk,
    coregroup: OptionalClk,
    /// Whether the clocks are currently gated by runtime suspend.
    gated: bool,
}

impl Clocks {
    /// Disables and unprepares the clocks for runtime suspend.
    pub(crate) fn gate(&mut self) {
        if self.gated {
            return;
        }
        self.coregroup.disable_unprepare();
        self.stacks.disable_unprepare();
        self.core.disable_unprepare();
        self.gated = true;
    }

    /// Re-enables the clocks on runtime resume.
    pub(crate) fn ungate(&mut self) -> Result {
        if !self.gated {
            return Ok(());
        }
        let clks: [&Clk; 3] = [&self.core, &self.stacks, &self.coregroup];
        for (i, clk) in clks.iter().enumerate() {
            if let Err(e) = clk.prepare_enable() {
                for prev in clks[..i].iter().rev() {
                    prev.disable_unprepare();
                }
                return Err(e);
            }
        }
        self.gated = false;
        Ok(())
    }
}

impl Drop for Clocks {
    fn drop(&mut self) {
        if !self.gated {
            self.coregroup.disable_unprepare();
            self.stacks.disable_unprepare();
            self.core.disable_unprepare();
        }
    }
}
