// SPDX-License-Identifier: GPL-2.0 or MIT

//! Provides asynchronous reset handling for the Tyr DRM driver via `ResetHandle`
//! which runs reset work on a dedicated ordered workqueue and avoids duplicate
//! pending resets.
//!
//! # High-level Execution Flow
//!
//! ```text
//! +------+  schedule()  +---------+
//! | Idle |------------->| Pending |
//! +------+              +---------+
//!                            |
//!                            | reset_work()
//!                            v
//!                       +------------+
//!                       | InProgress |
//!                       +------------+
//!                         |      ^
//!          hardware reset |      | schedule()
//!                         v      |
//!                       +------------+
//!                       | Restarting |
//!                       +------------+
//!                            |
//!                            | reset done
//!                            v
//!                         +------+
//!                         | Idle |
//!                         +------+
//!
//! Teardown:
//!
//!   - Idle/Pending/InProgress/Restarting -> ShuttingDown
//! ```
//!
//! A worker that finishes in `InProgress` moves the state to `Pending`
//! and queues the next reset, at most once in a row.
//!
//! A readiness gate holds a request recorded during probe at `Pending`
//! until `set_ready` enqueues the worker.

use kernel::{
    device::{
        Bound,
        Device, //
    },
    devres::Devres,
    new_mutex,
    platform,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            AtomicType,
            Full,
            Relaxed,
            Release, //
        },
        Arc,
        Mutex, //
    },
    workqueue::{
        self,
        OwnedQueue,
        Queue,
        Work, //
    }, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData, //
    },
    gpu,
    mmu,
    pwr,
    sched::tick,
    trace, //
};

pub(crate) mod hw_gate;

use hw_gate::HwGate;

/// Lifecycle state of the reset worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
enum ResetState {
    /// No reset request exists.
    Idle = 0,
    /// A reset request is recorded and waiting to be claimed by the worker.
    Pending = 1,
    /// Worker or resume has claimed the request and is resetting the hardware,
    /// or another reset was requested while `Restarting`.
    InProgress = 2,
    /// Teardown has started and no new reset request may start.
    ShuttingDown = 3,
    /// The claimed reset is rebooting or reloading the firmware, or the worker
    /// is restarting the scheduler. A request recorded now returns the state
    /// to `InProgress`.
    Restarting = 4,
}

// SAFETY: `ResetState` and `i32` have the same size and alignment, and are
// round-trip transmutable.
unsafe impl AtomicType for ResetState {
    type Repr = i32;
}

/// What `Controller::record_request` did with a reset request.
struct RequestRecord {
    /// The reset path is open.
    ready: bool,
    /// A request is waiting for a worker to claim it.
    pending: bool,
    /// A reset already pending, or in progress before its hardware reset is
    /// done, absorbed this request. Downstream-only debug aid.
    coalesced: bool,
}

/// Resets the worker may run in a row before a tick has to run. With one, a
/// request made during a firmware reboot could not get its own reset before
/// a tick binds groups.
const MAX_RESETS_WITHOUT_TICK: u32 = 2;

/// Internal reset orchestrator that owns the state and work item.
#[pin_data]
struct Controller {
    pdev: ARef<platform::Device>,
    /// Mapped register space needed for reset operations.
    iomem: Arc<Devres<IoMem>>,
    /// DRM device reference, set once probe has created the device and
    /// revoked by devres at unbind. Resolving it through `Devres` keeps
    /// the back-reference from pinning the refcount cycle past unbind.
    #[pin]
    ddev: Mutex<Option<Devres<ARef<TyrDrmDevice>>>>,
    /// Lifecycle state of the reset worker.
    state: Atomic<ResetState>,
    /// Set once probe has finished bringing the device up. Requests
    /// recorded before that are held back until it is set.
    #[pin]
    ready: Mutex<bool>,
    /// Set from probe, or from the end of a runtime resume, until the next
    /// suspend or unbind. The GPU is powered while it is set.
    #[pin]
    resumed: Mutex<bool>,
    /// Gate closed around the reset so VM updates and address-space
    /// operations drain before the hardware is wiped.
    gate: Arc<HwGate>,
    /// Whether the worker's last reset queued another one. A claim by the
    /// resume path clears it.
    requeued: Atomic<bool>,
    /// Resets the worker has run since a tick last scheduled groups.
    resets_without_tick: Atomic<u32>,
    /// Work item backing async reset processing.
    #[pin]
    work: Work<Controller>,
}

kernel::impl_has_work! {
    impl HasWork<Controller> for Controller { self.work }
}

impl workqueue::WorkItem for Controller {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.reset_work();
    }
}

impl Controller {
    /// Creates an `Arc<Controller>` ready for use.
    fn new(pdev: ARef<platform::Device>, iomem: Arc<Devres<IoMem>>) -> Result<Arc<Self>> {
        let gate = Arc::pin_init(HwGate::new(), GFP_KERNEL)?;
        Arc::pin_init(
            try_pin_init!(Self {
                pdev,
                iomem,
                ddev <- new_mutex!(None),
                state: Atomic::new(ResetState::Idle),
                ready <- new_mutex!(false),
                resumed <- new_mutex!(true),
                gate,
                requeued: Atomic::new(false),
                resets_without_tick: Atomic::new(0),
                work <- kernel::new_work!("tyr::reset"),
            }),
            GFP_KERNEL,
        )
    }

    #[inline]
    fn try_change_state(&self, from: ResetState, to: ResetState) -> bool {
        self.state.cmpxchg(from, to, Full).is_ok()
    }

    #[inline]
    fn is_idle(&self) -> bool {
        self.state.load(Relaxed) == ResetState::Idle
    }

    #[inline]
    fn is_in_progress(&self) -> bool {
        matches!(
            self.state.load(Relaxed),
            ResetState::InProgress | ResetState::Restarting
        )
    }

    /// Returns whether a tick has to run before the next reset.
    fn tick_overdue(&self) -> bool {
        self.resets_without_tick.load(Relaxed) >= MAX_RESETS_WITHOUT_TICK
    }

    /// Records a reset request and returns whether the worker may run it.
    ///
    /// A request recorded before probe opens the reset path stays pending
    /// until `set_ready` enqueues a worker for it.
    fn record_request(&self) -> RequestRecord {
        let ready = self.ready.lock();
        // A request lands from Idle, or from Restarting as a request for
        // another reset. Restarting goes first, so a worker that finishes
        // between the two attempts cannot drop the request.
        let landed = self.try_change_state(ResetState::Restarting, ResetState::InProgress)
            || self.try_change_state(ResetState::Idle, ResetState::Pending);
        RequestRecord {
            ready: *ready,
            pending: self.state.load(Relaxed) == ResetState::Pending,
            coalesced: !landed,
        }
    }

    /// Opens the reset path and returns whether a request is waiting.
    ///
    /// Both this and `record_request` run under the `ready` lock. Either
    /// this call sees the recorded request, or the recording call sees the
    /// open path and queues a worker itself.
    fn set_ready(&self) -> bool {
        let mut ready = self.ready.lock();
        *ready = true;
        self.state.load(Relaxed) == ResetState::Pending
    }

    /// Marks the device resumed and returns whether a request is waiting.
    ///
    /// `schedule` records its request before it reads the mark under the
    /// same lock. Either this call sees the request, or `schedule` sees the
    /// mark and queues a worker itself.
    fn set_resumed(&self) -> bool {
        let mut resumed = self.resumed.lock();
        *resumed = true;
        self.state.load(Relaxed) == ResetState::Pending
    }

    fn is_resumed(&self) -> bool {
        *self.resumed.lock()
    }

    #[inline]
    fn claim_pending(&self) -> bool {
        self.try_change_state(ResetState::Pending, ResetState::InProgress)
    }

    /// Claims a pending request for a worker that holds no PM reference.
    fn claim_resumed(&self) -> bool {
        let resumed = self.resumed.lock();
        *resumed && self.claim_pending()
    }

    #[inline]
    fn finish_reset(&self) {
        let _ = self.try_change_state(ResetState::InProgress, ResetState::Idle);
    }

    /// Moves a claimed reset to `Restarting`, so a later request needs another
    /// reset.
    #[inline]
    fn begin_restart(&self) {
        let _ = self.try_change_state(ResetState::InProgress, ResetState::Restarting);
    }

    /// Ends a restart and returns whether a request is left pending.
    #[inline]
    fn finish_restart(&self, requeue: bool) -> bool {
        if self.try_change_state(ResetState::Restarting, ResetState::Idle) {
            false
        } else if requeue {
            self.try_change_state(ResetState::InProgress, ResetState::Pending)
        } else {
            let _ = self.try_change_state(ResetState::InProgress, ResetState::Idle);
            false
        }
    }

    fn begin_teardown(&self) {
        // Every other writer is an edge-checked CAS from a specific state.
        // After this store none of them matches, so the state is final and
        // no reset claim can succeed.
        self.state.store(ResetState::ShuttingDown, Release);
    }

    /// Resolves the DRM device backing this controller.
    ///
    /// Returns `None` before probe wires the reference and after unbind
    /// revokes it. The `ARef` is cloned out of the revocable guard so the
    /// guard's RCU read-side critical section does not span the worker's
    /// sleeps.
    fn device(&self) -> Option<ARef<TyrDrmDevice>> {
        let slot = self.ddev.lock();
        let guard = slot.as_ref()?.try_access()?;
        Some((*guard).clone())
    }

    /// Processes one scheduled reset request.
    ///
    /// If the pending reset cannot be claimed, the worker returns immediately.
    fn reset_work(self: &Arc<Self>) {
        let Some(tdev) = self.device() else {
            // There is no device to reset, so consume the request without
            // touching the hardware.
            trace::reset_worker(trace::ResetWorkerOutcome::NoDevice);
            if self.claim_pending() {
                self.finish_reset();
            }
            return;
        };

        // Nothing runs on a device marked unusable, so close the request
        // instead of resetting again.
        if tdev.is_unusable() {
            if self.claim_pending() {
                self.finish_reset();
            }
            return;
        }

        // The last reset queued the overdue tick, and a pending request does
        // not hold it.
        if self.tick_overdue() {
            tdev.flush_tick();
        }

        // The token blocks a suspend when runtime PM can hold a reference. A
        // reset must not run against a powered-off GPU, so a denied token
        // leaves the request pending across the suspend cycle. A device marked
        // resumed is still powered, so the worker claims without a token.
        let active = tdev.pm_get_if_active();
        let claimed = if active.is_some() {
            self.claim_pending()
        } else {
            self.claim_resumed()
        };
        if !claimed {
            trace::reset_worker(if active.is_some() {
                trace::ResetWorkerOutcome::ClaimFailed
            } else {
                trace::ResetWorkerOutcome::PmInactive
            });
            return;
        }

        trace::reset_worker(trace::ResetWorkerOutcome::Run);
        dev_info!(self.pdev.as_ref(), "Starting GPU reset.\n");

        tdev.cancel_fw_ping();
        let parked = tick::pre_reset(&tdev);
        // SAFETY: This worker is queued only after probe can no longer fail.
        // `ResetHandle::unbind` empties the device slot and flushes this worker
        // before the device unbinds.
        let dev = unsafe { self.pdev.as_ref().as_bound() };
        let reset_result =
            run_hw_reset(&tdev, dev, &self.iomem, &self.gate, || self.begin_restart());

        // Latched before the sweep below, so a concurrent group create
        // cannot slip past both.
        if reset_result.is_err() {
            tdev.mark_unusable();
        }

        tick::post_reset(&tdev, parked, reset_result.is_err());

        match reset_result {
            Ok(()) => dev_info!(self.pdev.as_ref(), "GPU reset completed.\n"),
            Err(_) => dev_err!(self.pdev.as_ref(), "GPU reset cycle failed.\n"),
        }
        trace::reset_cycle(
            trace::ResetCyclePhase::End,
            reset_result.as_ref().err().map_or(0, |e| e.to_errno()),
        );

        // Requeue only once in a row, so a request in every firmware boot
        // cannot keep an idle device resetting.
        self.resets_without_tick.fetch_add(1, Relaxed);
        let requeue = self.finish_restart(!self.requeued.load(Relaxed));
        self.requeued.store(requeue, Relaxed);
        if reset_result.is_ok() {
            // Rebind the evicted groups and drain the firmware events that
            // arrived during the reset. A requeued reset holds the tick, unless
            // the tick is overdue.
            tick::resume(&tdev);
        }
        if requeue {
            tdev.reset.schedule();
        }

        TyrDrmDeviceData::schedule_dead_mappings(&tdev);
    }
}

/// Runs the hardware half of a reset cycle.
///
/// The hardware-access gate is closed around the register wipe so in-flight
/// readers drain first. Shared by the reset worker and the resume path that
/// completes a reset latched while the device was suspended, so both run the
/// identical sequence.
///
/// The firmware reboot is attempted even when the soft reset reports a
/// failure, since only the combined outcome decides whether the cycle
/// failed. `before_reboot` runs between the two.
pub(crate) fn run_hw_reset(
    tdev: &TyrDrmDevice,
    dev: &Device<Bound>,
    iomem: &Devres<IoMem>,
    gate: &HwGate,
    before_reboot: impl FnOnce(),
) -> Result {
    tdev.fw.pre_reset(tdev);
    mmu::pre_reset(tdev, iomem);
    trace::reset_cycle(trace::ResetCyclePhase::Quiesced, 0);

    // A span parked on the closed gate holds a VM op lock while it waits.
    // Taking an op lock here would deadlock against such a span, so this
    // path takes none while the gate is closed.
    let hw = gate.close();

    let reset_result = tdev.hw_ops.reset(dev, iomem, tdev.coherency, tdev.soc_data);
    trace::reset_cycle(
        trace::ResetCyclePhase::SoftReset,
        reset_result.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Err(e) = &reset_result {
        dev_err!(dev, "GPU reset failed: {:?}\n", e);
    }

    mmu::post_reset(tdev, iomem, reset_result.is_err());

    tdev.gpu_irq.reset_resume(iomem, gpu::irq::gpu_irq_enable);
    if let Some(pwr_irq) = &tdev.pwr_irq {
        pwr_irq.reset_resume(iomem, pwr::pwr_irq_enable);
    }

    // Reopen before fw.post_reset reactivates the MCU VM through the gate.
    drop(hw);

    before_reboot();

    let reboot_result = tdev.fw.post_reset(tdev, dev);
    trace::reset_cycle(
        trace::ResetCyclePhase::FwReboot,
        reboot_result.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Err(e) = &reboot_result {
        dev_err!(dev, "Firmware reboot after reset failed: {:?}\n", e);
    }

    reset_result.and(reboot_result)
}

/// Shared reset state, made up of the controller and its dedicated workqueue.
struct Inner {
    controller: Arc<Controller>,
    wq: OwnedQueue,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Block new reset scheduling before the queue drains, so a
        // queued-but-unstarted reset fails its claim instead of touching the
        // hardware. One that already claimed `InProgress` completes first.
        self.controller.begin_teardown();
    }
}

/// User-facing handle for scheduling resets. Clones share one
/// controller and workqueue.
///
/// `unbind()` drains the worker at platform unbind, before the clocks and
/// regulators drop. Dropping the last clone then destroys the workqueue.
#[derive(Clone)]
pub(crate) struct ResetHandle {
    inner: Arc<Inner>,
}

impl ResetHandle {
    pub(crate) fn new(pdev: ARef<platform::Device>, iomem: Arc<Devres<IoMem>>) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(
                Inner {
                    controller: Controller::new(pdev, iomem)?,
                    wq: Queue::new_ordered().mem_reclaim().build(c"tyr-reset-wq")?,
                },
                GFP_KERNEL,
            )?,
        })
    }

    /// Returns whether the reset worker is executing a claimed reset.
    ///
    /// A pending request does not count. The tick checks `Self::holds_tick`
    /// instead.
    pub(crate) fn in_progress(&self) -> bool {
        self.inner.controller.is_in_progress()
    }

    /// Returns whether the tick must leave the CSG slots alone.
    ///
    /// A pending request holds the tick, since the firmware may be dead and
    /// the reset could then not suspend a group that the tick binds. It does
    /// not hold an overdue tick, so repeated requests cannot hold off the job
    /// timeouts indefinitely.
    pub(crate) fn holds_tick(&self) -> bool {
        let controller = &self.inner.controller;
        match controller.state.load(Relaxed) {
            ResetState::Pending => !controller.tick_overdue(),
            ResetState::InProgress | ResetState::Restarting => true,
            ResetState::Idle | ResetState::ShuttingDown => false,
        }
    }

    /// Records that a tick schedules groups. A pending request can then hold
    /// the next tick again.
    pub(crate) fn note_tick(&self) {
        self.inner.controller.resets_without_tick.store(0, Relaxed);
    }

    /// Returns a handle to the reset hardware-access gate.
    ///
    /// Readers acquire it around reset-sensitive hardware access so the
    /// reset worker can drain them before wiping the hardware.
    pub(crate) fn hw_gate(&self) -> Arc<HwGate> {
        self.inner.controller.gate.clone()
    }

    /// Waits for an in-flight reset worker to finish.
    pub(crate) fn flush(&self) {
        let _ = workqueue::flush_work::<Controller, Controller, 0>(&self.inner.controller);
    }

    /// Cancels the reset worker at unbind.
    ///
    /// Empties the device slot so requests resolve no device from here
    /// on, then drains an in-flight worker. Unbind runs before devres
    /// teardown, so the drained worker still holds a live register
    /// mapping. A work item enqueued by a racing `schedule` finds the
    /// slot empty and consumes the request without hardware access.
    pub(crate) fn unbind(&self) {
        drop(self.inner.controller.ddev.lock().take());
        self.flush();
    }

    /// Claims a reset request recorded while the device was suspended.
    ///
    /// Returns `true` if a pending request was claimed. The caller then
    /// performs the reset work itself (the resume path completes it
    /// with a full firmware reload) and closes the cycle with
    /// `Self::complete_claimed`, or with `Self::finish_restart` after
    /// `Self::begin_restart`.
    pub(crate) fn claim_pending(&self) -> bool {
        let controller = &self.inner.controller;
        let claimed = controller.claim_pending();
        if claimed {
            controller.requeued.store(false, Relaxed);
        }
        claimed
    }

    /// Completes a reset cycle claimed with `Self::claim_pending`.
    pub(crate) fn complete_claimed(&self) {
        self.inner.controller.finish_reset()
    }

    /// Marks a reset claimed with `Self::claim_pending` as restarting, so a
    /// later request needs another reset.
    pub(crate) fn begin_restart(&self) {
        self.inner.controller.begin_restart()
    }

    /// Ends a restart begun with `Self::begin_restart` and returns whether a
    /// request is left pending.
    pub(crate) fn finish_restart(&self, requeue: bool) -> bool {
        self.inner.controller.finish_restart(requeue)
    }

    /// Marks the end of a runtime resume.
    ///
    /// A request recorded after the resume's last claim has no worker, so
    /// this queues one. Until `Self::clear_resumed`, the worker may reset
    /// without a PM reference.
    pub(crate) fn set_resumed(&self) {
        if self.inner.controller.set_resumed() {
            let _ = self.inner.wq.enqueue(self.inner.controller.clone());
        }
    }

    /// Stops the worker from resetting without a PM reference. A suspend or
    /// unbind calls this before it flushes the worker.
    pub(crate) fn clear_resumed(&self) {
        *self.inner.controller.resumed.lock() = false;
    }

    /// Publishes the DRM device reference the reset worker resolves.
    ///
    /// Called once probe has created the device. Devres revokes the
    /// reference at unbind.
    pub(crate) fn set_device(&self, ddev: Devres<ARef<TyrDrmDevice>>) {
        *self.inner.controller.ddev.lock() = Some(ddev);
    }

    /// Opens the reset path once probe has brought the device up.
    ///
    /// A request recorded during probe has no worker queued for it, so
    /// this queues one.
    pub(crate) fn set_ready(&self) {
        if self.inner.controller.set_ready() {
            let _ = self.inner.wq.enqueue(self.inner.controller.clone());
        }
    }

    /// Asks for a GPU reset only from the idle state, for paths that repeat the
    /// request. Unlike `schedule`, it queues no worker for a pending request.
    pub(crate) fn schedule_if_idle(&self) {
        if self.inner.controller.is_idle() {
            self.schedule();
        }
    }

    /// Schedules a GPU reset on the dedicated workqueue.
    ///
    /// A reset that is already pending, or in progress before its hardware
    /// reset is done, absorbs new requests. A request after the hardware
    /// reset, or during the hardware bring-up of a resume that completes a
    /// claimed reset, queues one more reset, which absorbs new requests until
    /// it is done.
    pub(crate) fn schedule(&self) {
        let Some(tdev) = self.inner.controller.device() else {
            trace::reset_schedule(trace::ResetScheduleOutcome::NoDevice);
            return;
        };

        // Record before the enqueue below so a worker already queued but not
        // yet started observes and claims the request. A duplicate enqueue is
        // rejected harmlessly.
        let record = self.inner.controller.record_request();
        if !record.ready {
            // Probe is still bringing the device up, so `set_ready` runs the
            // request once it is done.
            return;
        }

        if !record.pending {
            trace::reset_schedule(if record.coalesced {
                trace::ResetScheduleOutcome::Coalesced
            } else {
                trace::ResetScheduleOutcome::Latched
            });
            return;
        }

        let Some(_active) = tdev.pm_get_if_active() else {
            // While the device is marked resumed, queue the worker to claim the
            // request. Otherwise the resume in flight or the next one runs it.
            let queued = self.inner.controller.is_resumed();
            if queued {
                let _ = self.inner.wq.enqueue(self.inner.controller.clone());
            }
            trace::reset_schedule(if record.coalesced {
                trace::ResetScheduleOutcome::Coalesced
            } else if queued {
                trace::ResetScheduleOutcome::Queued
            } else {
                trace::ResetScheduleOutcome::Latched
            });
            return;
        };

        // Queue a worker even when a request is already pending, since a
        // request recorded while the device was inactive has no worker.
        let _ = self.inner.wq.enqueue(self.inner.controller.clone());
        trace::reset_schedule(if record.coalesced {
            trace::ResetScheduleOutcome::Coalesced
        } else {
            trace::ResetScheduleOutcome::Queued
        });
    }
}
