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
        TyrDrmDevice,
        TyrDrmDeviceData,
        TyrDrmRegistrationData, //
    },
    gpu,
    irq::unquiesce,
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
    /// Worker has claimed the request and is resetting hardware, or is
    /// restarting the scheduler with another reset requested.
    InProgress = 2,
    /// Teardown has started and no new reset request may start.
    ShuttingDown = 3,
    /// Worker has reset the hardware and is restarting the scheduler. A
    /// request recorded now returns the state to `InProgress`.
    Restarting = 4,
}

// SAFETY: `ResetState` and `i32` have the same size and alignment, and
// `ResetState` is round-trip transmutable to `i32`.
unsafe impl AtomicType for ResetState {
    type Repr = i32;
}

/// Single-use RAII guard for a claimed `ResetState::InProgress` cycle.
///
/// Call `Self::complete` to return to `Idle`, or `Self::finish_restart` to end
/// the worker's restart. Dropping without completing warns and restores
/// `Pending` via CAS without overwriting `ShuttingDown`.
#[must_use]
pub(crate) struct ClaimedReset<'a> {
    controller: &'a Controller,
}

impl ClaimedReset<'_> {
    /// Marks the claimed reset cycle done, moving `InProgress` to `Idle`.
    pub(crate) fn complete(self) {
        self.controller.finish_reset();
        core::mem::forget(self);
    }

    /// Marks the hardware reset done, so a later request needs another reset.
    fn begin_restart(&self) {
        self.controller.begin_restart();
    }

    /// Ends the worker's restart and returns whether a request is left pending.
    fn finish_restart(self, requeue: bool) -> bool {
        let pending = self.controller.finish_restart(requeue);
        core::mem::forget(self);
        pending
    }
}

impl Drop for ClaimedReset<'_> {
    fn drop(&mut self) {
        kernel::warn_on!(true);
        let _ = self
            .controller
            .try_change_state(ResetState::Restarting, ResetState::Pending)
            || self
                .controller
                .try_change_state(ResetState::InProgress, ResetState::Pending);
    }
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

/// Internal reset orchestrator that owns the state and work item.
#[pin_data]
struct Controller {
    pdev: ARef<platform::Device>,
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
    /// Set from the end of a runtime resume until the next suspend or
    /// unbind. The GPU is powered while it is set.
    #[pin]
    resumed: Mutex<bool>,
    /// Gate closed around the reset so VM updates and address-space
    /// operations drain before the hardware is wiped.
    gate: Arc<HwGate>,
    /// Whether the worker's last reset queued another one. A claim by the
    /// resume path clears it.
    requeued: Atomic<bool>,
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
    fn new(pdev: ARef<platform::Device>) -> Result<Arc<Self>> {
        let gate = Arc::pin_init(HwGate::new(), GFP_KERNEL)?;
        Arc::pin_init(
            try_pin_init!(Self {
                pdev,
                ddev <- new_mutex!(None),
                state: Atomic::new(ResetState::Idle),
                ready <- new_mutex!(false),
                resumed <- new_mutex!(false),
                gate,
                requeued: Atomic::new(false),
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
    fn claim_pending(&self) -> Option<ClaimedReset<'_>> {
        self.try_change_state(ResetState::Pending, ResetState::InProgress)
            .then(|| ClaimedReset { controller: self })
    }

    /// Claims a pending request for a worker that holds no PM reference.
    fn claim_resumed(&self) -> Option<ClaimedReset<'_>> {
        let resumed = self.resumed.lock();
        if *resumed {
            self.claim_pending()
        } else {
            None
        }
    }

    #[inline]
    fn finish_reset(&self) {
        let _ = self.try_change_state(ResetState::InProgress, ResetState::Idle);
    }

    /// Marks the hardware reset done, so a later request needs another reset.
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

    /// Closes a pending request the worker cannot run.
    #[inline]
    fn consume_request(&self) {
        if let Some(claimed) = self.claim_pending() {
            claimed.complete();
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
            trace::reset_worker(trace::ResetWorkerOutcome::NoDevice);
            self.consume_request();
            return;
        };

        // Nothing runs on a device marked unusable, so close the request
        // instead of resetting again.
        if tdev.is_unusable() {
            self.consume_request();
            return;
        }

        // The registration data owns the firmware the reboot below needs.
        // Registration ends at unbind, which also empties the device slot,
        // so treat a missing guard like a missing device.
        let Some(guard) = tdev.registration_guard() else {
            self.consume_request();
            return;
        };

        // The token blocks a suspend when runtime PM can hold a reference. A
        // reset must not run against a powered-off GPU, so a denied token
        // leaves the request pending across the suspend cycle. A device marked
        // resumed is still powered, so the worker claims without a token.
        let active = tdev.pm_get_if_active();
        let Some(claimed) = (if active.is_some() {
            self.claim_pending()
        } else {
            self.claim_resumed()
        }) else {
            trace::reset_worker(if active.is_some() {
                trace::ResetWorkerOutcome::ClaimFailed
            } else {
                trace::ResetWorkerOutcome::PmInactive
            });
            return;
        };

        trace::reset_worker(trace::ResetWorkerOutcome::Run);
        dev_info!(self.pdev.as_ref(), "Starting GPU reset.\n");

        tdev.cancel_fw_ping();
        let reset_result = guard.registration_data_with(|reg_data| {
            let parked = tick::pre_reset(&tdev, reg_data);
            let reset_result = run_hw_reset(&tdev, reg_data, &self.gate);
            claimed.begin_restart();

            // Set before the termination sweep in `tick::post_reset`. A
            // concurrent `create_group` then either sees the flag or has its
            // group terminated by the sweep.
            if reset_result.is_err() {
                tdev.mark_unusable();
            }

            tick::post_reset(&tdev, parked, reset_result.is_err());

            match reset_result {
                Ok(()) => dev_info!(self.pdev.as_ref(), "GPU reset completed.\n"),
                Err(_) => dev_err!(self.pdev.as_ref(), "GPU reset cycle failed.\n"),
            }

            reset_result
        });
        trace::reset_cycle(
            trace::ResetCyclePhase::End,
            reset_result.as_ref().err().map_or(0, |e| e.to_errno()),
        );

        // Let the next reset restart the tick, so no group binds before it.
        // Requeue only once in a row, so the tick, and with it the job
        // timeouts, cannot be held off indefinitely.
        let requeue = claimed.finish_restart(!self.requeued.load(Relaxed));
        self.requeued.store(requeue, Relaxed);
        if requeue {
            tdev.reset.schedule();
        } else if reset_result.is_ok() {
            // With the machine back to idle, rebind the evicted groups and
            // drain the firmware events that arrived during the reset.
            tick::resume(&tdev);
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
/// failed.
pub(crate) fn run_hw_reset(
    tdev: &TyrDrmDevice,
    reg_data: &TyrDrmRegistrationData<'_>,
    gate: &HwGate,
) -> Result {
    let io = reg_data.iomem.access(reg_data.pdev.as_ref())?;

    reg_data.fw.pre_reset(&reg_data.job_irq, io);
    mmu::pre_reset(reg_data, io);
    trace::reset_cycle(trace::ResetCyclePhase::Quiesced, 0);

    // A span parked on the closed gate holds a VM op lock while it waits.
    // Taking an op lock here would deadlock against such a span, so this
    // path takes none while the gate is closed.
    let hw = gate.close();

    let reset_result = tdev
        .hw_ops
        .reset(reg_data.pdev.as_ref(), io, tdev.coherency, tdev.soc_data);
    trace::reset_cycle(
        trace::ResetCyclePhase::SoftReset,
        reset_result.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Err(e) = &reset_result {
        dev_err!(reg_data.pdev, "GPU reset failed: {:?}\n", e);
    }

    mmu::post_reset(reg_data, io, reset_result.is_err());

    unquiesce(&reg_data.gpu_irq, io, gpu::irq::gpu_irq_enable);
    if let Some(pwr_irq) = &reg_data.pwr_irq {
        unquiesce(pwr_irq, io, pwr::pwr_irq_enable);
    }

    // Reopen before fw.post_reset reactivates the MCU VM through the gate.
    drop(hw);

    let core_clk_rate = reg_data.clks.lock().core.rate().as_hz() as u64;
    let reboot_result = reg_data
        .fw
        .post_reset(tdev, &reg_data.job_irq, core_clk_rate, io);
    trace::reset_cycle(
        trace::ResetCyclePhase::FwReboot,
        reboot_result.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Err(e) = &reboot_result {
        dev_err!(
            reg_data.pdev,
            "Firmware reboot after reset failed: {:?}\n",
            e
        );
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
    pub(crate) fn new(pdev: ARef<platform::Device>) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(
                Inner {
                    controller: Controller::new(pdev)?,
                    wq: Queue::new_ordered().build(c"tyr-reset-wq")?,
                },
                GFP_KERNEL,
            )?,
        })
    }

    /// Returns whether the reset worker is executing a claimed reset.
    ///
    /// Scheduler workers check this to stay off the CSG slots while the reset
    /// worker owns them. A merely pending request does not gate them. It can
    /// stay pending across a whole active period, and the worker stops the
    /// scheduler itself after claiming the reset.
    pub(crate) fn in_progress(&self) -> bool {
        self.inner.controller.is_in_progress()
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
        self.inner.controller.work.flush();
    }

    /// Cancels the reset worker at unbind.
    ///
    /// Empties the device slot so requests resolve no device from here
    /// on, then drains an in-flight worker. Unbind runs before devres
    /// teardown, so the drained worker still holds a live register
    /// mapping. A work item enqueued by a racing `schedule` finds the
    /// slot empty and consumes the request without hardware access.
    pub(crate) fn unbind(&self) {
        self.clear_device();
        self.flush();
    }

    /// Empties the device slot.
    ///
    /// Probe calls this on its failure path while it still holds a
    /// device reference. If devres empties the slot instead, the
    /// revocation drops the last reference and the device teardown
    /// deadlocks in the same `Devres`.
    pub(crate) fn clear_device(&self) {
        // Dropping the entry can wait for a concurrent revocation, so take
        // it out of the slot first.
        let ddev = self.inner.controller.ddev.lock().take();
        drop(ddev);
    }

    /// Claims a reset request recorded while the device was suspended.
    ///
    /// Returns a guard if a pending request was claimed. The caller then
    /// performs the reset work itself (the resume path completes it
    /// with a full firmware reload) and closes the cycle with
    /// `ClaimedReset::complete`.
    pub(crate) fn claim_pending(&self) -> Option<ClaimedReset<'_>> {
        let controller = &self.inner.controller;
        let claimed = controller.claim_pending()?;
        controller.requeued.store(false, Relaxed);
        Some(claimed)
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
    /// reset queues one more reset, which absorbs new requests until it is done.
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
