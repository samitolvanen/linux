// SPDX-License-Identifier: GPL-2.0 or MIT

//! Runtime PM integration.
//!
//! Runtime suspend powers the GPU down and resume brings it back. The
//! callbacks run from `pm_wq` and may sleep. Scheduler paths never run
//! them inline.

use kernel::{
    device::Bound,
    platform,
    pm::{
        AwakeScope,
        PMContext,
        PMOps,
        PMProfile, //
    },
    prelude::*,
    sync::{
        atomic::ordering,
        Arc, //
    },
};

use crate::{
    devfreq::{
        self,
        DevfreqSlot, //
    },
    driver::{
        TyrDrmDeviceData,
        TyrPlatformDriverData, //
    },
    gpu,
    mmu,
    reset,
    sched,
    trace, //
};

/// Autosuspend delay in milliseconds.
pub(crate) const AUTOSUSPEND_DELAY_MS: u32 = 50;

/// Asynchronous get/put with autosuspend. Some callers run inside
/// dma-fence signalling sections, where only the asynchronous variants
/// are safe.
const ASYNC_PROFILE: PMProfile = PMProfile::new().r#async().auto();

/// Marker type implementing the runtime PM callbacks.
pub(crate) struct TyrPmOps;

/// Return shape of the runtime PM callbacks. The payload travels back to
/// the PM context on both success and failure.
type PMCallbackResult = Result<Option<Arc<DevfreqSlot>>, (Option<Arc<DevfreqSlot>>, Error)>;

/// Soft-resets the GPU and releases the slot bindings. Needs no closed
/// `HwGate`, since AS commands fail from `mmu::suspend` until `mmu::resume`.
fn reset_gpu(dev: &platform::Device<Bound>, data: Pin<&TyrPlatformDriverData>) -> Result {
    let bound = dev.as_ref();
    let tdev = &data.device;

    tdev.fw.require_reload();
    tdev.hw_ops.soft_reset(bound, &tdev.iomem)?;
    tdev.mmu.release_after_reset(&tdev.iomem);
    Ok(())
}

/// Powers the hardware components down, the reverse of
/// `resume_hw_components`. Leaves the clocks running.
fn suspend_hw_components(dev: &platform::Device<Bound>, data: Pin<&TyrPlatformDriverData>) {
    let bound = dev.as_ref();
    let tdev = &data.device;

    tdev.fw.suspend(tdev, bound);
    trace::pm_hw(trace::PmHwStep::FwSuspend, 0);

    // A VM update fails on a slot whose eviction failed, so hold the updates
    // off until the slots are released.
    let hw_gate = tdev.reset.hw_gate();
    let gate = hw_gate.close();

    // After fw.suspend() frees the firmware's AS slot, drain the idle
    // user slots while still clocked so teardown hits no gated MMIO.
    let stuck = mmu::suspend(dev, data);
    trace::pm_hw(trace::PmHwStep::MmuSuspend, 0);

    // A stuck slot can still reach memory while the L2 is on, and a hung L2
    // power-off can make every later resume fail.
    let stopped = gpu::suspend(dev, data)
        .or_else(|_| reset_gpu(dev, data))
        .is_ok();
    if stopped {
        tdev.mmu.release();
    }
    drop(gate);

    if stopped && stuck {
        TyrDrmDeviceData::schedule_dead_mappings(tdev);
    }
}

/// Brings the hardware components up for runtime resume, the reverse of
/// `suspend_hw_components`.
fn resume_hw_components(
    dev: &platform::Device<Bound>,
    data: Pin<&TyrPlatformDriverData>,
    reload: bool,
) -> Result {
    let tdev = &data.device;

    // The suspend may have freed the page tables of a slot that is still
    // programmed, so the L2 must stay off until the GPU is reset.
    if tdev.fw.needs_reset(dev.as_ref()) || tdev.mmu.needs_reset() {
        reset_gpu(dev, data)?;
    }

    gpu::resume(dev, data)?;
    mmu::resume(dev, data)?;
    let fw_res = if reload || tdev.fw.needs_reload() {
        tdev.fw.reload(tdev, dev.as_ref())
    } else {
        tdev.fw.resume(tdev)
    };
    trace::pm_hw(
        trace::PmHwStep::FwResume,
        fw_res.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    fw_res
}

/// Latches a failed resume so the tick keeps asking for another resume,
/// logging only the first failure.
fn latch_resume_failure(
    dev: &platform::Device<Bound>,
    data: Pin<&TyrPlatformDriverData>,
    e: Error,
) -> Error {
    if sched::tick::retry_after_failed_resume(&data.device) {
        dev_err!(
            dev.as_ref(),
            "Runtime resume failed, device left in the suspended state: {:?}\n",
            e
        );
    }
    e
}

/// Failure path of `resume`. The device is returned to the suspended
/// state so a later resume retries from a known point. Suspends the
/// hardware first so nothing touches the gated block.
fn fail_resume(
    dev: &platform::Device<Bound>,
    data: Pin<&TyrPlatformDriverData>,
    e: Error,
) -> Error {
    let tdev = &data.device;

    suspend_hw_components(dev, data);
    tdev.clks.lock().gate();
    TyrDrmDeviceData::schedule_dead_mappings(tdev);
    // The latch arms the retry, so it comes last.
    latch_resume_failure(dev, data, e)
}

/// Stops every driver path that reaches the GPU, then powers the hardware
/// components down. Shared by runtime suspend and unbind. A second call is
/// a no-op, since the powered-down flag latches the halt.
fn quiesce_and_suspend(dev: &platform::Device<Bound>, data: Pin<&TyrPlatformDriverData>) {
    let tdev = &data.device;

    // The halt below is not idempotent, so the powered-down flag doubles as
    // the latch.
    if tdev.pm_powered_down() {
        return;
    }
    tdev.reset.clear_resumed();
    tdev.pm_powered_down.store(true, ordering::Release);

    tdev.user_mmio.lock().set_powered(tdev, false);
    trace::reset_pm(trace::ResetPmPath::SuspendFlush, 0);
    tdev.reset.flush();
    tdev.cancel_fw_ping();
    sched::tick::suspend(tdev);
    // Drain any job IRQ run and worker that raced the powered-down flag
    // before halting the hardware.
    tdev.job_irq.synchronize();
    tdev.drain_sched_work();
    suspend_hw_components(dev, data);
}

/// Powers the GPU down for runtime suspend.
fn suspend(dev: &platform::Device<Bound>, slot: Option<&DevfreqSlot>) -> Result {
    let bound = dev.as_ref();
    // Probe arms autosuspend before the driver data is set. EAGAIN fails a
    // suspend in that window without latching a runtime PM error.
    let Ok(data) = bound.drvdata::<TyrPlatformDriverData>() else {
        return Err(EAGAIN);
    };
    let tdev = &data.device;

    trace::pm_runtime_suspend(trace::PmPhase::Begin, 0);

    tdev.reset.clear_resumed();

    let devfreq_res = devfreq::suspend(slot);
    trace::pm_devfreq(
        trace::PmDevfreqOp::Suspend,
        devfreq_res.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Err(e) = devfreq_res {
        dev_warn!(bound, "Failed to suspend devfreq: {:?}\n", e);
    }

    quiesce_and_suspend(dev, data);
    tdev.clks.lock().gate();

    trace::pm_runtime_suspend(trace::PmPhase::End, 0);
    Ok(())
}

/// Runtime resume, the reverse of `suspend`.
fn resume(dev: &platform::Device<Bound>, slot: Option<&DevfreqSlot>) -> Result {
    let bound = dev.as_ref();
    let data = bound.drvdata::<TyrPlatformDriverData>()?;
    let tdev = &data.device;

    // Unbind stopped the hardware and the firmware memory is about to be
    // freed, so refuse before touching any of it.
    if tdev.unbinding() {
        return Err(ENODEV);
    }

    trace::pm_runtime_resume(trace::PmPhase::Begin, 0);

    let res = (|| -> Result {
        // Bound so the clock guard drops before the latch takes the scheduler
        // mutex. A failed `ungate` unwinds its own clocks, so this leg skips
        // the hardware suspend.
        let ungate_res = tdev.clks.lock().ungate();
        if let Err(e) = ungate_res {
            return Err(latch_resume_failure(dev, data, e));
        }

        // A reset recorded while the device was suspended means the firmware
        // state cannot be trusted, so complete the reset here with a full
        // firmware reload instead of the fast resident-section reboot.
        let pending_reset = tdev.reset.claim_pending();
        if pending_reset {
            tdev.reset.begin_restart();
            dev_info!(bound, "debug: completing latched GPU reset on resume\n");
        }

        let hw = if pending_reset || tdev.fw.needs_reload() {
            resume_hw_components(dev, data, true)
        } else {
            resume_hw_components(dev, data, false).or_else(|e| {
                dev_err!(
                    bound,
                    "Resume failed, retrying with a full firmware reload: {:?}\n",
                    e
                );
                tdev.fw.require_reload();
                suspend_hw_components(dev, data);
                resume_hw_components(dev, data, true)
            })
        };

        if pending_reset {
            trace::reset_pm(
                trace::ResetPmPath::ResumeReload,
                hw.as_ref().err().map_or(0, |e| e.to_errno()),
            );
            let _ = tdev.reset.finish_restart(true);
        }

        if let Err(e) = hw {
            return Err(fail_resume(dev, data, e));
        }

        // A request recorded during the reboot arrived after the earlier
        // claim, so no worker will pick it up. Complete it before the rebind.
        if tdev.reset.claim_pending() {
            dev_info!(
                bound,
                "debug: completing GPU reset latched during firmware reboot\n"
            );
            let reset_res = if tdev.is_unusable() {
                tdev.reset.complete_claimed();
                Ok(())
            } else {
                let gate = tdev.reset.hw_gate();
                let res = reset::run_hw_reset(tdev, bound, &tdev.iomem, &gate, || {
                    tdev.reset.begin_restart()
                });
                let _ = tdev.reset.finish_restart(true);
                res
            };
            trace::reset_pm(
                trace::ResetPmPath::ResumeLateReload,
                reset_res.as_ref().err().map_or(0, |e| e.to_errno()),
            );

            if let Err(e) = reset_res {
                return Err(fail_resume(dev, data, e));
            }
        }

        TyrDrmDeviceData::schedule_dead_mappings(tdev);

        tdev.user_mmio.lock().set_powered(tdev, true);

        // The work reissued below tests this flag, so clear it first. A failed
        // resume returns before this point, and the flag stays set until a
        // later resume succeeds.
        tdev.pm_powered_down.store(false, ordering::Release);

        sched::tick::resume(tdev);

        let devfreq_res = devfreq::resume(slot, &tdev.devfreq_data);
        trace::pm_devfreq(
            trace::PmDevfreqOp::Resume,
            devfreq_res.as_ref().err().map_or(0, |e| e.to_errno()),
        );
        if let Err(e) = devfreq_res {
            dev_warn!(bound, "Failed to resume devfreq: {:?}\n", e);
        }

        tdev.reset.set_resumed();

        Ok(())
    })();

    trace::pm_runtime_resume(
        trace::PmPhase::End,
        res.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    res
}

#[vtable]
impl PMOps for TyrPmOps {
    type DeviceType = platform::Device<Bound>;
    type RuntimePayloadType = Arc<DevfreqSlot>;

    const SYSTEM_SLEEP: bool = true;

    fn runtime_suspend<'a>(
        dev: &'a Self::DeviceType,
        data: Option<Arc<DevfreqSlot>>,
    ) -> PMCallbackResult {
        match suspend(dev, data.as_deref()) {
            Ok(()) => Ok(data),
            Err(e) => Err((data, e)),
        }
    }

    fn runtime_resume<'a>(
        dev: &'a Self::DeviceType,
        data: Option<Arc<DevfreqSlot>>,
    ) -> PMCallbackResult {
        match resume(dev, data.as_deref()) {
            Ok(()) => Ok(data),
            Err(e) => Err((data, e)),
        }
    }

    fn system_resume_done(dev: &Self::DeviceType) {
        let Ok(data) = dev.as_ref().drvdata::<TyrPlatformDriverData>() else {
            return;
        };

        sched::tick::resume_after_system_sleep(&data.device);
    }
}

impl TyrPlatformDriverData {
    /// Halts the hardware at platform unbind.
    ///
    /// Unbind is the last point at which the driver can reach the registers.
    /// Devres revokes the mapping right after, and the device data drop then
    /// frees the firmware sections. The caller sets `unbinding` first, so no
    /// resume can restart what this stops.
    pub(crate) fn suspend_at_unbind(dev: &platform::Device<Bound>, data: Pin<&Self>) {
        // Unbind only follows a successful probe, which publishes the
        // context.
        let Some(ctx) = data.device.pm_context() else {
            return;
        };

        // The driver core dropped its usage reference already, so pin the
        // count above zero for the rest of the function.
        let _hold = ctx.hold();

        // Wait out a transition already in flight. A suspended device fails
        // here, since the resume it needs is refused.
        let resumed = ctx.get(PMProfile::new()).is_ok();

        // A sticky runtime error or disabled runtime PM fails the call even
        // on a powered device. The powered-down latch inside the halt
        // covers those.
        if resumed || ctx.active() {
            // A resume here re-arms the ping watchdog and remaps the user MMIO
            // page, so run the software steps too, not only the hardware halt.
            quiesce_and_suspend(dev, data);
        }

        mmu::unbind(&data.device.mmu);
        data.device.unbind_dead_mappings();
    }
}

/// Permission token for hardware access.
///
/// The `AwakeScope`-backed variant holds a usage reference that keeps the
/// device runtime-active. The reference-less variant is granted when the
/// device is powered but runtime PM cannot hold a reference.
pub(crate) struct ActiveDevice {
    _scope: Option<AwakeScope>,
}

impl TyrDrmDeviceData {
    /// Returns the runtime PM context, `None` until the end of probe.
    pub(crate) fn pm_context(&self) -> Option<&PMContext<TyrPmOps>> {
        self.pm.as_ref()
    }

    /// Returns whether the recorded runtime PM state is suspended. `false`
    /// before the end of probe, when the device is still powered.
    pub(crate) fn pm_suspended(&self) -> bool {
        self.pm_context().is_some_and(|ctx| ctx.suspended())
    }

    /// Returns whether the recorded runtime PM state is active, i.e. the
    /// device is powered with no transition in flight. `true` before the
    /// end of probe, when the device is still powered.
    pub(crate) fn pm_active(&self) -> bool {
        self.pm_context().is_none_or(|ctx| ctx.active())
    }

    /// Returns whether the runtime PM callbacks have the device powered down.
    pub(crate) fn pm_powered_down(&self) -> bool {
        self.pm_powered_down.load(ordering::Acquire)
    }

    /// Returns whether unbind has taken over the device power state.
    pub(crate) fn unbinding(&self) -> bool {
        self.unbinding.load(ordering::Relaxed)
    }

    /// Records that unbind has taken over the device power state.
    pub(crate) fn set_unbinding(&self) {
        self.unbinding.store(true, ordering::Relaxed);
    }

    /// Takes an asynchronous runtime-PM usage reference for the scheduler.
    ///
    /// Returns `None` when runtime PM is unavailable or unbind has started, in
    /// which case the caller runs without a reference.
    pub(crate) fn sched_pm_get(&self) -> Option<AwakeScope> {
        if self.unbinding() {
            return None;
        }

        self.pm_context()?.get(ASYNC_PROFILE).ok()
    }

    /// Returns an `ActiveDevice` token if the device is powered, `None` if it
    /// is runtime suspended or a transition is in flight. The driver-owned
    /// powered-down flag vetoes the token, since unbind halts the hardware
    /// without changing the PM core's recorded state. While runtime PM is
    /// disabled that flag decides on its own, and a granted token holds no
    /// reference.
    ///
    /// Callers that program the hardware take this token instead of resuming
    /// the device. Some run in a dma-fence signalling section, where an
    /// inline resume would run the heavyweight resume callback. On `None`,
    /// callers skip the hardware access and leave the work to any later
    /// resume.
    pub(crate) fn pm_get_if_active(&self) -> Option<ActiveDevice> {
        let Some(ctx) = self.pm_context() else {
            // The device is powered for the whole probe window. The
            // window ends when probe publishes the PM context.
            return Some(ActiveDevice { _scope: None });
        };

        match ctx.get_if_active(ASYNC_PROFILE) {
            Ok(Some(scope)) => (!self.pm_powered_down()).then_some(ActiveDevice {
                _scope: Some(scope),
            }),
            Ok(None) => None,
            // `get_if_active` errors only when runtime PM is disabled, i.e.
            // under `CONFIG_PM=n` or inside the force-suspend window. A
            // disabled device reads as active, so the driver-owned
            // powered-down flag tells the two apart.
            Err(_) => (!self.pm_powered_down()).then_some(ActiveDevice { _scope: None }),
        }
    }

    /// Resumes the device and returns an `ActiveDevice` token, or `ENODEV` if
    /// unbind has powered the device down or refuses the resume. The call and
    /// the token drop can sleep, so neither may run in atomic context or a
    /// dma-fence signalling section.
    pub(crate) fn pm_get_sync(&self) -> Result<ActiveDevice> {
        let scope = self
            .pm_context()
            .map(|ctx| ctx.get(PMProfile::new().auto()))
            .transpose()
            .map_err(|e| if self.unbinding() { ENODEV } else { e })?;
        if self.pm_powered_down() {
            return Err(ENODEV);
        }
        Ok(ActiveDevice { _scope: scope })
    }
}
