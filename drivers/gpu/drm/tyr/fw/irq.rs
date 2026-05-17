// SPDX-License-Identifier: GPL-2.0 or MIT

//! Firmware Job IRQ handling and readiness state.
//!
//! This module owns the Job IRQ registration plus the wait state used for
//! firmware events and initial GLB readiness.

use kernel::{
    c_str,
    device::{
        Bound,
        Device, //
    },
    devres::Devres,
    io::Io,
    irq::ThreadedRegistration,
    new_mutex, platform,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{
            Acquire,
            Atomic,
            Release, //
        },
        Arc, //
    },
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData, //
    },
    irq::{TyrIrq, TyrIrqTrait},
    new_wait,
    regs::job_control::{
        JOB_IRQ_CLEAR,
        JOB_IRQ_MASK,
        JOB_IRQ_RAWSTAT,
        JOB_IRQ_STATUS, //
    },
    sched::Scheduler,
    trace,
    wait::{Wait, WaitResult},
};

const CSG_IRQ_MASK: u32 = (1u32 << super::MAX_CSG) - 1;

#[derive(Clone)]
pub(crate) struct JobIrqState {
    event_wait: Arc<Wait>,
    boot_wait: Arc<Wait>,
    fw_ready: Arc<Atomic<bool>>,
}

impl JobIrqState {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            event_wait: new_wait!()?,
            boot_wait: new_wait!()?,
            fw_ready: Arc::new(Atomic::new(false), GFP_KERNEL)?,
        })
    }

    pub(crate) fn event_wait_arc(&self) -> Arc<Wait> {
        self.event_wait.clone()
    }

    /// Re-arms the readiness latch so `wait_ready` observes the next
    /// firmware boot. Call before starting the MCU.
    pub(crate) fn clear_ready(&self) {
        self.fw_ready.store(false, Release);
    }

    pub(crate) fn wait_ready(&self, timeout_ms: u32) -> Result {
        self.boot_wait.wait_timeout(timeout_ms, || {
            if self.fw_ready.load(Acquire) {
                Ok(WaitResult::Done)
            } else {
                Ok(WaitResult::Retry)
            }
        })
    }

    pub(crate) fn handle(&self, status: u32) {
        self.event_wait.notify_all();

        if JOB_IRQ_RAWSTAT::from_raw(status).glb() {
            self.fw_ready.store(true, Release);
            self.boot_wait.notify_all();
        }
    }
}

pub(crate) struct JobIrq {
    iomem: Arc<Devres<IoMem>>,
    state: JobIrqState,
}

/// Clears latched job IRQs and unmasks the sources the driver handles.
pub(crate) fn job_irq_enable(io: &IoMem) {
    io.write_reg(JOB_IRQ_CLEAR::from_raw(u32::MAX));
    io.write_reg(
        JOB_IRQ_MASK::zeroed()
            .with_const_csg::<CSG_IRQ_MASK>()
            .with_glb(true),
    );
}

/// Masks all job IRQ sources.
pub(crate) fn job_irq_disable(io: &IoMem) {
    io.write_reg(JOB_IRQ_MASK::zeroed());
}

pub(crate) fn job_irq_init<'a>(
    tdev: ARef<TyrDrmDevice>,
    pdev: &'a platform::Device<Bound>,
    iomem: Arc<Devres<IoMem>>,
    state: JobIrqState,
) -> Result<impl PinInit<ThreadedRegistration<TyrIrq<JobIrq>>, Error> + 'a> {
    let io = iomem.access(pdev.as_ref())?;
    // The caller unmasks the sources once the handler is registered.
    io.write_reg(JOB_IRQ_MASK::zeroed());

    let job_irq = JobIrq {
        iomem: iomem.clone(),
        state,
    };

    TyrIrq::request(pdev, tdev, c_str!("job"), c_str!("job"), job_irq)
}

impl TyrIrqTrait for JobIrq {
    fn read_status(&self, dev: &Device<Bound>) -> u32 {
        match self.iomem.access(dev) {
            Ok(io) => io.read(JOB_IRQ_STATUS).into_raw(),
            Err(_) => 0,
        }
    }

    fn disable_all(&self, dev: &Device<Bound>) {
        if let Ok(io) = self.iomem.access(dev) {
            io.write_reg(JOB_IRQ_MASK::zeroed());
        }
    }

    fn reenable(&self, dev: &Device<Bound>) {
        if let Ok(io) = self.iomem.access(dev) {
            io.write_reg(
                JOB_IRQ_MASK::zeroed()
                    .with_const_csg::<CSG_IRQ_MASK>()
                    .with_glb(true),
            );
        }
    }

    fn read_raw_status(&self, dev: &Device<Bound>) -> u32 {
        match self.iomem.access(dev) {
            Ok(io) => io.read(JOB_IRQ_RAWSTAT).into_raw(),
            Err(_) => 0,
        }
    }

    fn clear_status(&self, dev: &Device<Bound>, status: u32) {
        if let Ok(io) = self.iomem.access(dev) {
            io.write_reg(JOB_IRQ_CLEAR::from_raw(status));
            // Complete the posted clear before the handler reads the firmware interfaces.
            io.read(JOB_IRQ_RAWSTAT);
            trace::job_irq_clear(status);
        }
    }

    fn mask(&self) -> u32 {
        JOB_IRQ_MASK::zeroed()
            .with_const_csg::<CSG_IRQ_MASK>()
            .with_glb(true)
            .into_raw()
    }

    fn handle(&self, _dev: &Device<Bound>, tdev: &TyrDrmDevice, status: u32) {
        trace::fw_irq(status);

        self.state.handle(status);

        if JOB_IRQ_RAWSTAT::from_raw(status).glb() {
            match tdev.fw.process_global_irq() {
                Ok(pending_idle) => {
                    if pending_idle {
                        TyrDrmDeviceData::schedule_tick(&ARef::from(tdev));
                    }
                }
                Err(err) => {
                    pr_err!("Failed to process firmware global IRQ: {:?}\n", err);
                }
            }
        }

        let csg_events = *JOB_IRQ_RAWSTAT::from_raw(status).csg();
        if csg_events != 0 {
            tdev.fw_events_or(csg_events);
            Scheduler::process_fw_events(tdev);
        }
    }
}
