// SPDX-License-Identifier: GPL-2.0 or MIT

//! MMU IRQ handler.
//!
//! The MMU interrupt line reports per-address-space page faults. This module
//! wires the generic Tyr IRQ wrapper to the MMU IRQ registers and delegates the
//! human-readable fault reporting to `faults.rs`.

use kernel::{
    device::Bound,
    io::{
        mem::DevresIoMem,
        Io, //
    },
    irq::ThreadedRegistration,
    new_spinlock,
    platform,
    prelude::*,
    sizes::SZ_2M,
    sync::{
        aref::ARef,
        atomic::Relaxed,
        Arc,
        SpinLock, //
    }, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData, //
    },
    irq::{
        TyrIrq,
        TyrIrqTrait, //
    },
    mmu::{
        address_space::AsSlotIdx,
        faults::{
            decode_faults,
            report_decoded_faults,
            DecodedFault, //
        }, //
    },
    regs::{
        mmu_control,
        MAX_AS, //
    }, //
};

const PAGE_FAULT_BITS: u16 = ((1u32 << MAX_AS) - 1) as u16;

/// Live `IRQ_MASK` value for the page-fault sources, one bit per hardware
/// AS slot.
///
/// The lock covers the value and the `IRQ_MASK` writes, except in the hard
/// handler and the runtime-suspend quiesce. A quiesce masks `IRQ_MASK` but
/// keeps the value, so a quiesced window must enable no AS slot.
#[pin_data]
pub(crate) struct PageFaultMask {
    #[pin]
    mask: SpinLock<u32>,
}

impl PageFaultMask {
    /// Creates a mask with every slot masked.
    pub(super) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            mask <- new_spinlock!(0),
        })
    }

    /// Returns the mask, for filtering `IRQ_RAWSTAT`.
    fn get(&self) -> u32 {
        *self.mask.lock()
    }

    /// Masks every slot, for a reset that left them all unprogrammed.
    pub(super) fn mask_all(&self, io: &IoMem<'_>) {
        let mut mask = self.mask.lock();

        *mask = 0;
        io.write_reg(mmu_control::IRQ_MASK::from_raw(*mask));
    }

    /// Unmasks AS slot `as_nr`, dropping the faults it latched while masked.
    ///
    /// The caller holds the AS slot manager lock.
    pub(super) fn unmask_slot(&self, io: &IoMem<'_>, as_nr: AsSlotIdx) {
        let bit = as_nr.bit();
        let mut mask = self.mask.lock();

        *mask |= bit;
        io.write_reg(mmu_control::IRQ_CLEAR::from_raw(bit));
        io.write_reg(mmu_control::IRQ_MASK::from_raw(*mask));
    }

    /// Masks AS slot `as_nr`.
    ///
    /// The caller requirements of `unmask_slot` apply.
    pub(super) fn mask_slot(&self, io: &IoMem<'_>, as_nr: AsSlotIdx) {
        let mut mask = self.mask.lock();

        *mask &= !as_nr.bit();
        let live = io.read(mmu_control::IRQ_MASK).into_raw();
        io.write_reg(mmu_control::IRQ_MASK::from_raw(live & *mask));
    }

    /// Clears the latched faults of the slots in the mask and unmasks them.
    pub(super) fn enable(&self, io: &IoMem<'_>) {
        let mask = self.mask.lock();

        io.write_reg(mmu_control::IRQ_CLEAR::from_raw(*mask));
        io.write_reg(mmu_control::IRQ_MASK::from_raw(*mask));
    }

    /// Masks every slot in `IRQ_MASK`, keeping the value for `enable`.
    ///
    /// Holds the lock so the write cannot interleave with `mask_slot`.
    pub(super) fn disable(&self, io: &IoMem<'_>) {
        let _mask = self.mask.lock();

        mmu_irq_disable(io);
    }

    /// Writes the mask back to `IRQ_MASK`.
    fn restore(&self, io: &IoMem<'_>) {
        let mask = self.mask.lock();

        io.write_reg(mmu_control::IRQ_MASK::from_raw(*mask));
    }
}

pub(crate) struct MmuIrq {
    /// Live page-fault IRQ mask, shared with the AS manager.
    fault_mask: Arc<PageFaultMask>,
}

/// Masks all MMU IRQ sources.
pub(crate) fn mmu_irq_disable(io: &IoMem<'_>) {
    io.write_reg(mmu_control::IRQ_MASK::from_raw(0));
}

/// Registers the MMU IRQ handler with the sources masked.
///
/// # Safety
///
/// Callers must not `mem::forget()` the resulting registration or otherwise prevent its
/// `Drop` implementation from running.
pub(crate) unsafe fn mmu_irq_init<'drm>(
    pdev: &'drm platform::Device<Bound>,
    tdev: ARef<TyrDrmDevice>,
    iomem: Arc<DevresIoMem<SZ_2M>>,
    fault_mask: Arc<PageFaultMask>,
) -> Result<impl PinInit<ThreadedRegistration<'drm, TyrIrq<'drm, MmuIrq>>, Error> + 'drm> {
    // The caller unmasks the sources once the handler is registered.
    iomem
        .access(pdev.as_ref())?
        .write_reg(mmu_control::IRQ_MASK::from_raw(0));

    // SAFETY: The caller guarantees that the registration is not leaked.
    Ok(unsafe { TyrIrq::request(pdev, tdev, c"mmu", c"mmu", iomem, MmuIrq { fault_mask }) })
}

impl TyrIrqTrait for MmuIrq {
    fn read_status(&self, io: &IoMem<'_>) -> u32 {
        io.read(mmu_control::IRQ_STATUS).into_raw()
    }

    fn disable_all(&self, io: &IoMem<'_>) {
        io.write_reg(mmu_control::IRQ_MASK::from_raw(0));
    }

    fn reenable(&self, io: &IoMem<'_>) {
        self.fault_mask.restore(io);
    }

    fn read_raw_status(&self, io: &IoMem<'_>) -> u32 {
        io.read(mmu_control::IRQ_RAWSTAT).into_raw()
    }

    fn clear_status(&self, io: &IoMem<'_>, status: u32) {
        io.write_reg(mmu_control::IRQ_CLEAR::from_raw(status));
    }

    fn mask(&self) -> u32 {
        self.fault_mask.get()
    }

    fn handle(&self, tdev: &TyrDrmDevice, io: &IoMem<'_>, status: u32) {
        let fault_bits = status & u32::from(PAGE_FAULT_BITS);
        if fault_bits == 0 {
            return;
        }

        let mut faults = [DecodedFault::EMPTY; MAX_AS];
        let _ = decode_faults(tdev, fault_bits, io, &mut faults);
        let mut mcu_vm_fault = false;

        // Flag the faulting AS slots and tear their MMU programming
        // down before the scheduler tick runs, so any further GPU
        // accesses to those VMs fault immediately instead of generating
        // a fault storm while the scheduler evicts the owning groups.
        if let Some(guard) = tdev.registration_guard() {
            guard.registration_data_with(|reg_data| {
                let mut as_manager = reg_data.mmu.as_manager.lock();
                for (as_idx, fault) in faults.iter_mut().enumerate() {
                    if fault_bits & (1u32 << as_idx) == 0 {
                        continue;
                    }
                    // Clone so the slot_data borrow of as_manager ends before
                    // disable_vm takes &mut self.
                    let Some(vm_as_data) = as_manager.slot_data(as_idx).cloned() else {
                        continue;
                    };
                    let (group_id, group_uid, csg_id) = vm_as_data.bound_group();
                    fault.group_id = group_id;
                    fault.group_uid = group_uid;
                    fault.csg_id = csg_id;
                    mcu_vm_fault |= core::ptr::eq(&*vm_as_data, reg_data.fw.vm_as_data());
                    vm_as_data.unhandled_fault.store(true, Relaxed);
                    if let Err(e) = as_manager.disable_vm(&vm_as_data) {
                        dev_err!(
                            tdev.as_ref(),
                            "mmu_irq: disable_vm({}) failed: {:?}\n",
                            as_idx,
                            e
                        );
                    }
                }
            });
        }

        report_decoded_faults(tdev, fault_bits, &faults);

        if mcu_vm_fault {
            tdev.reset.schedule();
        }

        TyrDrmDeviceData::schedule_tick(&ARef::from(tdev));
    }
}
