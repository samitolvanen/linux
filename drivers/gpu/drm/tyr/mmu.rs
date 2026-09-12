// SPDX-License-Identifier: GPL-2.0 or MIT

//! Memory Management Unit (MMU) module.
//!
//! The GPU MMU provides a limited number of memory address spaces for use by command streams.
//! The MMU translates virtual addresses to physical addresses and manages memory configuration
//! and access permissions.
//!
//! This MMU module is essentially a locked wrapper around a [`SlotManager`] instance.
//! The [`SlotManager`] manages the assignment of virtual address spaces to hardware address-space
//! (AS) slots. MMU commands such as updates and flushes are carried out by the
//! [`AddressSpaceManager`] which actually writes to the MMU registers.

use core::ops::Range;

use kernel::{
    device::Bound,
    io::mem::DevresIoMem,
    new_mutex,
    num::casts::FromSafeCast,
    platform,
    prelude::*,
    sizes::{
        SZ_2M,
        SZ_4K, //
    },
    sync::{
        atomic::{
            Acquire,
            Atomic,
            Release, //
        },
        Arc,
        ArcBorrow,
        Mutex, //
    },
    transmute::AsBytes,
    uapi, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmRegistrationData, //
    },
    gpu::GpuInfo,
    irq::{
        quiesce,
        unquiesce, //
    },
    mmu::address_space::{
        AddressSpaceManager,
        VmAsData,
        VmOpGuard, //
    },
    regs::{
        gpu_control::{
            FlushMode,
            AS_PRESENT,
            MMU_FEATURES, //
        },
        MAX_AS, //
    },
    reset::{
        hw_gate::{
            HwGate,
            HwReadGuard, //
        },
        ResetHandle, //
    },
    slot::SlotManager,
    vm::RemovedVas, //
};

pub(crate) mod address_space;
pub(crate) mod faults;
pub(crate) mod irq;

pub(crate) type AsSlotManager = SlotManager<AddressSpaceManager, MAX_AS>;

/// Largest VA_BITS value that TRANSCFG.INA_BITS can encode.
const MAX_VA_BITS: u32 = 48;

/// Page sizes the GPU MMU can map, as an io-pgtable page size bitmap.
pub(crate) const PAGE_SIZE_BITMAP: usize = SZ_4K | SZ_2M;

/// MMU information that can be queried by userspace.
///
/// # Invariants
///
/// - The layout of this struct is identical to the C `struct drm_panthor_mmu_info`.
#[repr(transparent)]
pub(crate) struct MmuInfo(uapi::drm_panthor_mmu_info);

impl MmuInfo {
    pub(crate) fn new() -> Self {
        Self(uapi::drm_panthor_mmu_info {
            page_size_bitmap: u64::from_safe_cast(PAGE_SIZE_BITMAP),
        })
    }
}

// SAFETY: `MmuInfo`'s invariant guarantees that it is the same type that is
// already exposed to userspace by the C driver, so it fulfills the
// requirements for `AsBytes`.
unsafe impl AsBytes for MmuInfo {}

/// Locked wrapper for carrying out virtual memory (VM) operations on the MMU.
#[pin_data]
pub(crate) struct Mmu {
    /// Total number of hardware AS slots reported by the GPU.
    as_slot_count: usize,

    /// Gate serializing reset-sensitive AS operations against the reset
    /// worker. Shared with the reset controller that closes it.
    hw_gate: Arc<HwGate>,

    /// Live page-fault IRQ mask. The AS manager updates it, and the MMU IRQ
    /// handler reads it.
    pub(crate) fault_mask: Arc<irq::PageFaultMask>,

    /// Slot Manager instance used to allocate hardware slots and write to MMU registers.
    #[pin]
    pub(crate) as_manager: Mutex<AsSlotManager>,

    /// Whether the flush of an update failed, so the pages it unmapped can still
    /// be written. Only stopping the GPU clears it.
    flush_owed: Atomic<bool>,
}

impl Mmu {
    /// Create an MMU component for this device.
    pub(crate) fn new(
        pdev: &platform::Device<Bound>,
        iomem: Arc<DevresIoMem<SZ_2M>>,
        gpu_info: &GpuInfo,
        reset: ResetHandle,
    ) -> Result<Arc<Mmu>> {
        let va_bits = MMU_FEATURES::from_raw(gpu_info.mmu_features)
            .va_bits()
            .get();
        if va_bits > MAX_VA_BITS {
            dev_err!(pdev, "Unsupported VA_BITS: {}\n", va_bits);
            return Err(EINVAL);
        }

        let present = AS_PRESENT::from_raw(gpu_info.as_present).present().get();
        let slot_count: usize = present.count_ones().try_into()?;

        let hw_gate = reset.hw_gate();
        let fault_mask = Arc::pin_init(irq::PageFaultMask::new(), GFP_KERNEL)?;
        let address_space_manager =
            AddressSpaceManager::new(pdev, iomem, present, reset, fault_mask.clone())?;
        let as_slot_manager =
            SlotManager::new(address_space_manager, slot_count).inspect_err(|e| {
                dev_err!(
                    pdev,
                    "Failed to initialize MMU slot manager with {} slots: {:?}",
                    slot_count,
                    e
                );
            })?;
        let mmu_init = try_pin_init!(Self{
            as_slot_count: slot_count,
            hw_gate,
            fault_mask,
            as_manager <- new_mutex!(as_slot_manager),
            flush_owed: Atomic::new(false),
        });
        Arc::pin_init(mmu_init, GFP_KERNEL)
    }

    /// Returns the total number of hardware AS slots present on the GPU.
    ///
    /// AS slot 0 is permanently reserved for the firmware MCU VM, so the
    /// count of slots available to user VMs is `as_slot_count() - 1`.
    pub(crate) fn as_slot_count(&self) -> usize {
        self.as_slot_count
    }

    /// Enters a read section on the reset hardware-access gate.
    ///
    /// Held across reset-sensitive AS MMIO so the reset worker drains it
    /// before wiping the hardware. Acquired outside the AS manager lock, so a
    /// caller parked on a closed gate never holds it.
    pub(crate) fn begin_hw_access(&self) -> HwReadGuard<'_> {
        self.hw_gate.read()
    }

    /// Enters a read section like `begin_hw_access`, or returns `None` while a reset owns the
    /// hardware.
    pub(crate) fn try_begin_hw_access(&self) -> Option<HwReadGuard<'_>> {
        self.hw_gate.try_read()
    }

    /// Clears and unmasks the page-fault IRQs of the programmed AS slots.
    pub(crate) fn enable_irq(&self, io: &IoMem<'_>) {
        self.fault_mask.enable(io);
    }

    /// Assign a VM to an AS slot, provide a translation table,
    /// and update the MMU to make the VM resident.
    ///
    /// An extra user on an already-resident VM only bumps the count under the
    /// AS slot manager lock, keeping it off any in-flight page-table update.
    /// Binding a not-resident VM takes the op lock first, then fails with
    /// `EINVAL` if `refuse` returns true.
    pub(crate) fn activate_vm(
        &self,
        vm_as_data: ArcBorrow<'_, VmAsData>,
        refuse: impl FnOnce() -> bool,
    ) -> Result {
        // The `.lock()` guard is a condition temporary, so it drops before
        // the path below can take the op lock.
        if self.as_manager.lock().bump_resident_vm_users(&vm_as_data)? {
            return Ok(());
        }
        let op = vm_as_data.lock_ops();
        if refuse() {
            return Err(EINVAL);
        }
        if op.page_table().try_access().is_none() {
            return Err(ENODEV);
        }
        let _hw = self.begin_hw_access();
        self.as_manager.lock().activate_vm(vm_as_data)
    }

    /// Flag the VM idle.
    ///
    /// Keeps the VM on its AS slot through the slot manager, leaving it
    /// reclaimable under pressure.
    pub(crate) fn idle_vm(&self, vm_as_data: &VmAsData) -> Result {
        self.as_manager.lock().idle_vm(vm_as_data)
    }

    /// Evict a VM from its AS slot and flush the MMU.
    ///
    /// The per-VM op lock is taken first so a residency change cannot overlap
    /// an in-flight page-table update on the same VM.
    pub(crate) fn deactivate_vm(&self, vm_as_data: &VmAsData) -> Result {
        let op = vm_as_data.lock_ops();
        let _hw = self.begin_hw_access();
        self.as_manager.lock().deactivate_vm(op.vm_as_data())
    }

    /// Disables an unusable VM's address space, keeping its AS slot bound.
    pub(crate) fn disable_vm(&self, op: &VmOpGuard<'_>, _hw: &HwReadGuard<'_>) -> Result {
        self.as_manager.lock().disable_vm(op.vm_as_data())
    }

    /// Releases every resident VM's hardware AS slot for runtime suspend.
    ///
    /// Runs with the GPU still clocked and the MCU halted, so the eviction
    /// MMIO completes. A slot whose eviction fails keeps its binding and
    /// page tables. Takes no VM op lock.
    pub(crate) fn suspend(&self) {
        self.as_manager.lock().suspend()
    }

    /// Returns whether the VM kept its AS slot across a runtime suspend.
    pub(crate) fn needs_resume_for_update(&self, vm_as_data: &VmAsData) -> bool {
        self.as_manager.lock().needs_resume_for_update(vm_as_data)
    }

    /// Returns the AS slot index the VM is currently bound to, or `None`
    /// if it is not resident.
    ///
    /// The returned value is a snapshot taken under the AS slot manager
    /// mutex. Callers that act on the slot id must serialize their use
    /// against `Mmu::deactivate_vm`. Otherwise the AS slot manager
    /// may evict the VM in between.
    pub(crate) fn vm_as_slot(&self, vm_as_data: &VmAsData) -> Option<u8> {
        self.as_manager.lock().vm_as_slot(vm_as_data)
    }

    /// Cleans the L2 and LSC caches and waits for completion.
    ///
    /// Used on suspend so that firmware-written state (CSG suspend
    /// buffers) is in memory before the GPU loses power.
    pub(crate) fn flush_caches(&self) -> Result {
        self.as_manager.lock().gpu_flush_caches(
            MAX_AS,
            FlushMode::Clean,
            FlushMode::Clean,
            FlushMode::None,
        )
    }

    /// Flags the start of a VM update.
    ///
    /// If the VM is resident, any GPU access on the memory range being
    /// updated will be blocked until `Mmu::end_vm_update()` is called.
    /// This guarantees the atomicity of a VM update.
    /// If the region is empty or the VM is not resident, this is a NOP.
    pub(crate) fn start_vm_update(
        &self,
        op: &VmOpGuard<'_>,
        _hw: &HwReadGuard<'_>,
        region: &Range<u64>,
    ) -> Result {
        self.as_manager
            .lock()
            .start_vm_update(op.vm_as_data(), region)
    }

    /// Widens the active lock to cover a larger region.
    ///
    /// `region` must contain the currently locked range so the GPU stays
    /// stalled over it while the update completes. If the region is empty or
    /// the VM is not resident, this is a NOP.
    pub(crate) fn extend_vm_update(
        &self,
        op: &VmOpGuard<'_>,
        _hw: &HwReadGuard<'_>,
        region: &Range<u64>,
    ) -> Result {
        self.as_manager
            .lock()
            .extend_vm_update(op.vm_as_data(), region)
    }

    /// Flags the end of a VM update.
    ///
    /// If the VM is resident, this will let GPU accesses on the updated
    /// range go through, in case any of them were blocked.
    /// If the region is empty or the VM is not resident, this is a NOP.
    ///
    /// The AS manager takes over the mappings in `removed` if a flush is owed.
    pub(crate) fn end_vm_update(
        &self,
        op: &VmOpGuard<'_>,
        _hw: &HwReadGuard<'_>,
        region: &Range<u64>,
        removed: &mut RemovedVas,
    ) -> Result {
        let mut as_manager = self.as_manager.lock();
        let result = as_manager.end_vm_update(op.vm_as_data(), region);
        if matches!(result, Err(e) if update_blocked(e)) {
            self.flush_owed.store(true, Release);
        }
        if self.flush_owed.load(Acquire) {
            as_manager.removed.append(removed);
        }
        result
    }

    /// Clears `flush_owed` after the GPU has stopped and returns its prior
    /// value.
    pub(crate) fn clear_flush_owed(&self) -> bool {
        self.flush_owed.xchg(false, Release)
    }

    /// Releases the mappings kept for a failed flush, unless one is still owed.
    pub(crate) fn release_removed(&self) {
        let removed = {
            let mut as_manager = self.as_manager.lock();
            if self.flush_owed.load(Acquire) {
                return;
            }
            core::mem::take(&mut as_manager.removed)
        };
        removed.release();
    }
}

/// Fails with `EBUSY` while a failed MMU flush can still write to any BO.
///
/// Once the device is unbound, `suspend_at_unbind` has already halted the
/// hardware.
pub(crate) fn check_flushed(dev: &TyrDrmDevice) -> Result {
    let guard = dev.registration_guard();
    if guard.is_some_and(|g| g.registration_data_with(|data| data.mmu.flush_owed.load(Acquire))) {
        return Err(EBUSY);
    }
    Ok(())
}

/// Returns whether a VM update failed with `e` because the VM's address space
/// is stuck or kept across a suspend. A reset, resume or unbind releases it.
pub(crate) fn update_blocked(e: Error) -> bool {
    e == EBUSY || e == ETIMEDOUT
}

/// Stops the MMU for a GPU reset.
///
/// Only the MMU IRQ is suspended. No AS commands are issued. The reset
/// may have been scheduled because an AS command or cache flush is
/// stuck.
pub(crate) fn pre_reset(reg_data: &TyrDrmRegistrationData<'_>, io: &IoMem<'_>) {
    quiesce(&reg_data.mmu_irq, io, |io| {
        reg_data.mmu.fault_mask.disable(io)
    });
}

/// Restores the MMU after a GPU reset.
///
/// A completed reset left every AS slot unprogrammed, so every recorded
/// binding is released, the page-fault mask is emptied, and the next
/// activation reprograms the slot. A failed reset may have left the slots
/// programmed, so their bindings and page tables are kept. The MMU IRQ is
/// then re-enabled.
pub(crate) fn post_reset(
    reg_data: &TyrDrmRegistrationData<'_>,
    io: &IoMem<'_>,
    reset_failed: bool,
) {
    if !reset_failed {
        // The reset worker holds the closed gate here, so the release must not
        // take a VM op lock and goes through the AS slot manager directly. A
        // span parked on the closed gate re-checks residency when it resumes,
        // so releasing the binding is enough.
        let mut as_manager = reg_data.mmu.as_manager.lock();
        as_manager.release_vms();
        reg_data.mmu.fault_mask.mask_all(io);
        reg_data.mmu.flush_owed.store(false, Release);
    }

    unquiesce(&reg_data.mmu_irq, io, |io| reg_data.mmu.enable_irq(io));
}

/// Releases the resident AS slots and stops the MMU IRQ for runtime
/// suspend.
pub(crate) fn suspend(reg_data: &TyrDrmRegistrationData<'_>, io: &IoMem<'_>) {
    reg_data.mmu.suspend();
    quiesce(&reg_data.mmu_irq, io, irq::mmu_irq_disable);
}

/// Re-enables the MMU IRQ for runtime resume.
///
/// Bindings kept by failed suspend evictions are released after the power
/// cycle if `release` is set. The caller clears it on an unusable device,
/// which keeps them as `post_reset` does after a failed reset. The MCU VM's
/// binding is always released. `Firmware` keeps its page table alive, and
/// the boot reprograms its slot.
pub(crate) fn resume(reg_data: &TyrDrmRegistrationData<'_>, io: &IoMem<'_>, release: bool) {
    {
        let mut as_manager = reg_data.mmu.as_manager.lock();
        as_manager.resume(release);
        as_manager.release_vm(reg_data.fw.vm_as_data());
        if release {
            reg_data.mmu.flush_owed.store(false, Release);
        }
    }
    unquiesce(&reg_data.mmu_irq, io, |io| reg_data.mmu.enable_irq(io));
}

/// Releases the AS slot bindings kept by failed evictions and the mappings kept
/// for a failed flush, once the GPU is halted.
pub(crate) fn unbind(mmu: &Mmu) {
    mmu.as_manager.lock().release_vms();
    mmu.flush_owed.store(false, Release);
    mmu.release_removed();
}
