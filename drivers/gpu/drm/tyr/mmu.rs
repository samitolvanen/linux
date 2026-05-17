// SPDX-License-Identifier: GPL-2.0 or MIT

//! Memory Management Unit (MMU) driver for the Tyr GPU.
//!
//! This module manages GPU address spaces and virtual memory (VM) operations through
//! hardware MMU slots. It provides functionality for flushing page tables and
//! managing VM updates for active address spaces.
//!
//! The MMU coordinates with the [`AddressSpaceManager`] to handle hardware
//! address space allocation and page table operations, using [`SlotManager`]
//! to track which address spaces are currently active in hardware slots.
//!
//! [`AddressSpaceManager`]: address_space::AddressSpaceManager
//! [`SlotManager`]: crate::slot::SlotManager

use core::ops::Range;

use kernel::{
    device::Bound,
    devres::Devres,
    new_mutex,
    platform,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        Arc,
        ArcBorrow,
        Mutex, //
    }, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData,
        TyrPlatformDriverData, //
    },
    gpu::GpuInfo,
    mmu::address_space::{
        AddressSpaceManager,
        VmAsData, //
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

/// MMU component of the GPU.
///
/// This is used to bind VM objects to an AS (Address Space) slot
/// and make the VM active on the GPU.
///
/// All operations acquire an internal lock, allowing concurrent access from multiple
/// threads. Methods may block if another thread holds the lock.
#[pin_data]
pub(crate) struct Mmu {
    /// Total number of hardware AS slots reported by the GPU.
    as_slot_count: usize,

    /// Gate serializing reset-sensitive AS operations against resets and the
    /// power-down. Shared with the reset controller.
    hw_gate: Arc<HwGate>,

    /// Live page-fault IRQ mask. The AS manager updates it, and the MMU IRQ
    /// handler reads it.
    pub(crate) fault_mask: Arc<irq::PageFaultMask>,

    /// Manages the allocation of hardware MMU slots to GPU address spaces.
    ///
    /// Tracks which address spaces are currently active in hardware slots and
    /// coordinates address space operations like flushing and VM updates.
    ///
    /// This mutex also protects individual [`Seat`]s that are wrapped with
    /// `LockedBy<Seat, SlotManager<...>>` to share the same lock protection.
    ///
    /// [`Seat`]: crate::slot::Seat
    #[pin]
    pub(crate) as_manager: Mutex<AsSlotManager>,

    /// Whether the flush of an update failed, so the pages it unmapped can still
    /// be written. Only stopping the GPU clears it.
    pub(crate) flush_owed: Atomic<bool>,
}

impl Mmu {
    /// Create an MMU component for this device.
    pub(crate) fn new(
        pdev: &platform::Device,
        iomem: ArcBorrow<'_, Devres<IoMem>>,
        gpu_info: &GpuInfo,
        reset: ResetHandle,
    ) -> Result<Arc<Mmu>> {
        let va_bits = MMU_FEATURES::from_raw(gpu_info.mmu_features)
            .va_bits()
            .get();
        if va_bits > MAX_VA_BITS {
            dev_err!(pdev, "Unsupported VA_BITS: {}", va_bits);
            return Err(EINVAL);
        }

        let present = AS_PRESENT::from_raw(gpu_info.as_present).present().get();
        let slot_count: usize = present.count_ones().try_into()?;

        let hw_gate = reset.hw_gate();
        let fault_mask = Arc::pin_init(irq::PageFaultMask::new(), GFP_KERNEL)?;
        let as_manager = AddressSpaceManager::new(pdev, iomem, present, reset, fault_mask.clone())?;
        let mmu_init = try_pin_init!(Self{
            as_slot_count: slot_count,
            hw_gate,
            fault_mask,
            as_manager <- new_mutex!(SlotManager::new(as_manager, slot_count)?),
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
    /// Held across reset-sensitive AS MMIO so a reset or the power-down drains
    /// it before stopping the hardware. Acquired outside the AS manager lock,
    /// so a caller parked on a closed gate never holds it.
    pub(crate) fn begin_hw_access(&self) -> HwReadGuard<'_> {
        self.hw_gate.read()
    }

    /// Enters a read section like `begin_hw_access`, or returns `None` while a reset or the
    /// power-down owns the hardware.
    pub(crate) fn try_begin_hw_access(&self) -> Option<HwReadGuard<'_>> {
        self.hw_gate.try_read()
    }

    /// Clears and unmasks the page-fault IRQs of the programmed AS slots.
    pub(crate) fn enable_irq(&self, io: &IoMem) {
        self.fault_mask.enable(io);
    }

    /// Make a VM active.
    ///
    /// This implies assigning the VM to an AS slot through the slot manager.
    /// An extra user on an already-resident VM only bumps the count under the
    /// AS slot manager lock, keeping it off any in-flight page-table update.
    /// Binding a not-resident VM takes the op lock first, then fails with
    /// `EINVAL` if `refuse` returns true. Unless `may_wait`, fails with
    /// `EAGAIN` if the op lock is taken.
    pub(crate) fn activate_vm(
        &self,
        vm: ArcBorrow<'_, VmAsData>,
        may_wait: bool,
        refuse: impl FnOnce() -> bool,
    ) -> Result {
        // The `.lock()` guard is a condition temporary, so it drops before
        // the path below can take the op lock.
        if self.as_manager.lock().bump_resident_vm_users(&vm)? {
            return Ok(());
        }
        let _op = if may_wait {
            vm.lock_ops(None)
        } else {
            vm.try_lock_ops_for_tick().ok_or(EAGAIN)?
        };
        if refuse() {
            return Err(EINVAL);
        }
        let _hw = self.begin_hw_access();
        self.as_manager.lock().activate_vm(vm)
    }

    /// Returns whether an update of the VM keeps the tick from activating it.
    pub(crate) fn activation_blocked(&self, vm: &VmAsData) -> bool {
        let has_users = self.as_manager.lock().vm_has_users(vm);
        !has_users && vm.try_lock_ops_for_tick().is_none()
    }

    /// Flag the VM idle.
    ///
    /// Keeps the VM on its AS slot through the slot manager, leaving it
    /// reclaimable under pressure.
    pub(crate) fn idle_vm(&self, vm: &VmAsData) -> Result {
        self.as_manager.lock().idle_vm(vm)
    }

    /// Make the VM inactive.
    ///
    /// Evicts the VM from its AS slot through the slot manager.
    /// The per-VM op lock is taken first so a residency change cannot overlap
    /// an in-flight page-table update on the same VM.
    pub(crate) fn deactivate_vm(&self, vm: &VmAsData) -> Result {
        let _op = vm.lock_ops(None);
        let _hw = self.begin_hw_access();
        self.as_manager.lock().deactivate_vm(vm)
    }

    /// Evicts a user VM from its AS slot if no bound group still references
    /// it, or disables the address space in place while keeping the slot
    /// reserved.
    pub(crate) fn deactivate_user_vm(
        &self,
        vm: &VmAsData,
        tdev: Option<&ARef<TyrDrmDevice>>,
    ) -> Result {
        let _op = vm.lock_ops(tdev);
        let _hw = self.begin_hw_access();
        self.as_manager.lock().deactivate_user_vm(vm)
    }

    /// Disables an unusable VM's address space, keeping its AS slot bound.
    ///
    /// The caller holds the VM's op lock and a `begin_hw_access()` guard.
    pub(crate) fn disable_vm(&self, vm: &VmAsData) -> Result {
        self.as_manager.lock().disable_vm(vm)
    }

    /// Releases every resident VM's hardware AS slot for runtime suspend.
    ///
    /// Runs with the GPU still clocked and the MCU halted, so the eviction
    /// MMIO completes. A slot whose eviction fails keeps its binding and
    /// page tables until `Mmu::release`. Takes no VM op lock.
    ///
    /// Returns whether an eviction failed or a flush is owed.
    pub(crate) fn suspend(&self) -> bool {
        self.as_manager.lock().suspend() || self.flush_owed.load(Relaxed)
    }

    /// Returns whether a slot or a flush may still be active after `suspend`.
    pub(crate) fn needs_reset(&self) -> bool {
        let as_manager = self.as_manager.lock();
        self.flush_owed.load(Relaxed) || as_manager.needs_reset()
    }

    /// Releases the slot bindings and ends an owed flush once the GPU is
    /// stopped. A slot may still be programmed, which `needs_reset` reports.
    pub(crate) fn release(&self) {
        let mut as_manager = self.as_manager.lock();
        as_manager.release_vms();
        self.flush_owed.store(false, Relaxed);
    }

    /// Releases the slot bindings after a reset, which left no slot programmed.
    pub(crate) fn release_after_reset(&self, iomem: &Devres<IoMem>) {
        self.as_manager.lock().clear_hw_state();
        self.release();
        if let Some(io) = iomem.try_access() {
            self.fault_mask.mask_all(&io);
        }
    }

    /// Returns the AS slot index `vm` is currently bound to, or `None`
    /// if it is idle or not resident.
    ///
    /// An idle VM reports `None` even though its slot stays programmed
    /// until it is reclaimed. A VM whose activation timed out still reports
    /// its slot.
    ///
    /// The returned value is a snapshot taken under the AS slot manager
    /// mutex. Callers that act on the slot id must serialize their use
    /// against `Mmu::deactivate_vm`; otherwise the AS slot manager
    /// may evict the VM in between.
    pub(crate) fn vm_as_slot(&self, vm: &VmAsData) -> Option<u8> {
        self.as_manager.lock().vm_as_slot(vm)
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
    pub(crate) fn start_vm_update(&self, vm: &VmAsData, region: &Range<u64>) -> Result {
        self.as_manager.lock().start_vm_update(vm, region)
    }

    /// Widens the active lock to cover a larger region.
    ///
    /// `region` must contain the currently locked range so the GPU stays
    /// stalled over it while the update completes. If the region is empty or
    /// the VM is not resident, this is a NOP.
    pub(crate) fn extend_vm_update(&self, vm: &VmAsData, region: &Range<u64>) -> Result {
        self.as_manager.lock().extend_vm_update(vm, region)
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
        vm: &VmAsData,
        region: &Range<u64>,
        removed: &mut RemovedVas,
    ) -> Result {
        let mut as_manager = self.as_manager.lock();
        let result = as_manager.end_vm_update(vm, region);
        if matches!(result, Err(e) if update_blocked(e)) {
            self.flush_owed.store(true, Relaxed);
        }
        if self.flush_owed.load(Relaxed) {
            as_manager.removed.append(removed);
        }
        result
    }

    /// Releases the mappings kept for a failed flush, unless one is still owed.
    pub(crate) fn release_removed(&self) {
        let removed = {
            let mut as_manager = self.as_manager.lock();
            if self.flush_owed.load(Relaxed) {
                return;
            }
            core::mem::take(&mut as_manager.removed)
        };
        removed.release();
    }
}

/// Returns whether a VM update failed with `e` because the VM's address space
/// is stuck. A reset, suspend or unbind releases it.
pub(crate) fn update_blocked(e: Error) -> bool {
    e == EBUSY || e == ETIMEDOUT
}

/// Stops the MMU for a GPU reset.
///
/// Only the MMU IRQ is suspended. No AS commands are issued. The reset
/// may have been scheduled because an AS command or cache flush is
/// stuck.
pub(crate) fn pre_reset(tdev: &TyrDrmDeviceData, iomem: &Devres<IoMem>) {
    tdev.mmu_irq
        .reset_suspend(iomem, |io| tdev.mmu.fault_mask.disable(io));
}

/// Restores the MMU after a GPU reset.
///
/// A completed reset left every AS slot unprogrammed, so every recorded
/// binding is released, the page-fault mask is emptied, and the next
/// activation reprograms the slot. A failed reset may have left the slots
/// programmed, so their bindings and page tables are kept. The MMU IRQ is
/// then re-enabled.
pub(crate) fn post_reset(tdev: &TyrDrmDeviceData, iomem: &Devres<IoMem>, reset_failed: bool) {
    if !reset_failed {
        // The reset worker holds the closed gate here, so the release must not
        // take a VM op lock and goes through the AS slot manager directly. A
        // span parked on the closed gate re-checks residency when it resumes,
        // so releasing the binding is enough.
        tdev.mmu.release_after_reset(iomem);
    }

    tdev.mmu_irq
        .reset_resume(iomem, |io| tdev.mmu.enable_irq(io));
}

/// Releases the resident AS slots and stops the MMU IRQ for runtime
/// suspend. Returns the result of `Mmu::suspend`.
pub(crate) fn suspend(dev: &platform::Device<Bound>, data: Pin<&TyrPlatformDriverData>) -> bool {
    let bound = dev.as_ref();
    let tdev = &data.device;
    let stuck = tdev.mmu.suspend();
    tdev.mmu_irq
        .quiesce(bound, &tdev.iomem, irq::mmu_irq_disable);
    stuck
}

/// Accepts AS commands again and re-enables the MMU IRQ for runtime resume. The
/// caller resets a stuck GPU first.
pub(crate) fn resume(dev: &platform::Device<Bound>, data: Pin<&TyrPlatformDriverData>) -> Result {
    let io = data.device.iomem.access(dev.as_ref())?;
    data.device.mmu.as_manager.lock().resume();
    data.device.mmu_irq.clear_suspended();
    data.device.mmu.enable_irq(io);
    Ok(())
}

/// Releases the AS slot bindings kept by failed evictions and the mappings kept
/// for a failed flush, once the GPU is halted. Also releases the binding a
/// failed firmware VM activation keeps at probe.
pub(crate) fn unbind(mmu: &Mmu) {
    mmu.release();
    mmu.release_removed();
}
