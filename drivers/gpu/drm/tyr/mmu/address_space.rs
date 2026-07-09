// SPDX-License-Identifier: GPL-2.0 or MIT

//! GPU address space management and hardware operations.
//!
//! This module manages GPU hardware address spaces (AS), including configuration,
//! command submission, and page table update regions. It handles the hardware
//! interaction for MMU operations through MMIO register access.
//!
//! The [`AddressSpaceManager`] implements [`SlotOperations`] to integrate with
//! the slot management system, enabling and configuring address spaces in the
//! hardware slots as needed.
//!
//! [`SlotOperations`]: crate::slot::SlotOperations

use core::ops::Range;
use core::sync::atomic::{
    AtomicU32,
    AtomicU64,
    Ordering, //
};

use kernel::{
    device::{
        Bound,
        Device, //
    },
    devres::Devres,
    error::Result,
    io::{
        register::Array,
        Io, //
    },
    iommu::pgtable::{
        Config,
        IoPageTable, //
    },
    new_mutex,
    num::Bounded,
    platform,
    prelude::*,
    sizes::{
        SZ_2M,
        SZ_4K, //
    },
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            AtomicFlag,
            Full,
            Relaxed, //
        },
        barrier::smp_mb,
        Arc,
        ArcBorrow,
        LockedBy,
        Mutex,
        MutexGuard, //
    },
    time::Delta, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData, //
    },
    mmu::{
        irq::PageFaultMask,
        AsSlotManager,
        Mmu, //
    },
    regs::{
        gpu_control::{
            FlushMode,
            GPU_COMMAND,
            GPU_IRQ_CLEAR,
            GPU_IRQ_RAWSTAT, //
        },
        mmu_control::mmu_as_control,
        mmu_control::mmu_as_control::*,
        MAX_AS, //
    },
    reset::ResetHandle,
    slot::{
        ActivateError,
        Seat,
        SlotOperations, //
    },
    trace,
    vm::{
        pt_alloc::{
            PageTable,
            PtAllocator, //
        },
        RemovedVas, //
    },
    wait::spin_then_poll_timeout, //
};

/// How long to busy-poll an AS command or cache flush before sleeping.
const CMD_SPIN_TIME: Delta = Delta::from_micros(50);

/// Sleep between AS command and cache flush polls once the spin ends.
const CMD_POLL_INTERVAL: Delta = Delta::from_micros(20);

/// An AS slot index checked by `AddressSpaceManager::validate_as_slot`.
///
/// The four bits cover `0..MAX_AS`, so the index is in range for the
/// per-slot arrays and masks.
///
/// # Invariants
///
/// The index is below `MAX_AS`, and its bit is set in `AS_PRESENT`.
#[derive(Clone, Copy)]
pub(super) struct ValidAs(Bounded<u32, 4>);

static_assert!(MAX_AS == 1 << 4);

impl ValidAs {
    fn new(idx: usize, as_present: u32) -> Option<Self> {
        let idx = u32::try_from(idx).ok().and_then(Bounded::try_new)?;
        if (as_present & (1 << *idx)) == 0 {
            return None;
        }
        // INVARIANT: `idx` is below `MAX_AS`, and its bit is set in `as_present`.
        Some(Self(idx))
    }

    /// Returns the index as a `usize`.
    pub(super) fn get(self) -> usize {
        *self.0 as usize
    }

    /// Returns the bit of this slot in the MMU IRQ registers.
    pub(super) fn bit(self) -> u32 {
        1 << *self.0
    }
}

/// Hardware address space configuration registers.
///
/// Contains register values for configuring a GPU MMU address space.
#[derive(Clone, Copy)]
struct AddressSpaceConfig {
    /// Translation configuration.
    ///
    /// Controls address translation mode, address range restrictions, translation table
    /// walk attributes, and access permission settings for this address space.
    transcfg: u64,

    /// Translation table base address.
    ///
    /// The address of the top level of a translation table structure.
    transtab: u64,

    /// Memory attributes.
    ///
    /// Defines memory attribute indirection entries that control cacheability
    /// and other memory access properties for the address space.
    memattr: u64,
}

/// Holds the op lock of a VM.
#[must_use = "the op lock is released when the guard is dropped"]
pub(crate) struct VmOpGuard<'a> {
    _op_lock: MutexGuard<'a, ()>,
    /// Declared after `_op_lock`, so it drops once the lock is released.
    _retry: Option<RetryTick<'a>>,
}

/// Schedules a new tick on drop if a tick found the op lock of the VM taken.
struct RetryTick<'a> {
    tick_wanted: &'a AtomicFlag,
    tdev: &'a ARef<TyrDrmDevice>,
}

impl Drop for RetryTick<'_> {
    fn drop(&mut self) {
        // Pairs with the barrier in `VmAsData::try_lock_ops_for_tick`.
        smp_mb();
        if self.tick_wanted.load(Relaxed) {
            TyrDrmDeviceData::schedule_tick(self.tdev);
        }
    }
}

/// Virtual memory (VM) address space data for GPU MMU operations.
///
/// Contains all resources and information needed by the [`AddressSpaceManager`]
/// to activate a VM in a hardware address space slot.
///
/// On activation, we will pass an [`Arc`]<[`VmAsData`]> that will be stored in
/// the slot to make sure the page table and the underlying resources
/// (pages) used by the AS slot won't go away while the MMU points to
/// those.
///
/// The `as_seat` field uses [`LockedBy`] to ensure safe concurrent access to
/// the slot assignment state, protected by the [`AsSlotManager`] lock.
#[pin_data]
pub(crate) struct VmAsData {
    /// Tracks this VM's binding to a hardware address space slot.
    as_seat: LockedBy<Seat, AsSlotManager>,

    /// Number of groups currently bound to a CSG slot that use this VM.
    ///
    /// The AS slot stays pinned (non-reclaimable) while this is non-zero,
    /// and becomes reclaimable once the last group unbinds.
    as_active_users: LockedBy<u32, AsSlotManager>,

    /// Virtual address bits for this address space.
    va_bits: u8,

    /// True if the GPU's page-table walks are coherent with the CPU
    /// caches.
    coherent: bool,

    /// Set by the MMU IRQ handler when this AS slot took a page fault
    /// the in-kernel handler could not service. The scheduler reads it
    /// during the next tick to terminate any groups bound to this VM.
    pub(crate) unhandled_fault: Atomic<bool>,

    /// Serializes page-table update spans on this VM against hardware
    /// residency changes, so the GPU never translates against a page
    /// table that is being modified.
    #[pin]
    op_lock: Mutex<()>,

    /// Set by a tick that found `op_lock` taken. Cleared only by
    /// `lock_ops_for_update`, which waits for a tick.
    tick_wanted: AtomicFlag,

    /// Provides the memory backing the page tables of this VM.
    pub(crate) pt_allocator: Arc<PtAllocator>,

    /// Pool handle of the group currently bound to a CSG slot whose VM
    /// is this one, or [`u64::MAX`] when no such group is bound.
    /// Updated by the scheduler at CSG slot activate / evict so the
    /// MMU IRQ handler can resolve the faulting AS slot back to a
    /// group without taking any scheduler lock.
    pub(crate) bound_group_id: AtomicU64,

    /// Reuse-proof uid of the bound group, or [`u64::MAX`] when no group
    /// is bound. Paired with [`Self::bound_group_id`] and updated at the
    /// same sites, so the MMU fault tracepoint can name the exact group
    /// instance even after the pool handle has been reused.
    pub(crate) bound_group_uid: AtomicU64,

    /// CSG slot index the bound group occupies, or [`u32::MAX`] when
    /// no group is bound. Paired with [`Self::bound_group_id`] and
    /// updated at the same sites.
    pub(crate) bound_csg_id: AtomicU32,

    /// Pool handle of the VM owning this address-space data, or `0`
    /// before the owning VM has been inserted into the pool. Mirrors
    /// `VmExec::handle` so the AS-lifecycle tracepoints can correlate
    /// with the `as_slot_assign` / `vm_bind` events. Downstream-only
    /// debug aid.
    vm_id: AtomicU64,

    /// Page table.
    ///
    /// Managed by devres to ensure proper cleanup. The page table maps
    /// GPU virtual addresses to physical addresses for this VM.
    #[pin]
    pub(crate) page_table: Devres<PageTable>,
}

impl VmAsData {
    /// Creates a new VM address space data structure.
    ///
    /// Initializes the page table for the address space.
    pub(crate) fn new<'a>(
        mmu: &'a Mmu,
        pdev: &'a platform::Device,
        va_bits: u32,
        pa_bits: u32,
        coherent: bool,
    ) -> Result<impl pin_init::PinInit<VmAsData, Error> + 'a> {
        // SAFETY: pdev is a bound device.
        let dev = unsafe { pdev.as_ref().as_bound() };

        let pt_config = Config {
            quirks: 0,
            pgsize_bitmap: SZ_4K | SZ_2M,
            ias: va_bits,
            oas: pa_bits,
            coherent_walk: coherent,
        };

        let pt_allocator = Arc::pin_init(PtAllocator::new(), GFP_KERNEL)?;
        let page_table_init = IoPageTable::new_with_alloc(dev, pt_config, pt_allocator.clone());

        Ok(try_pin_init!(Self {
            as_seat: LockedBy::new(&mmu.as_manager, Seat::NoSeat),
            as_active_users: LockedBy::new(&mmu.as_manager, 0),
            va_bits: va_bits as u8,
            coherent,
            unhandled_fault: Atomic::new(false),
            op_lock <- new_mutex!(()),
            tick_wanted: AtomicFlag::new(false),
            pt_allocator,
            bound_group_id: AtomicU64::new(u64::MAX),
            bound_group_uid: AtomicU64::new(u64::MAX),
            bound_csg_id: AtomicU32::new(u32::MAX),
            vm_id: AtomicU64::new(0),
            page_table <- page_table_init,
        }? Error))
    }

    /// Acquires the per-VM operation lock that guards page-table update
    /// spans against concurrent hardware residency changes.
    ///
    /// Lock order `{csg_slot_manager or gpuvm_unique} > vm op_lock >
    /// hw_gate read > as_manager`.
    ///
    /// `tdev` is `None` for the firmware VM, which the tick does not activate.
    pub(crate) fn lock_ops<'a>(&'a self, tdev: Option<&'a ARef<TyrDrmDevice>>) -> VmOpGuard<'a> {
        VmOpGuard {
            _op_lock: self.op_lock.lock(),
            _retry: tdev.map(|tdev| RetryTick {
                tick_wanted: &self.tick_wanted,
                tdev,
            }),
        }
    }

    /// Acquires the op lock for a page-table update, with `gpuvm_unique` held.
    /// If a tick found the lock taken, waits for a new tick first, so that
    /// back-to-back updates cannot keep a group off a free CSG slot.
    ///
    /// Must not be called in the tick, under the scheduler or CSG slot-manager
    /// mutex, in memory reclaim, or in work that the tick waits for.
    pub(crate) fn lock_ops_for_update<'a>(
        &'a self,
        tdev: Option<&'a ARef<TyrDrmDevice>>,
    ) -> VmOpGuard<'a> {
        if let Some(tdev) = tdev {
            if self.tick_wanted.xchg(false, Full) {
                TyrDrmDeviceData::schedule_tick(tdev);
                tdev.flush_tick();
            }
        }
        self.lock_ops(tdev)
    }

    /// Acquires the op lock for the tick, which serves every client and must
    /// not wait for an update of one VM. If this fails, the release of the lock
    /// schedules a new tick.
    pub(super) fn try_lock_ops_for_tick(&self) -> Option<VmOpGuard<'_>> {
        let op_lock = self.op_lock.try_lock().or_else(|| {
            // Pairs with the barrier in `RetryTick::drop`. Either this attempt
            // finds the lock released, or its holder finds the flag.
            let _ = self.tick_wanted.xchg(true, Full);
            self.op_lock.try_lock()
        })?;

        Some(VmOpGuard {
            _op_lock: op_lock,
            _retry: None,
        })
    }

    /// Tries to acquire the per-VM operation lock without waiting.
    pub(crate) fn try_lock_ops<'a>(
        &'a self,
        tdev: Option<&'a ARef<TyrDrmDevice>>,
    ) -> Option<VmOpGuard<'a>> {
        Some(VmOpGuard {
            _op_lock: self.op_lock.try_lock()?,
            _retry: tdev.map(|tdev| RetryTick {
                tick_wanted: &self.tick_wanted,
                tdev,
            }),
        })
    }

    /// Records the owning VM's pool handle for trace correlation.
    pub(crate) fn set_vm_id(&self, vm_id: u64) {
        self.vm_id.store(vm_id, Ordering::Relaxed);
    }

    /// Returns the owning VM's pool handle, or `0` if not yet set.
    fn vm_id(&self) -> u64 {
        self.vm_id.load(Ordering::Relaxed)
    }

    /// Records that the group with `group_id` / `group_uid` is now bound
    /// on `csg_id` for this VM.
    pub(crate) fn set_bound_group(&self, group_id: u64, group_uid: u64, csg_id: u32) {
        self.bound_group_id.store(group_id, Ordering::Relaxed);
        self.bound_group_uid.store(group_uid, Ordering::Relaxed);
        self.bound_csg_id.store(csg_id, Ordering::Relaxed);
    }

    /// Clears the bound-group back-pointer set by [`Self::set_bound_group`].
    pub(crate) fn clear_bound_group(&self) {
        self.bound_group_id.store(u64::MAX, Ordering::Relaxed);
        self.bound_group_uid.store(u64::MAX, Ordering::Relaxed);
        self.bound_csg_id.store(u32::MAX, Ordering::Relaxed);
    }

    /// Returns the currently bound `(group_id, group_uid, csg_id)`
    /// snapshot, or `(u64::MAX, u64::MAX, u32::MAX)` if no group is
    /// bound.
    pub(crate) fn bound_group(&self) -> (u64, u64, u32) {
        (
            self.bound_group_id.load(Ordering::Relaxed),
            self.bound_group_uid.load(Ordering::Relaxed),
            self.bound_csg_id.load(Ordering::Relaxed),
        )
    }

    /// Computes the hardware configuration for this address space.
    ///
    /// The caller must ensure that the address space is evicted and cleaned up
    /// before the `VmAsData` is dropped.
    fn as_config(&self) -> Result<AddressSpaceConfig> {
        let pt = self.page_table.try_access().ok_or(ENODEV)?;

        // The hardware computes the valid input address range as:
        //   INA_BITS_VALID = min(HW_INA_BITS, 55 - INA_BITS)
        // To configure our desired va_bits, we solve for INA_BITS:
        //   INA_BITS = 55 - va_bits
        // This assumes HW_INA_BITS (hardware capability) >= va_bits.
        let ina_bits_field_value = 55u8.checked_sub(self.va_bits).ok_or(EINVAL)?;
        let ina_bits = match ina_bits_field_value {
            7 => mmu_as_control::InaBits::Bits48,
            8 => mmu_as_control::InaBits::Bits47,
            9 => mmu_as_control::InaBits::Bits46,
            10 => mmu_as_control::InaBits::Bits45,
            11 => mmu_as_control::InaBits::Bits44,
            12 => mmu_as_control::InaBits::Bits43,
            13 => mmu_as_control::InaBits::Bits42,
            14 => mmu_as_control::InaBits::Bits41,
            15 => mmu_as_control::InaBits::Bits40,
            16 => mmu_as_control::InaBits::Bits39,
            17 => mmu_as_control::InaBits::Bits38,
            18 => mmu_as_control::InaBits::Bits37,
            19 => mmu_as_control::InaBits::Bits36,
            20 => mmu_as_control::InaBits::Bits35,
            21 => mmu_as_control::InaBits::Bits34,
            22 => mmu_as_control::InaBits::Bits33,
            23 => mmu_as_control::InaBits::Bits32,
            24 => mmu_as_control::InaBits::Bits31,
            25 => mmu_as_control::InaBits::Bits30,
            26 => mmu_as_control::InaBits::Bits29,
            27 => mmu_as_control::InaBits::Bits28,
            28 => mmu_as_control::InaBits::Bits27,
            29 => mmu_as_control::InaBits::Bits26,
            30 => mmu_as_control::InaBits::Bits25,
            _ => return Err(EINVAL),
        };

        let mut transcfg = mmu_as_control::TRANSCFG::zeroed()
            .with_ptw_memattr(mmu_as_control::PtwMemattr::WriteBack)
            .with_r_allocate(true)
            .with_mode(mmu_as_control::AddressSpaceMode::Aarch64_4K)
            .with_ina_bits(ina_bits);

        if self.coherent {
            transcfg = transcfg.with_ptw_sh(mmu_as_control::PtwShareability::OuterShareable);
        }

        let transcfg = transcfg.into_raw();

        Ok(AddressSpaceConfig {
            transcfg,
            // SAFETY: Caller ensures proper cleanup.
            transtab: unsafe { pt.ttbr() },
            memattr: MEMATTR::from_mair(pt.mair(), self.coherent).into_raw(),
        })
    }
}

/// Manages GPU hardware address spaces via MMIO register operations.
///
/// Coordinates all hardware-level address space operations including enabling,
/// disabling, flushing, and updating address spaces. Implements [`SlotOperations`]
/// to integrate with the generic slot management system.
///
/// [`SlotOperations`]: crate::slot::SlotOperations
pub(crate) struct AddressSpaceManager {
    /// Platform device reference for DMA and device operations.
    pdev: ARef<platform::Device>,

    /// Memory-mapped I/O region for GPU register access.
    iomem: Arc<Devres<IoMem>>,

    /// Bitmask of available address space slots from GPU_AS_PRESENT register.
    as_present: u32,

    /// Live page-fault IRQ mask, shared with the MMU IRQ handler.
    fault_mask: Arc<PageFaultMask>,

    /// The region locked on hardware AS slot N, if any, before the hardware
    /// rounds it up. A completed Unlock or programming the slot clears it.
    ///
    /// The lock is tracked per slot. Every Lock and Unlock on a slot goes
    /// through `as_start_update`, `as_end_update`, and `as_disable` under the
    /// `as_manager` mutex, so the region follows whichever VM occupies the slot.
    ///
    /// Boxed to keep `AddressSpaceManager` small while probe moves it by value.
    locked_region: KBox<[Option<Range<u64>>; MAX_AS]>,

    /// Whether hardware AS slot N was unprogrammed for a faulted or
    /// unusable VM, or its activation or eviction failed, while its slot
    /// binding was kept. Cleared when the slot is programmed again.
    faulty: [bool; MAX_AS],

    /// Whether hardware AS slot N may still use the page table of its VM. Set
    /// before the slot is programmed, and cleared once a disable has taken effect
    /// or the GPU is reset.
    enabled: [bool; MAX_AS],

    /// Whether hardware AS slot N stopped completing commands. A command
    /// timeout sets it, and a completed reset clears it.
    stuck: [bool; MAX_AS],

    /// Whether a cache flush timed out and may still be active. A completed
    /// reset or the flush's late completion clears it.
    flush_stuck: bool,

    /// Mappings of the updates that ended while `Mmu::flush_owed` was set.
    pub(super) removed: RemovedVas,

    /// Set from runtime suspend until resume. A binding kept by a failed
    /// eviction leaves its VM resident, so AS commands fail before touching
    /// the registers while this is set.
    suspended: bool,

    /// Reset handle for escalating stuck AS commands and cache flushes.
    reset: ResetHandle,
}

impl SlotOperations for AddressSpaceManager {
    /// VM address space data stored in each hardware slot.
    type SlotData = Arc<VmAsData>;

    type Context = ();

    /// Activates an address space in a hardware slot.
    fn activate(
        &mut self,
        slot_idx: usize,
        slot_data: &Self::SlotData,
        _ctx: &mut Self::Context,
    ) -> Result<(), ActivateError> {
        let as_config = slot_data.as_config()?;
        self.as_enable(slot_idx, &as_config, slot_data.vm_id())
    }

    /// Evicts an address space from a hardware slot.
    fn evict(
        &mut self,
        slot_idx: usize,
        slot_data: &Self::SlotData,
        _ctx: &mut Self::Context,
    ) -> Result {
        if self.iomem.try_access().is_some() {
            let slot = self.validate_as_slot(slot_idx)?;
            self.check_powered()?;
            // A stuck slot stays bound, so its faults must stay unmasked.
            self.check_not_stuck(slot)?;
            if let Err(e) = self.as_disable(slot_idx, slot_data.vm_id()) {
                self.faulty[slot.get()] = true;
                return Err(e);
            }
        }
        Ok(())
    }
}

impl AddressSpaceManager {
    /// Creates a new address space manager.
    ///
    /// Initializes the manager with references to the platform device and
    /// I/O memory region, along with the bitmask of available AS slots.
    pub(super) fn new(
        pdev: &platform::Device,
        iomem: ArcBorrow<'_, Devres<IoMem>>,
        as_present: u32,
        reset: ResetHandle,
        fault_mask: Arc<PageFaultMask>,
    ) -> Result<AddressSpaceManager> {
        if as_present.trailing_ones() != as_present.count_ones() {
            dev_err!(
                pdev,
                "Sparse AS_PRESENT mask is unsupported: {:#x}",
                as_present
            );
            return Err(EINVAL);
        }

        let locked_region = KBox::init(pin_init::init_array_from_fn(|_| None), GFP_KERNEL)?;

        Ok(Self {
            pdev: pdev.into(),
            iomem: iomem.into(),
            as_present,
            fault_mask,
            locked_region,
            faulty: [false; MAX_AS],
            enabled: [false; MAX_AS],
            stuck: [false; MAX_AS],
            flush_stuck: false,
            removed: RemovedVas::default(),
            suspended: false,
            reset,
        })
    }

    /// Returns a reference to the bound device.
    fn dev(&self) -> &Device<Bound> {
        // SAFETY: pdev is a bound device.
        unsafe { self.pdev.as_ref().as_bound() }
    }

    /// Validates that an AS slot number is within range and present in hardware.
    ///
    /// Checks that the slot index is less than [`MAX_AS`] and that
    /// the corresponding bit is set in the `as_present` mask read from the GPU.
    ///
    /// Returns [`EINVAL`] if the slot is out of range or not present in hardware.
    fn validate_as_slot(&self, as_nr: usize) -> Result<ValidAs> {
        if as_nr >= MAX_AS {
            pr_err!("AS slot {} out of valid range (max {})\n", as_nr, MAX_AS);
            return Err(EINVAL);
        }

        let Some(slot) = ValidAs::new(as_nr, self.as_present) else {
            pr_err!(
                "AS slot {} not present in hardware (AS_PRESENT={:#x})\n",
                as_nr,
                self.as_present
            );
            return Err(EINVAL);
        };
        Ok(slot)
    }

    /// Fails while the GPU is powered down for runtime suspend.
    fn check_powered(&self) -> Result {
        if self.suspended {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Fails while a timed-out cache flush may still be active, since a flush
    /// command issued during an active flush is undefined.
    fn check_flush_done(&mut self) -> Result {
        if !self.flush_stuck {
            return Ok(());
        }

        let io = self.iomem.access(self.dev())?;
        if !io.read(GPU_IRQ_RAWSTAT).clean_caches_completed() {
            // A reset in progress absorbs the timeout's request, so ask again.
            self.reset.schedule();
            return Err(ETIMEDOUT);
        }

        self.flush_stuck = false;
        Ok(())
    }

    /// Fails without polling if `slot` is already known to be stuck.
    fn check_not_stuck(&self, slot: ValidAs) -> Result {
        if self.stuck[slot.get()] {
            // A reset in progress absorbs the timeout's request, so ask again once idle.
            self.reset.schedule_if_idle();
            return Err(ETIMEDOUT);
        }
        Ok(())
    }

    /// Waits for an AS slot to become ready (not active).
    ///
    /// Returns an error if the slot is invalid, if polling times out, or if
    /// register access fails. A slot already known to be stuck fails without
    /// polling.
    fn as_wait_ready(&mut self, as_nr: usize) -> Result {
        let slot = self.validate_as_slot(as_nr)?;

        self.check_not_stuck(slot)?;

        let dev = self.dev();
        let io = self.iomem.access(dev)?;
        let op = || {
            let status_reg = STATUS::try_at(as_nr).ok_or(EINVAL)?;
            Ok(io.read(status_reg))
        };
        let cond = |status: &STATUS| -> bool { !status.active_ext() };
        let res = spin_then_poll_timeout(
            op,
            cond,
            CMD_SPIN_TIME,
            CMD_POLL_INTERVAL,
            Delta::from_millis(100),
        );
        if matches!(res, Err(e) if e == ETIMEDOUT) {
            // A stuck AS_ACTIVE bit only clears with a GPU reset.
            dev_err!(dev, "AS_ACTIVE bit stuck\n");
            trace::reset_request(trace::ResetReason::AsActiveStuck);
            self.reset.schedule();
            self.stuck[slot.get()] = true;
        }

        res.map(|_| ())
    }

    /// Sends a command to an AS slot.
    ///
    /// Returns an error if waiting for ready times out or if register write fails.
    fn as_send_cmd(&mut self, as_nr: usize, cmd: MmuCommand) -> Result {
        self.as_wait_ready(as_nr)?;
        let dev = self.dev();
        let io = self.iomem.access(dev)?;
        let command_reg = COMMAND::try_at(as_nr).ok_or(EINVAL)?;
        io.write(command_reg, COMMAND::zeroed().with_command(cmd));
        Ok(())
    }

    /// Sends a command to an AS slot and waits for completion.
    ///
    /// Returns an error if sending the command fails or if waiting for completion times out.
    fn as_send_cmd_and_wait(&mut self, as_nr: usize, cmd: MmuCommand) -> Result {
        self.as_send_cmd(as_nr, cmd)?;
        self.as_wait_ready(as_nr)?;
        Ok(())
    }

    /// Enables an AS slot with the provided configuration.
    ///
    /// Returns an error if the slot is invalid or stuck, or if register writes/commands fail.
    fn as_enable(
        &mut self,
        as_nr: usize,
        as_config: &AddressSpaceConfig,
        vm_id: u64,
    ) -> Result<(), ActivateError> {
        let slot = self.validate_as_slot(as_nr)?;
        self.check_powered()?;

        if self.stuck[slot.get()] {
            return Err(ETIMEDOUT.into());
        }

        self.enabled[slot.get()] = true;
        let dev = self.dev();
        let io = self.iomem.access(dev)?;

        self.fault_mask.unmask_slot(io, slot);

        let transtab = as_config.transtab;
        trace::as_enable(vm_id, as_nr as u32, transtab);
        io.write(
            TRANSTAB_LO::try_at(as_nr).ok_or(EINVAL)?,
            TRANSTAB_LO::from_raw(transtab as u32),
        );
        io.write(
            TRANSTAB_HI::try_at(as_nr).ok_or(EINVAL)?,
            TRANSTAB_HI::from_raw((transtab >> 32) as u32),
        );

        let transcfg = as_config.transcfg;
        io.write(
            TRANSCFG_LO::try_at(as_nr).ok_or(EINVAL)?,
            TRANSCFG_LO::from_raw(transcfg as u32),
        );
        io.write(
            TRANSCFG_HI::try_at(as_nr).ok_or(EINVAL)?,
            TRANSCFG_HI::from_raw((transcfg >> 32) as u32),
        );

        let memattr = as_config.memattr;
        io.write(
            MEMATTR_LO::try_at(as_nr).ok_or(EINVAL)?,
            MEMATTR_LO::from_raw(memattr as u32),
        );
        io.write(
            MEMATTR_HI::try_at(as_nr).ok_or(EINVAL)?,
            MEMATTR_HI::from_raw((memattr >> 32) as u32),
        );

        if let Err(e) = self.as_send_cmd_and_wait(as_nr, MmuCommand::Update) {
            // The slot may be live, so its faults stay unmasked.
            self.faulty[slot.get()] = true;
            return Err(ActivateError::RetainSlot(e));
        }
        self.faulty[slot.get()] = false;
        self.locked_region[slot.get()] = None;

        Ok(())
    }

    /// Disables an AS slot and clears its configuration.
    ///
    /// Returns an error if the slot is invalid or if register writes/commands fail.
    fn as_disable(&mut self, as_nr: usize, vm_id: u64) -> Result {
        let slot = self.validate_as_slot(as_nr)?;
        self.check_powered()?;

        trace::as_disable(vm_id, as_nr as u32);

        let dev = self.dev();
        let io = self.iomem.access(dev)?;

        self.fault_mask.mask_slot(io, slot);

        io.write(
            TRANSTAB_LO::try_at(as_nr).ok_or(EINVAL)?,
            TRANSTAB_LO::from_raw(0),
        );
        io.write(
            TRANSTAB_HI::try_at(as_nr).ok_or(EINVAL)?,
            TRANSTAB_HI::from_raw(0),
        );

        io.write(
            MEMATTR_LO::try_at(as_nr).ok_or(EINVAL)?,
            MEMATTR_LO::from_raw(0),
        );
        io.write(
            MEMATTR_HI::try_at(as_nr).ok_or(EINVAL)?,
            MEMATTR_HI::from_raw(0),
        );

        let transcfg = TRANSCFG::zeroed()
            .with_mode(AddressSpaceMode::Unmapped)
            .into_raw();

        io.write(
            TRANSCFG_LO::try_at(as_nr).ok_or(EINVAL)?,
            TRANSCFG_LO::from_raw(transcfg as u32),
        );
        io.write(
            TRANSCFG_HI::try_at(as_nr).ok_or(EINVAL)?,
            TRANSCFG_HI::from_raw((transcfg >> 32) as u32),
        );

        self.as_send_cmd_and_wait(as_nr, MmuCommand::Update)?;
        self.enabled[slot.get()] = false;

        // Unlock the region of an update in progress only once the slot is
        // off, or the GPU can walk page tables that the update frees.
        if self.locked_region[slot.get()].is_some() {
            return self.as_end_update(as_nr, vm_id);
        }

        self.gpu_flush_caches(
            as_nr,
            FlushMode::CleanInvalidate,
            FlushMode::CleanInvalidate,
            FlushMode::None,
        )?;

        Ok(())
    }

    /// Locks a region of the translation tables for an atomic update.
    ///
    /// Programs the MMU LOCKADDR register for the given address space and issues
    /// the lock command. The hardware rounds the requested range up to a
    /// power-of-two region aligned to its size.
    ///
    /// Returns an error if the slot is invalid or if register writes/commands fail.
    fn as_start_update(&mut self, as_nr: usize, region: &Range<u64>, vm_id: u64) -> Result {
        let slot = self.validate_as_slot(as_nr)?;
        self.check_powered()?;

        // An empty region locks nothing. `region.end - 1` below would
        // underflow.
        if region.is_empty() {
            return Ok(());
        }

        // A LOCK clears the slot's earlier lock, whose flush may not have
        // completed, so the new lock also covers the earlier region.
        let region = match &self.locked_region[slot.get()] {
            Some(held) => held.start.min(region.start)..held.end.max(region.end),
            None => region.clone(),
        };
        trace::as_update_start(vm_id, as_nr as u32, region.start, region.end - region.start);

        // The lock operates on full 64-byte cache lines of translation table entries.
        // Since each translation table entry (TTE) is 8 bytes, a cache line has 8 TTEs.
        // Since each TTE maps one page, the minimum locked region size will be 8 pages.
        //
        // With 4KiB pages (Aarch64_4K mode), the minimum locked region is 32KiB.
        let lock_region_min_size: u64 = 32 * 1024;

        // Count the number of trailing zero bits (zeros at the right/least-significant
        // end of the binary representation). For a power-of-two value, this equals the
        // base-2 exponent (e.g., 32 KiB = 2^15 → 15).
        let lock_region_min_size_log2 = lock_region_min_size.trailing_zeros() as u8;

        // XOR the first and last addresses to identify which bits differ between them.
        // The highest set bit in the result determines the exponent of the smallest
        // power-of-two region that can contain both addresses.
        //
        // Example:
        //   addr_xor = 0x1000 ^ 0x2FFF = 0x3FFF
        //   highest set bit in 0x3FFF is bit 13
        //   minimum region size = 2^(13 + 1) = 16 KiB
        let addr_xor = region.start ^ (region.end - 1);
        let region_size_log2 = 64 - addr_xor.leading_zeros() as u8;

        let lock_region_log2 = core::cmp::max(region_size_log2, lock_region_min_size_log2);

        // Align the LOCKADDR base address down to the lock region size (1 << lock_region_log2).
        //
        // The MMU ignores the low lock_region_log2 bits of LOCKADDR base, so ensure
        // they are cleared in software to avoid ambiguity.
        let lock_region_size = 1u64.checked_shl(lock_region_log2.into()).ok_or(EINVAL)?;
        let lockaddr_base = region.start & !(lock_region_size - 1);

        // The LOCKADDR size field encodes the lock region size as log2(size) - 1,
        // per the hardware definition. For example, a 32 KiB region is encoded as 14
        // because log2(32 KiB) = 15.
        let lockaddr_size = lock_region_log2 - 1;

        let dev = self.dev();
        let io = self.iomem.access(dev)?;

        let lockaddr_val = LOCKADDR::zeroed()
            .try_with_size(lockaddr_size)?
            .try_with_base(lockaddr_base >> 12)?
            .into_raw();

        io.write(
            LOCKADDR_LO::try_at(as_nr).ok_or(EINVAL)?,
            LOCKADDR_LO::from_raw(lockaddr_val as u32),
        );
        io.write(
            LOCKADDR_HI::try_at(as_nr).ok_or(EINVAL)?,
            LOCKADDR_HI::from_raw((lockaddr_val >> 32) as u32),
        );

        self.as_send_cmd_and_wait(as_nr, MmuCommand::Lock)?;
        self.locked_region[slot.get()] = Some(region);
        Ok(())
    }

    /// Completes an atomic translation table update.
    ///
    /// The flush must complete before the Unlock so the GPU never resumes
    /// against stale translations.
    fn as_end_update(&mut self, as_nr: usize, vm_id: u64) -> Result {
        let slot = self.validate_as_slot(as_nr)?;
        self.gpu_flush_caches(
            as_nr,
            FlushMode::CleanInvalidate,
            FlushMode::CleanInvalidate,
            FlushMode::None,
        )?;
        trace::as_update_end(vm_id, as_nr as u32);
        self.as_send_cmd_and_wait(as_nr, MmuCommand::Unlock)?;
        self.locked_region[slot.get()] = None;
        Ok(())
    }

    /// Issues the GPU-side `flush_caches` command and waits for completion.
    ///
    /// The completion bit is cleared before the command and after its completion
    /// so each call observes only its own completion event. This affects all GPU
    /// caches globally. It does not touch MMU AS lock state.
    pub(super) fn gpu_flush_caches(
        &mut self,
        as_nr: usize,
        l2: FlushMode,
        lsc: FlushMode,
        other: FlushMode,
    ) -> Result {
        self.check_powered()?;
        self.check_flush_done()?;

        let dev = self.dev();
        let io = self.iomem.access(dev)?;

        trace::gpu_flush_caches(as_nr as u32, l2 as u32, lsc as u32, other as u32);

        let gpu_cmd = GPU_COMMAND::flush_caches(l2, lsc, other);

        io.write(
            GPU_IRQ_CLEAR,
            GPU_IRQ_CLEAR::zeroed().with_clean_caches_completed(true),
        );

        io.write_reg(gpu_cmd);

        let op = || Ok(io.read(GPU_IRQ_RAWSTAT));
        let cond = |status: &GPU_IRQ_RAWSTAT| -> bool { status.clean_caches_completed() };
        let res = spin_then_poll_timeout(
            op,
            cond,
            CMD_SPIN_TIME,
            CMD_POLL_INTERVAL,
            Delta::from_millis(100),
        );

        if let Err(e) = res {
            // The GPU stopped acknowledging cache maintenance. Only a
            // reset unblocks the situation.
            dev_err!(dev, "Flush caches timeout\n");
            trace::reset_request(trace::ResetReason::CacheFlushTimeout);
            self.reset.schedule();
            self.flush_stuck = true;
            return Err(e);
        }

        io.write(
            GPU_IRQ_CLEAR,
            GPU_IRQ_CLEAR::zeroed().with_clean_caches_completed(true),
        );

        Ok(())
    }
}

impl AsSlotManager {
    /// Locks a region for translation table updates if the VM is resident.
    ///
    /// If the VM is currently assigned to a hardware slot, locks the specified
    /// memory region to make translation table updates atomic. GPU accesses to the
    /// region will be blocked until [`end_vm_update`] is called.
    ///
    /// An idle VM keeps its slot programmed in hardware, so the lock covers
    /// idle-resident VMs as well as active ones.
    ///
    /// If the region is empty or the VM is not resident in a hardware slot,
    /// this is a no-op.
    pub(super) fn start_vm_update(&mut self, vm: &VmAsData, region: &Range<u64>) -> Result {
        if region.is_empty() {
            return Ok(());
        }

        let vm_id = vm.vm_id();
        match self.resident_slot(&vm.as_seat) {
            Some(slot) => self.as_start_update(slot as usize, region, vm_id),
            None => Ok(()),
        }
    }

    /// Widens the active lock to cover a larger region.
    ///
    /// Re-issues the LOCKADDR and Lock command over `region`, which the
    /// caller has computed as the union of the currently locked region and
    /// the wider range it is about to rebuild. The hardware lock is replaced
    /// in place, so `region` must contain the previously locked range to keep
    /// the GPU stalled over it.
    ///
    /// An idle VM keeps its slot programmed in hardware, so the lock covers
    /// idle-resident VMs as well as active ones.
    ///
    /// If the region is empty or the VM is not resident in a hardware slot,
    /// this is a no-op.
    pub(super) fn extend_vm_update(&mut self, vm: &VmAsData, region: &Range<u64>) -> Result {
        if region.is_empty() {
            return Ok(());
        }

        let vm_id = vm.vm_id();
        match self.resident_slot(&vm.as_seat) {
            Some(slot) => self.as_start_update(slot as usize, region, vm_id),
            None => Ok(()),
        }
    }

    /// Completes translation table updates and unlocks the region.
    ///
    /// If the VM is currently assigned to a hardware slot, flushes the translation
    /// table cache and unlocks the region that was locked by [`start_vm_update`],
    /// allowing GPU accesses to proceed with the updated translation tables.
    ///
    /// An idle VM keeps its slot programmed in hardware, so the flush covers
    /// idle-resident VMs as well as active ones.
    ///
    /// If the region is empty or the VM is not resident in a hardware slot,
    /// this is a no-op.
    pub(super) fn end_vm_update(&mut self, vm: &VmAsData, region: &Range<u64>) -> Result {
        if region.is_empty() {
            return Ok(());
        }

        let vm_id = vm.vm_id();
        match self.resident_slot(&vm.as_seat) {
            Some(slot) => self.as_end_update(slot as usize, vm_id),
            None => Ok(()),
        }
    }

    /// Bumps an already-resident VM's active-user count.
    ///
    /// A non-zero count means the VM is bound to a hardware slot, so an extra
    /// user needs no residency change or hardware programming.
    pub(super) fn bump_resident_vm_users(&mut self, vm: &VmAsData) -> Result<bool> {
        let users = vm.as_active_users.access_mut(self);
        if *users == 0 {
            return Ok(false);
        }
        *users = users.checked_add(1).ok_or(EINVAL)?;
        Ok(true)
    }

    /// Returns whether a group bound to a CSG slot uses the VM.
    pub(super) fn vm_has_users(&self, vm: &VmAsData) -> bool {
        *vm.as_active_users.access(self) != 0
    }

    /// Activates a VM by assigning it to a hardware slot.
    ///
    /// Allocates a hardware address space slot for the VM and configures
    /// it with the VM's translation table and memory attributes.
    pub(super) fn activate_vm(&mut self, vm: ArcBorrow<'_, VmAsData>) -> Result {
        if *vm.as_active_users.access(self) == 0 {
            // A slot disabled by the fault handler or a failed eviction
            // keeps its binding but may have lost its hardware programming.
            // Evict so activation programs the hardware again.
            if let Some(slot) = self.resident_slot(&vm.as_seat) {
                let slot = self.validate_as_slot(slot.into())?;
                if self.faulty[slot.get()] {
                    self.evict(&vm.as_seat, &mut ())?;
                }
            }
            self.activate(&vm.as_seat, vm.into(), &mut ())?;
            vm.unhandled_fault.store(false, Relaxed);
        }
        let users = vm.as_active_users.access_mut(self);
        *users = users.checked_add(1).ok_or(EINVAL)?;
        Ok(())
    }

    /// Drops one of the VM's bound users, flagging the slot idle once the
    /// last one drops. The slot stays pinned and programmed while any user
    /// remains, then is reclaimed and evicted lazily.
    ///
    /// A drop when no users remain is a no-op, so it safely follows a
    /// `deactivate_vm` that already reset the count.
    pub(super) fn idle_vm(&mut self, vm: &VmAsData) -> Result {
        let users = vm.as_active_users.access_mut(self);
        if *users == 0 {
            return Ok(());
        }
        *users -= 1;
        if *users == 0 {
            self.idle(&vm.as_seat)?;
        }
        Ok(())
    }

    /// Deactivates a VM by evicting it from its hardware slot.
    ///
    /// Flushes any pending operations and clears the hardware slot's
    /// configuration, freeing the slot for use by other VMs. Resets the
    /// user count, so it evicts even while groups are still bound.
    pub(super) fn deactivate_vm(&mut self, vm: &VmAsData) -> Result {
        *vm.as_active_users.access_mut(self) = 0;
        self.evict(&vm.as_seat, &mut ())
    }

    /// Evicts a user VM from its hardware slot when no bound group still
    /// references it, or disables its address space in place while keeping the
    /// slot reserved when active users remain. Fails while the slot is stuck.
    pub(super) fn deactivate_user_vm(&mut self, vm: &VmAsData) -> Result {
        if *vm.as_active_users.access(self) > 0 {
            self.disable_vm(vm)?;
            // `disable_vm` does nothing on a repeated call for a stuck slot.
            return match self.resident_slot(&vm.as_seat) {
                Some(slot) => self.as_wait_ready(slot.into()),
                None => Ok(()),
            };
        }
        self.evict(&vm.as_seat, &mut ())
    }

    /// Releases a VM's slot binding without touching the hardware. The caller
    /// guarantees the slot is no longer programmed.
    fn release_vm(&mut self, vm: &VmAsData) {
        *vm.as_active_users.access_mut(self) = 0;
        self.release(&vm.as_seat);
    }

    /// Clears the enabled and stuck flags after a reset.
    pub(super) fn clear_hw_state(&mut self) {
        self.enabled = [false; MAX_AS];
        self.stuck = [false; MAX_AS];
        self.flush_stuck = false;
    }

    /// Releases every slot binding without touching the hardware. The caller
    /// guarantees that the GPU no longer uses any slot.
    pub(super) fn release_vms(&mut self) {
        for slot_idx in 0..self.slot_count() {
            // Clone the VM here because slot_data borrows self and release_vm
            // takes &mut self.
            let Some(vm) = self.slot_data(slot_idx).cloned() else {
                continue;
            };
            self.release_vm(&vm);
        }
    }

    /// Disables a faulted or unusable VM's hardware address space while
    /// keeping the slot bound to the VM.
    ///
    /// The user count is untouched, so the slot cannot be handed to
    /// another VM while bound groups still name it through their CSG
    /// JASID. Evicting those groups drops the users, after which the
    /// slot is reclaimed through the normal idle path.
    ///
    /// A no-op if the VM is not resident or its slot is off, and on a repeated
    /// call while the slot is stuck.
    pub(super) fn disable_vm(&mut self, vm: &VmAsData) -> Result {
        let Some(slot) = self.resident_slot(&vm.as_seat) else {
            return Ok(());
        };
        let slot = self.validate_as_slot(slot.into())?;
        if !self.enabled[slot.get()] || (self.faulty[slot.get()] && self.stuck[slot.get()]) {
            return Ok(());
        }
        // Set the flag before disabling, so a disable that fails on a
        // wedged address space is not retried on every repeat fault.
        self.faulty[slot.get()] = true;
        self.as_disable(slot.get(), vm.vm_id())
    }

    /// Returns the AS slot index `vm` is currently assigned to, or `None`
    /// if the VM is idle or not resident.
    ///
    /// An idle VM reports `None` even though its slot stays programmed
    /// until it is reclaimed.
    ///
    /// The slot binding is only stable for as long as the caller holds
    /// the AS slot manager mutex; once dropped, another caller may
    /// evict the VM.
    pub(super) fn vm_as_slot(&self, vm: &VmAsData) -> Option<u8> {
        vm.as_seat.access(self).slot()
    }

    /// Evicts every resident VM from its hardware AS slot, then fails AS
    /// commands until resume. Returns whether an eviction failed.
    pub(super) fn suspend(&mut self) -> bool {
        let mut failed = false;
        for slot_idx in 0..self.slot_count() {
            let Some(vm) = self.slot_data(slot_idx).cloned() else {
                continue;
            };
            // Reset the count so the next `activate_vm` reprograms the slot
            // instead of treating the VM as still bound.
            *vm.as_active_users.access_mut(self) = 0;
            if let Err(e) = self.evict(&vm.as_seat, &mut ()) {
                pr_err!(
                    "AS slot {} suspend evict failed: {}\n",
                    slot_idx,
                    e.to_errno()
                );
                failed = true;
            }
        }
        self.suspended = true;
        failed
    }

    /// Returns whether a slot or a flush may still be active after `suspend`.
    pub(super) fn needs_reset(&self) -> bool {
        self.flush_stuck || self.enabled.contains(&true) || self.stuck.contains(&true)
    }

    /// Accepts AS commands again.
    pub(super) fn resume(&mut self) {
        self.suspended = false;
    }
}
