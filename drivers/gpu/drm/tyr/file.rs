// SPDX-License-Identifier: GPL-2.0 or MIT

use core::{
    marker::PhantomData,
    mem::offset_of, //
};

use kernel::{
    alloc::KVec,
    device::{
        Bound,
        Device, //
    },
    dma_buf::DmaResvUsage,
    drm::{
        self,
        exec::{
            Exec,
            ExecFlag, //
        },
        gem::BaseObject,
        Registered, //
    },
    io::Io,
    new_spinlock,
    num::casts::{
        self,
        FromSafeCast, //
    },
    preempt,
    prelude::*,
    str::CString,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        Arc,
        SpinLock, //
    },
    task,
    time::{
        self,
        Timespec64, //
    },
    transmute::{
        AsBytes,
        FromBytes, //
    },
    types::ScopeGuard,
    uaccess::{
        UserSlice,
        UserSliceReader, //
    },
    uapi, //
};

use crate::{
    driver::{
        TyrDrmDevice,
        TyrDrmDriver,
        TyrDrmRegistrationData, //
    },
    gem,
    gpu::{
        CsifInfo,
        GpuInfo, //
    },
    heap,
    mmap, //
    mmu::MmuInfo,
    regs::{
        gpu_control,
        join_u64,
        read_u64_no_tearing, //
    },
    sched::{
        deps,
        group, //
    },
    trace,
    vm::{
        self,
        VmFlag,
        VmMapFlags, //
    },
};

/// GPU MMU page size is fixed at 4 KiB regardless of host page size.
const GPU_PAGE_MASK: u64 = (1 << 12) - 1;

fn set_uobj<T: AsBytes>(usr_ptr: u64, usr_size: u32, min_size: usize, obj: &T) -> Result {
    let bytes = obj.as_bytes();
    let kern_size = bytes.len();
    let usr_size = usr_size as usize;

    if usr_size < min_size {
        return Err(EINVAL);
    }

    let copy_size = usr_size.min(kern_size);

    let mut writer = UserSlice::new(UserPtr::from_addr(usr_ptr as usize), usr_size).writer();
    writer.write_slice(&bytes[..copy_size])?;

    if usr_size > kern_size {
        let remaining = usr_size - kern_size;
        let zeros = [0u8; 64];
        let mut left = remaining;

        while left > 0 {
            let chunk = left.min(zeros.len());
            writer.write_slice(&zeros[..chunk])?;
            left -= chunk;
        }
    }

    Ok(())
}

/// Verifies that the next `len` bytes of `reader` are all zero, advancing the
/// reader past them. Mirrors `copy_struct_from_user`. A larger user stride is
/// accepted only if its trailing bytes are zero, otherwise the call is
/// rejected with `E2BIG`.
fn read_padding_zero(reader: &mut UserSliceReader, len: usize) -> Result {
    let mut buf = [0u8; 64];
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        reader.read_slice(&mut buf[..chunk])?;
        if buf[..chunk].iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
        remaining -= chunk;
    }
    Ok(())
}

/// Element wrapper decoded from a `drm_panthor_obj_array`.
pub(crate) trait UapiArrayElem: FromBytes {
    /// Size of the mandatory v1 UAPI fields. Must equal `size_of::<Self>()`,
    /// which `UserObjArray` uses as the minimum accepted stride.
    const MIN_SIZE: usize;
}

/// Checked sequential reader for a `drm_panthor_obj_array`.
///
/// Assumes v1 UAPI sizing where the minimum accepted stride equals
/// `size_of::<T>()`. Validates `stride >= size_of::<T>()` and
/// `stride.checked_mul(count)`. Each element read checks that any trailing
/// bytes in `stride - size_of::<T>()` are zero (`E2BIG`), matching
/// `copy_struct_from_user`.
pub(crate) struct UserObjArray<T: UapiArrayElem> {
    reader: UserSliceReader,
    remaining: usize,
    pad_len: usize,
    _marker: PhantomData<T>,
}

impl<T: UapiArrayElem> UserObjArray<T> {
    /// Opens `arr` for validated element-by-element reading.
    ///
    /// An empty array (`arr.count == 0`) succeeds without checking `stride` or
    /// `array`.
    pub(crate) fn new(arr: uapi::drm_panthor_obj_array) -> Result<Self> {
        kernel::const_assert!(T::MIN_SIZE == size_of::<T>());
        let count = arr.count as usize;
        if count == 0 {
            return Ok(Self {
                reader: UserSlice::new(UserPtr::from_addr(0), 0).reader(),
                remaining: 0,
                pad_len: 0,
                _marker: PhantomData,
            });
        }

        let elem_size = size_of::<T>();
        let stride = arr.stride as usize;
        if stride < elem_size {
            return Err(EINVAL);
        }
        let total_bytes = stride.checked_mul(count).ok_or(EINVAL)?;
        let reader = UserSlice::new(UserPtr::from_addr(arr.array as usize), total_bytes).reader();

        Ok(Self {
            reader,
            remaining: count,
            pad_len: stride - elem_size,
            _marker: PhantomData,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining == 0
    }

    /// Reads the next element and verifies trailing stride padding is zero.
    fn read_next(&mut self) -> Result<T> {
        let item: T = self.reader.read()?;
        read_padding_zero(&mut self.reader, self.pad_len)?;
        Ok(item)
    }
}

impl<T: UapiArrayElem> Iterator for UserObjArray<T> {
    type Item = Result<T>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        match self.read_next() {
            Ok(item) => {
                self.remaining -= 1;
                Some(Ok(item))
            }
            Err(e) => {
                self.remaining = 0;
                Some(Err(e))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindMode {
    Sync,
    Async,
}

enum ParsedBindKind {
    Map {
        bo: ARef<gem::Bo>,
        bo_offset: u64,
        va: u64,
        size: u64,
        flags: VmMapFlags,
    },
    Unmap {
        va: u64,
        size: u64,
    },
    /// Zero-size `MAP` or `UNMAP`, or async `SYNC_ONLY`.
    ///
    /// `bo` retains the validated BO of a zero-size async `MAP` so
    /// `vm_bind_async` locks its reservation and attaches the bind fence.
    Empty {
        bo: Option<ARef<gem::Bo>>,
    },
}

/// Single `drm_panthor_vm_bind_op` validated and normalized at ioctl entry.
struct ParsedBindOp {
    kind: ParsedBindKind,
    syncs: KVVec<deps::SyncOp>,
}

impl ParsedBindOp {
    /// Parses and validates `raw` against `file` and `vm` before mutating the
    /// VM or queuing any bind job.
    ///
    /// Returns `EINVAL` if `va`, `size`, or `bo_offset` is not GPU-page-aligned,
    /// if `[va, va + size)` falls outside the VM's user VA range, or if flags
    /// or fields do not match the operation type and `mode`. For `MAP` ops,
    /// resolves the target BO (or pins and returns the sparse backing BO) once
    /// to avoid a handle-lookup TOCTOU window. For async ops, copies the sync
    /// array after operation validation succeeds.
    fn parse(raw: VmBindOp, mode: BindMode, file: &TyrDrmFile, vm: &vm::Vm) -> Result<Self> {
        let op = raw.0;

        if mode == BindMode::Sync {
            if op.syncs.count != 0 {
                return Err(EINVAL);
            }
            // Synchronous zero-size operations are no-ops and skip validation of
            // `flags`, `va`, `bo_offset`, and `bo_handle`.
            if op.size == 0 {
                return Ok(Self {
                    kind: ParsedBindKind::Empty { bo: None },
                    syncs: KVVec::new(),
                });
            }
        }

        if (op.va | op.size | op.bo_offset) & GPU_PAGE_MASK != 0 {
            return Err(EINVAL);
        }

        if !vm.in_user_va_range(op.va, op.size) {
            return Err(EINVAL);
        }

        let type_mask = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_MASK;

        let kind = match op.flags as i32 & type_mask {
            uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_MAP => {
                let flags = VmMapFlags::try_from(op.flags & !(type_mask as u32))?;

                let bo = if flags.contains(VmFlag::Sparse) {
                    if op.bo_handle != 0 || op.bo_offset != 0 || !flags.contains(VmFlag::Noexec) {
                        return Err(EINVAL);
                    }

                    file.inner().vm_pool().pin_sparse_bo()?;
                    vm.sparse_bo().ok_or(EINVAL)?.into()
                } else {
                    let bo = gem::lookup_handle(file, op.bo_handle).map_err(|_| EINVAL)?;
                    let bo_size = bo.size() as u64;
                    // Check size first to avoid underflow in the subtraction.
                    if op.size > bo_size || op.bo_offset > bo_size - op.size {
                        return Err(EINVAL);
                    }
                    if let Some(root) = bo.exclusive_vm_root_gem() {
                        if !core::ptr::eq(root, vm.root_gem()) {
                            return Err(EINVAL);
                        }
                    }
                    bo
                };

                if op.size != 0 {
                    ParsedBindKind::Map {
                        bo,
                        bo_offset: op.bo_offset,
                        va: op.va,
                        size: op.size,
                        flags,
                    }
                } else {
                    ParsedBindKind::Empty { bo: Some(bo) }
                }
            }
            uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_UNMAP => {
                if op.bo_handle != 0 || op.bo_offset != 0 {
                    return Err(EINVAL);
                }
                if op.flags & !(type_mask as u32) != 0 {
                    return Err(EINVAL);
                }

                if op.size != 0 {
                    ParsedBindKind::Unmap {
                        va: op.va,
                        size: op.size,
                    }
                } else {
                    ParsedBindKind::Empty { bo: None }
                }
            }
            uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_SYNC_ONLY => {
                if mode != BindMode::Async
                    || op.bo_handle != 0
                    || op.bo_offset != 0
                    || op.va != 0
                    || op.size != 0
                {
                    return Err(EINVAL);
                }
                if op.flags & !(type_mask as u32) != 0 || op.syncs.count == 0 {
                    return Err(EINVAL);
                }

                ParsedBindKind::Empty { bo: None }
            }
            _ => return Err(EINVAL),
        };

        let mut syncs = KVVec::new();
        if mode == BindMode::Async {
            deps::append_syncops(&mut syncs, op.syncs)?;
        }

        Ok(Self { kind, syncs })
    }

    fn bo(&self) -> Option<ARef<gem::Bo>> {
        match &self.kind {
            ParsedBindKind::Map { bo, .. } => Some(bo.clone()),
            ParsedBindKind::Empty { bo } => bo.clone(),
            ParsedBindKind::Unmap { .. } => None,
        }
    }

    fn has_vm_update(&self) -> bool {
        !matches!(self.kind, ParsedBindKind::Empty { .. })
    }

    fn into_job(
        self,
        dev: &Device<Bound>,
        vm: &vm::Vm,
    ) -> Result<(vm::VmBindJob, KVVec<deps::SyncOp>)> {
        let mut job = vm::VmBindJob::new();

        match self.kind {
            ParsedBindKind::Map {
                bo,
                bo_offset,
                va,
                size,
                flags,
            } => job.push_map(dev, vm, bo, bo_offset, size, va, flags)?,
            ParsedBindKind::Unmap { va, size } => job.push_unmap(vm, va, size)?,
            ParsedBindKind::Empty { .. } => {}
        }

        Ok((job, self.syncs))
    }
}

/// Accumulated GPU usage for a file, exposed through fdinfo.
///
/// Drained from the per-group accumulators at fdinfo show time.
#[derive(Clone, Copy, Default)]
pub(crate) struct Stats {
    pub(crate) cycles: u64,
    pub(crate) time: u64,
}

/// GPU memory footprint for a file, exposed through fdinfo.
#[derive(Default)]
pub(crate) struct MemoryStats {
    pub(crate) resident: u64,
    pub(crate) active: u64,
}

#[pin_data(PinnedDrop)]
pub(crate) struct TyrDrmFileData {
    vm_pool: vm::Pool,
    group_pool: group::Pool,
    user_mmio_offset: Atomic<u64>,
    tdev: ARef<TyrDrmDevice>,
    /// Accumulated GPU usage, a spinlock to match the per-group
    /// accumulator it drains from.
    #[pin]
    stats: SpinLock<Stats>,
}

/// Convenience type alias for our DRM `File` type
pub(crate) type TyrDrmFile = drm::file::File<TyrDrmFileData>;

impl drm::file::DriverFile for TyrDrmFileData {
    type Driver = TyrDrmDriver;

    fn open(dev: &drm::Device<Self::Driver>) -> Result<Pin<KBox<Self>>> {
        let tdev = ARef::from(dev);

        let user_mmio_offset = if task::in_compat_syscall() {
            uapi::DRM_PANTHOR_USER_MMIO_OFFSET_32BIT
        } else {
            mmap::DRM_PANTHOR_USER_MMIO_OFFSET
        };

        KBox::try_pin_init(
            try_pin_init!(Self {
                vm_pool: vm::Pool::create(dev)?,
                group_pool: group::Pool::create()?,
                user_mmio_offset: Atomic::new(user_mmio_offset),
                tdev,
                stats <- new_spinlock!(Stats::default()),
            }),
            GFP_KERNEL,
        )
    }
}

#[pinned_drop]
impl PinnedDrop for TyrDrmFileData {
    fn drop(self: Pin<&mut Self>) {
        if let Err(e) = self.as_ref().group_pool().destroy_all() {
            dev_err!(
                self.tdev.as_ref(),
                "Failed to destroy all groups: {:?}\n",
                e
            );
        }

        self.tdev.term_wq.flush();

        if let Err(e) = self.as_ref().vm_pool().destroy_all(&self.tdev) {
            dev_err!(self.tdev.as_ref(), "Failed to destroy all VMs: {:?}\n", e);
        }
    }
}

impl TyrDrmFileData {
    pub(crate) fn vm_pool(self: Pin<&Self>) -> &vm::Pool {
        &self.get_ref().vm_pool
    }

    pub(crate) fn group_pool(self: Pin<&Self>) -> &group::Pool {
        &self.get_ref().group_pool
    }

    pub(crate) fn user_mmio_offset(&self) -> u64 {
        self.user_mmio_offset.load(Relaxed)
    }

    /// Drains the per-group profiling samples into the file accumulator.
    ///
    /// The two spinlocks are never held at once, so no lock-order inversion
    /// is possible.
    pub(crate) fn gather_group_samples(self: Pin<&Self>) {
        let mut drained = Stats::default();
        self.group_pool().gather_stats(&mut drained);

        let mut stats = self.stats.lock();
        stats.cycles = stats.cycles.wrapping_add(drained.cycles);
        stats.time = stats.time.wrapping_add(drained.time);
    }

    /// Returns a snapshot of the file's accumulated GPU usage.
    pub(crate) fn stats_snapshot(&self) -> Stats {
        *self.stats.lock()
    }

    /// Collects the file's GPU memory footprint.
    ///
    /// Resident sums each group's kernel BOs and every live VM's tiler-heap
    /// pool. Active counts the groups on a CSG slot and the heap pools
    /// whose VM holds an address-space slot.
    pub(crate) fn gather_mem_info(self: Pin<&Self>) -> MemoryStats {
        let mut stats = MemoryStats::default();
        self.group_pool().gather_mem_info(&mut stats);

        let _ = self.vm_pool().for_each(|_, vm| {
            if let Some(pool) = vm.heap_pool() {
                let size = u64::from_safe_cast(pool.total_size());
                stats.resident += size;
                if vm.as_slot().is_some() {
                    stats.active += size;
                }
            }
            Ok(())
        });

        stats
    }

    pub(crate) fn dev_query(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        devquery: &mut uapi::drm_panthor_dev_query,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if devquery.pointer == 0 {
            match devquery.type_ {
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_GPU_INFO => {
                    devquery.size = casts::usize_into_u32::<{ core::mem::size_of::<GpuInfo>() }>();
                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_CSIF_INFO => {
                    devquery.size = core::mem::size_of::<CsifInfo>() as u32;
                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_TIMESTAMP_INFO => {
                    devquery.size = core::mem::size_of::<uapi::drm_panthor_timestamp_info>() as u32;
                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_GROUP_PRIORITIES_INFO => {
                    devquery.size =
                        core::mem::size_of::<uapi::drm_panthor_group_priorities_info>() as u32;
                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_MMU_INFO => {
                    devquery.size = casts::usize_into_u32::<{ core::mem::size_of::<MmuInfo>() }>();
                    Ok(0)
                }
                _ => Err(EINVAL),
            }
        } else {
            match devquery.type_ {
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_GPU_INFO => {
                    let min_size =
                        offset_of!(uapi::drm_panthor_gpu_info, tiler_present) + size_of::<u64>();
                    set_uobj(
                        devquery.pointer,
                        devquery.size,
                        min_size,
                        &*reg_data.gpu_info,
                    )?;

                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_CSIF_INFO => {
                    let min_size = size_of::<uapi::drm_panthor_csif_info>();
                    set_uobj(
                        devquery.pointer,
                        devquery.size,
                        min_size,
                        &reg_data.csif_info,
                    )?;

                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_TIMESTAMP_INFO => {
                    Self::query_timestamp_info(ddev, reg_data, devquery)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_GROUP_PRIORITIES_INFO => {
                    let mut allowed_mask: u8 = 0;
                    for prio in 0..=uapi::drm_panthor_group_priority_PANTHOR_GROUP_PRIORITY_REALTIME
                    {
                        if group::priority_permit(file, prio as u8).is_ok() {
                            allowed_mask |= 1 << prio;
                        }
                    }
                    let data: [u8; 4] = [allowed_mask, 0, 0, 0];

                    let min_size = size_of::<uapi::drm_panthor_group_priorities_info>();
                    set_uobj(devquery.pointer, devquery.size, min_size, &data)?;

                    Ok(0)
                }
                uapi::drm_panthor_dev_query_type_DRM_PANTHOR_DEV_QUERY_MMU_INFO => {
                    let min_size =
                        offset_of!(uapi::drm_panthor_mmu_info, page_size_bitmap) + size_of::<u64>();
                    set_uobj(devquery.pointer, devquery.size, min_size, &MmuInfo::new())?;

                    Ok(0)
                }
                _ => Err(EINVAL),
            }
        }
    }

    fn query_timestamp_info(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        devquery: &mut uapi::drm_panthor_dev_query,
    ) -> Result<u32> {
        use uapi::{
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_CPU_MONOTONIC as CPU_MONOTONIC,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_CPU_MONOTONIC_RAW as CPU_MONOTONIC_RAW,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_CPU_NONE as CPU_NONE,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_CPU_TYPE_MASK as CPU_TYPE_MASK,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_DURATION as DURATION,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_FREQ as FREQ,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_GPU as GPU,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_GPU_CYCLE_COUNT as GPU_CYCLE_COUNT,
            drm_panthor_timestamp_info_flags_DRM_PANTHOR_TIMESTAMP_GPU_OFFSET as GPU_OFFSET,
        };

        const VALID: u32 = GPU | CPU_TYPE_MASK | GPU_OFFSET | GPU_CYCLE_COUNT | FREQ | DURATION;

        let min_size =
            offset_of!(uapi::drm_panthor_timestamp_info, current_timestamp) + size_of::<u64>();

        let mut info = TimestampInfo(uapi::drm_panthor_timestamp_info::default());
        let kern_size = size_of::<uapi::drm_panthor_timestamp_info>();
        let usr_size = devquery.size as usize;
        let copy_size = usr_size.min(kern_size);
        // SAFETY: `info` is `FromBytes`, so any byte pattern read into it is
        // valid, and `AsBytes`, so the mutable byte view is sound.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut info).cast::<u8>(), kern_size)
        };
        let mut reader =
            UserSlice::new(UserPtr::from_addr(devquery.pointer as usize), usr_size).reader();
        reader.read_slice(&mut bytes[..copy_size])?;
        read_padding_zero(&mut reader, usr_size - copy_size)?;

        let flags = if info.0.flags != 0 {
            info.0.flags
        } else {
            GPU | GPU_OFFSET | FREQ
        };

        let mut timestamp_types = 0u32;
        match flags & CPU_TYPE_MASK {
            CPU_NONE => {}
            CPU_MONOTONIC | CPU_MONOTONIC_RAW => timestamp_types += 1,
            _ => return Err(EINVAL),
        }

        if flags & !VALID != 0 {
            return Err(EINVAL);
        }

        if flags & GPU != 0 {
            timestamp_types += 1;
        }
        if flags & GPU_CYCLE_COUNT != 0 {
            timestamp_types += 1;
        }

        let minimize_interruption = flags & DURATION != 0 || timestamp_types >= 2;

        let _active = ddev.pm_get_sync()?;

        let io = reg_data.iomem.access(reg_data.pdev.as_ref())?;

        info.0.timestamp_frequency = if flags & FREQ != 0 {
            time::arch_timer_get_rate().map_or(0, u64::from)
        } else {
            0
        };

        info.0.timestamp_offset = if flags & GPU_OFFSET != 0 {
            join_u64(
                io.read(gpu_control::TIMESTAMP_OFFSET_LO).into_raw(),
                io.read(gpu_control::TIMESTAMP_OFFSET_HI).into_raw(),
            )
        } else {
            0
        };

        let mut cpu_ts = Timespec64::default();

        let mut sample = || {
            let query_start = if flags & DURATION != 0 {
                time::local_clock()
            } else {
                0
            };

            info.0.current_timestamp = if flags & GPU != 0 {
                read_u64_no_tearing(
                    || io.read(gpu_control::TIMESTAMP_LO).into_raw(),
                    || io.read(gpu_control::TIMESTAMP_HI).into_raw(),
                )
            } else {
                0
            };

            match flags & CPU_TYPE_MASK {
                CPU_MONOTONIC => cpu_ts = time::ktime_get_ts64(),
                CPU_MONOTONIC_RAW => cpu_ts = time::ktime_get_raw_ts64(),
                _ => {}
            }

            info.0.cycle_count = if flags & GPU_CYCLE_COUNT != 0 {
                read_u64_no_tearing(
                    || io.read(gpu_control::CYCLE_COUNT_LO).into_raw(),
                    || io.read(gpu_control::CYCLE_COUNT_HI).into_raw(),
                )
            } else {
                0
            };

            info.0.duration_nsec = if flags & DURATION != 0 {
                time::local_clock().saturating_sub(query_start) as u32
            } else {
                0
            };
        };

        if minimize_interruption {
            preempt::with_preempt_irq_disabled(|_| sample());
        } else {
            sample();
        }

        if flags & CPU_TYPE_MASK != 0 {
            // SAFETY: This runs in the ioctl's process context, so
            // `current->nsproxy` is live.
            unsafe { cpu_ts.add_monotonic() };
            info.0.cpu_timestamp_sec = cpu_ts.tv_sec as u64;
            info.0.cpu_timestamp_nsec = cpu_ts.tv_nsec as u64;
        } else {
            info.0.cpu_timestamp_sec = 0;
            info.0.cpu_timestamp_nsec = 0;
        }

        set_uobj(devquery.pointer, devquery.size, min_size, &info)?;

        Ok(0)
    }

    pub(crate) fn vm_create(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        vmcreate: &mut uapi::drm_panthor_vm_create,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if vmcreate.flags != 0 {
            return Err(EINVAL);
        }

        file.inner().vm_pool().create_vm(ddev, reg_data, vmcreate)?;
        Ok(0)
    }

    pub(crate) fn vm_destroy(
        ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        vmdestroy: &mut uapi::drm_panthor_vm_destroy,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        file.inner().vm_pool().destroy_vm(ddev, vmdestroy)?;
        Ok(0)
    }

    pub(crate) fn vm_bind(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        vmbind: &mut uapi::drm_panthor_vm_bind,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        let async_flag = uapi::drm_panthor_vm_bind_flags_DRM_PANTHOR_VM_BIND_ASYNC;

        if vmbind.flags & !async_flag != 0 {
            return Err(EINVAL);
        }

        if vmbind.flags & async_flag != 0 {
            return Self::vm_bind_async(ddev, reg_data, vmbind, file);
        }

        let vm = file
            .inner()
            .vm_pool()
            .get_vm(vmbind.vm_id as usize)
            .ok_or(EINVAL)?;

        let ops = UserObjArray::<VmBindOp>::new(vmbind.ops)?;
        if ops.is_empty() {
            return Ok(0);
        }

        let mut awake = None;

        let vm_id = vm.handle();
        if trace::vm_bind_ioctl_entry_enabled() {
            trace::vm_bind_ioctl_entry(
                vm_id,
                trace::VmBindIoctlKind::Sync,
                vmbind.ops.count,
                vm.count_inflight_bookkeep_fences(),
            );
        }
        for (i, item) in ops.enumerate() {
            let raw = match item {
                Ok(raw) => raw,
                Err(e) => {
                    vmbind.ops.count = i as u32;
                    return Err(e);
                }
            };
            let va = raw.0.va;
            let size = raw.0.size;
            trace::mmu_bind_start(vm_id, va, size);
            if trace::vm_bind_op_sync_enabled() {
                let type_mask = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_MASK;
                let op_kind = ((raw.0.flags as i32 & type_mask) >> 28) as u32;
                let bo_id = if raw.0.flags as i32 & type_mask
                    == uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_MAP
                {
                    gem::lookup_handle(file, raw.0.bo_handle)
                        .map(|bo| gem::debug_id(&bo))
                        .unwrap_or(0)
                } else {
                    vm.get_bo_for_va(va)
                        .map(|(bo, _)| gem::debug_id(&bo))
                        .unwrap_or(0)
                };
                trace::vm_bind_op_sync(vm_id, op_kind, va, size, 0, 0, bo_id);
            }

            let res: Result = (|| {
                let parsed = ParsedBindOp::parse(raw, BindMode::Sync, file, &vm)?;

                match parsed.kind {
                    ParsedBindKind::Map {
                        bo,
                        bo_offset,
                        va,
                        size,
                        flags,
                    } => {
                        if vm.is_unusable() {
                            return Err(EINVAL);
                        }
                        if awake.is_none() {
                            awake = Some(ddev.resume_for_vm_update(reg_data, &vm.as_data)?);
                        }
                        vm.map_bo_range(
                            reg_data.pdev.as_ref(),
                            &bo,
                            bo_offset,
                            size,
                            va,
                            flags,
                            GFP_KERNEL_ACCOUNT | __GFP_NOWARN,
                        )
                    }
                    ParsedBindKind::Unmap { va, size } => {
                        if awake.is_none() {
                            awake = Some(ddev.resume_for_vm_update(reg_data, &vm.as_data)?);
                        }
                        vm.unmap_range(va, size, GFP_KERNEL_ACCOUNT | __GFP_NOWARN)
                    }
                    ParsedBindKind::Empty { .. } => Ok(()),
                }
            })();

            let errno = match &res {
                Ok(()) => 0,
                Err(e) => e.to_errno(),
            };
            trace::mmu_bind_done(vm_id, va, size, errno);

            if let Err(e) = res {
                vmbind.ops.count = i as u32;
                return Err(e);
            }
        }

        Ok(0)
    }

    fn vm_bind_async(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        vmbind: &mut uapi::drm_panthor_vm_bind,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        let vm = file
            .inner()
            .vm_pool()
            .get_vm(vmbind.vm_id as usize)
            .ok_or(EINVAL)?;

        let ops = UserObjArray::<VmBindOp>::new(vmbind.ops)?;
        if ops.is_empty() {
            return Ok(0);
        }

        if vm.is_unusable() {
            return Err(EINVAL);
        }

        let vm_id = vm.handle();
        if trace::vm_bind_ioctl_entry_enabled() {
            trace::vm_bind_ioctl_entry(
                vm_id,
                trace::VmBindIoctlKind::Async,
                vmbind.ops.count,
                vm.count_inflight_bookkeep_fences(),
            );
        }

        // Validate every op before allocating job arrays or waking the GPU.
        // Grow lazily so an invalid op or inflated `count` fails without a
        // `count`-sized upfront allocation.
        let mut validated = KVVec::new();
        let mut has_vm_update = false;
        for (i, item) in ops.enumerate() {
            let raw = item?;
            let va = raw.0.va;
            let size = raw.0.size;
            let type_mask = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_TYPE_MASK;
            let op_kind = ((raw.0.flags as i32 & type_mask) >> 28) as u32;
            let parsed = ParsedBindOp::parse(raw, BindMode::Async, file, &vm).inspect_err(|e| {
                let errno = e.to_errno();
                pr_info!(
                    "vm_bind_async vm={vm_id:#x} op[{i}] kind={op_kind} va={va:#x} size={size:#x} rejected: {errno}\n"
                );
            })?;
            has_vm_update |= parsed.has_vm_update();
            validated.push((parsed, op_kind, va, size), GFP_KERNEL | __GFP_NOWARN)?;
        }

        // Declared before `ctx` so it flushes after the uncommitted jobs drop.
        let _flush = ScopeGuard::new(|| vm.flush_deferred_cleanup());

        // `count` is unbounded, so the arrays come from kvmalloc.
        let mut ctx = deps::Context::new(file, vm::BindOps::new(&vm));
        ctx.reserve_jobs(validated.len())?;

        let mut op_bos = KVVec::with_capacity(validated.len(), GFP_KERNEL | __GFP_NOWARN)?;

        for (i, (parsed, op_kind, va, size)) in validated.into_iter().enumerate() {
            (|| -> Result {
                let validated_bo = parsed.bo();
                let (job, syncs) = parsed.into_job(reg_data.pdev.as_ref(), &vm)?;
                if trace::vm_bind_op_enabled() {
                    let n_waits = syncs.iter().filter(|s| s.is_wait()).count() as u32;
                    let n_signals = syncs.iter().filter(|s| s.is_signal()).count() as u32;
                    trace::vm_bind_op(vm_id, op_kind, va, size, n_waits, n_signals);
                }
                if trace::vm_bind_syncop_enabled() {
                    for (syncop_index, sync) in syncs.iter().enumerate() {
                        let kind = if sync.is_signal() {
                            trace::VmBindSyncopKind::Signal
                        } else {
                            trace::VmBindSyncopKind::Wait
                        };
                        trace::vm_bind_syncop(
                            vm_id,
                            i as u32,
                            syncop_index as u32,
                            kind,
                            sync.handle.handle(),
                            sync.handle.timeline_value(),
                        );
                    }
                }

                ctx.add_job(job, Arc::new(syncs, GFP_KERNEL)?)?;
                op_bos.push(validated_bo, GFP_KERNEL)?;
                Ok(())
            })()
            .inspect_err(|e| {
                let errno = e.to_errno();
                pr_info!(
                    "vm_bind_async vm={vm_id:#x} op[{i}] kind={op_kind} va={va:#x} size={size:#x} rejected: {errno}\n"
                );
            })?;
        }

        ctx.collect_signal_ops()?;

        let _awake = if has_vm_update {
            ddev.resume_for_vm_update(reg_data, &vm.as_data)?
        } else {
            None
        };

        let _bind_lock = vm.lock_binds();

        for idx in 0..op_bos.len() {
            ctx.prepare(idx)?;
        }

        // One slot per object covers the whole array, because its fences share
        // the bind queue's fence context and their sequence numbers increase,
        // so the first add on a reservation takes the slot and the rest
        // replace it.
        let (mut exec, (vm_resv, obj_resvs)) = Exec::lock(
            ExecFlag::InterruptibleWait | ExecFlag::IgnoreDuplicates,
            0,
            |exec_ctx| {
                let vm_resv = vm.prepare_resv(exec_ctx)?;
                let mut obj_resvs = KVVec::with_capacity(op_bos.len(), GFP_KERNEL | __GFP_NOWARN)?;

                for bo in op_bos.iter() {
                    let obj_resv = match bo.as_deref() {
                        Some(bo) => Some(exec_ctx.prepare_obj(bo, 1)?),
                        None => None,
                    };

                    obj_resvs.push(obj_resv, GFP_KERNEL)?;
                }

                Ok((vm_resv, obj_resvs))
            },
        )?;

        // The context, `op_bos`, and `obj_resvs` were all filled in op
        // order, so `idx` names the same op in all three.
        for (idx, obj_resv) in obj_resvs.into_iter().enumerate() {
            let fence = ctx.commit(idx)?;

            exec.resv_add_fence(vm_resv, &fence, DmaResvUsage::Bookkeep);
            if let Some(obj_resv) = obj_resv {
                exec.resv_add_fence(obj_resv, &fence, DmaResvUsage::Bookkeep);
            }
        }

        ctx.push_fences();

        Ok(0)
    }

    pub(crate) fn vm_get_state(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        vmgetstate: &mut uapi::drm_panthor_vm_get_state,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        file.inner().vm_pool().get_vm_state(vmgetstate)?;

        Ok(0)
    }

    pub(crate) fn bo_create(
        ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        bocreate: &mut uapi::drm_panthor_bo_create,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if bocreate.pad != 0 {
            return Err(EINVAL);
        }

        let valid_flags = uapi::drm_panthor_bo_flags_DRM_PANTHOR_BO_NO_MMAP
            | uapi::drm_panthor_bo_flags_DRM_PANTHOR_BO_WB_MMAP;

        if bocreate.flags & !valid_flags != 0 {
            return Err(EINVAL);
        }

        let no_mmap = uapi::drm_panthor_bo_flags_DRM_PANTHOR_BO_NO_MMAP;
        let wb_mmap = uapi::drm_panthor_bo_flags_DRM_PANTHOR_BO_WB_MMAP;
        if bocreate.flags & no_mmap != 0 && bocreate.flags & wb_mmap != 0 {
            return Err(EINVAL);
        }

        let exclusive_vm = if bocreate.exclusive_vm_id != 0 {
            Some(
                file.inner()
                    .vm_pool()
                    .get_vm(bocreate.exclusive_vm_id as usize)
                    .ok_or(EINVAL)?,
            )
        } else {
            None
        };

        let size = usize::try_from(bocreate.size).map_err(|_| EINVAL)?;
        let bo = gem::new_bo(
            ddev,
            size,
            bocreate.flags,
            ddev.coherent,
            exclusive_vm.as_deref(),
        )?;
        let handle = bo.create_handle(file)?;

        bocreate.handle = handle;
        bocreate.size = bo.size() as u64;

        Ok(0)
    }

    pub(crate) fn bo_mmap_offset(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        bommap: &mut uapi::drm_panthor_bo_mmap_offset,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if bommap.pad != 0 {
            return Err(EINVAL);
        }

        let bo = gem::lookup_handle(file, bommap.handle)?;

        if bo.create_flags() & uapi::drm_panthor_bo_flags_DRM_PANTHOR_BO_NO_MMAP != 0 {
            return Err(EPERM);
        }

        bommap.offset = bo.create_mmap_offset()?;

        Ok(0)
    }

    pub(crate) fn group_create(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        groupcreate: &mut uapi::drm_panthor_group_create,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if ddev.is_unusable() {
            return Err(ENODEV);
        }

        file.inner()
            .group_pool()
            .create_group(ddev, reg_data, groupcreate, file)?;

        Ok(0)
    }

    pub(crate) fn group_destroy(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        groupdestroy: &mut uapi::drm_panthor_group_destroy,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        file.inner().group_pool().destroy_group(groupdestroy)?;

        Ok(0)
    }

    pub(crate) fn group_submit(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        groupsubmit: &mut uapi::drm_panthor_group_submit,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if ddev.is_unusable() {
            return Err(ENODEV);
        }

        trace::group_submit_entry(groupsubmit.group_handle, groupsubmit.queue_submits.count);
        file.inner()
            .group_pool()
            .submit_group(reg_data, groupsubmit, file)?;

        Ok(0)
    }

    pub(crate) fn group_get_state(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        groupgetstate: &mut uapi::drm_panthor_group_get_state,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        file.inner().group_pool().get_group_state(groupgetstate)?;

        Ok(0)
    }

    pub(crate) fn heap_create(
        ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        heapcreate: &mut uapi::drm_panthor_tiler_heap_create,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        heap::create_context(ddev, reg_data, file.inner().vm_pool(), heapcreate)?;

        Ok(0)
    }

    pub(crate) fn heap_destroy(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        heapdestroy: &mut uapi::drm_panthor_tiler_heap_destroy,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        heap::destroy_context(file.inner().vm_pool(), heapdestroy)?;

        Ok(0)
    }

    pub(crate) fn bo_set_label(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        args: &mut uapi::drm_panthor_bo_set_label,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if args.pad != 0 {
            return Err(EINVAL);
        }

        let bo = gem::lookup_handle(file, args.handle)?;

        let label = if args.label != 0 {
            let mut buf = KVec::new();
            buf.resize(gem::BO_LABEL_MAXLEN + 1, 0u8, GFP_KERNEL)?;

            let reader =
                UserSlice::new(UserPtr::from_addr(args.label as usize), buf.len()).reader();
            let label = reader.strcpy_into_buf(&mut buf)?;
            if label.to_bytes_with_nul().len() > gem::BO_LABEL_MAXLEN {
                return Err(E2BIG);
            }

            Some(CString::try_from(label)?)
        } else {
            None
        };

        let has_label = label.is_some();
        bo.set_label(label);
        trace::bo_set_label(gem::debug_id(&bo), has_label);

        Ok(0)
    }

    pub(crate) fn set_user_mmio_offset(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        args: &mut uapi::drm_panthor_set_user_mmio_offset,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        if args.offset != uapi::DRM_PANTHOR_USER_MMIO_OFFSET_32BIT
            && args.offset != uapi::DRM_PANTHOR_USER_MMIO_OFFSET_64BIT
        {
            return Err(EINVAL);
        }

        file.inner().user_mmio_offset.store(args.offset, Relaxed);

        Ok(0)
    }

    pub(crate) fn bo_sync(
        _ddev: &TyrDrmDevice<Registered>,
        reg_data: &TyrDrmRegistrationData<'_>,
        args: &mut uapi::drm_panthor_bo_sync,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        let ops = UserObjArray::<BoSyncOp>::new(args.ops)?;
        if ops.is_empty() {
            return Ok(0);
        }

        let dev = reg_data.pdev.as_ref();

        for item in ops {
            let op = item?;
            let bo = gem::lookup_handle(file, op.0.handle)?;
            gem::sync(&bo, dev, op.0.type_, op.0.offset, op.0.size)?;
        }

        Ok(0)
    }

    pub(crate) fn bo_query_info(
        _ddev: &TyrDrmDevice<Registered>,
        _reg_data: &TyrDrmRegistrationData<'_>,
        args: &mut uapi::drm_panthor_bo_query_info,
        file: &TyrDrmFile,
    ) -> Result<u32> {
        let bo = gem::lookup_handle(file, args.handle)?;

        args.create_flags = bo.create_flags();
        args.extra_flags = 0;
        args.pad = 0;

        if bo.is_imported() {
            args.extra_flags |= uapi::drm_panthor_bo_extra_flags_DRM_PANTHOR_BO_IS_IMPORTED;
        }

        Ok(0)
    }
}

#[repr(transparent)]
struct VmBindOp(uapi::drm_panthor_vm_bind_op);

// SAFETY: `VmBindOp` is `#[repr(transparent)]` over
// `uapi::drm_panthor_vm_bind_op`, which contains only integer and
// `drm_panthor_obj_array` fields with no interior mutability, so every bit
// pattern is valid.
unsafe impl FromBytes for VmBindOp {}

impl UapiArrayElem for VmBindOp {
    const MIN_SIZE: usize =
        offset_of!(uapi::drm_panthor_vm_bind_op, syncs) + size_of::<uapi::drm_panthor_obj_array>();
}

#[repr(transparent)]
struct BoSyncOp(uapi::drm_panthor_bo_sync_op);

// SAFETY: `drm_panthor_bo_sync_op` is a C-repr POD with no padding holes
// and no validity invariants on any field, so every bit pattern is valid.
unsafe impl FromBytes for BoSyncOp {}

impl UapiArrayElem for BoSyncOp {
    const MIN_SIZE: usize = offset_of!(uapi::drm_panthor_bo_sync_op, size) + size_of::<u64>();
}

#[repr(transparent)]
struct TimestampInfo(uapi::drm_panthor_timestamp_info);

// SAFETY: `drm_panthor_timestamp_info` is a C-repr POD with no validity
// invariants on any field, so every bit pattern is valid.
unsafe impl FromBytes for TimestampInfo {}

// SAFETY: `drm_panthor_timestamp_info` is a C-repr POD, so it is sound to
// view as a byte slice.
unsafe impl AsBytes for TimestampInfo {}
