// SPDX-License-Identifier: GPL-2.0 or MIT

//! GPU virtual memory management using the DRM GPUVM framework.
//!
//! This module manages GPU virtual address spaces, providing memory isolation and
//! the illusion of owning the entire virtual address (VA) range, similar to CPU virtual memory.
//! Each virtual memory (VM) area is backed by ARM64 LPAE Stage 1 page tables and can be
//! mapped into hardware address space (AS) slots for GPU execution.

pub(crate) mod pt_alloc;
pub(crate) mod range;

use core::mem::ManuallyDrop;
use core::ops::{
    Deref,
    Range, //
};

use kernel::{
    alloc::Flags,
    bindings,
    device::{
        Bound,
        Device, //
    },
    dma_buf::{
        fence_work::DmaFenceWorkqueue,
        DmaResvUsage,
        Fence,
        FenceStatus,
        SignallingSection, //
    },
    drm::{
        exec::{
            ExecCtx,
            ExecFlag,
            Prepared, //
        },
        gem::{
            shmem,
            BaseObject,
            IntoGEMObject,
            ResvGuard, //
        },
        gpuvm::{
            DriverGpuVm,
            ExclusiveObjects,
            GemGpuvaGuard,
            GpuVa,
            GpuVaAlloc,
            GpuVaRemoved,
            GpuVm,
            GpuVmBo,
            GpuVmExec,
            OpMap,
            OpMapRequest,
            OpMapped,
            OpRemap,
            OpRemapped,
            OpUnmap,
            OpUnmapped,
            UniqueRefGpuVm, //
        },
        job_queue::{
            JobQueue,
            JobQueueOps,
            JobRunnable,
            RunResult, //
        }, //
    },
    fmt,
    impl_flags,
    io::PhysAddr,
    iommu::pgtable::prot,
    list::{
        impl_list_arc_safe,
        impl_list_item,
        AtomicTracker,
        ListArc,
        ListLinks,
        TryNewListArc, //
    },
    new_mutex,
    num::casts::{
        self,
        FromSafeCast, //
    },
    platform,
    prelude::*,
    ptr::{
        Alignable,
        Alignment, //
    },
    scatterlist::SGTable,
    sizes::{
        SizeConstants,
        SZ_1G,
        SZ_2M,
        SZ_4K, //
    },
    str::CString,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        Arc,
        ArcBorrow,
        Mutex,
        MutexGuard,
        SetOnce,
        UniqueArc, //
    },
    time::Jiffies,
    types::ScopeGuard,
    uapi,
    workqueue::{
        self,
        impl_has_work,
        new_work,
        Work,
        WorkItem, //
    }, //
};

use crate::{
    cleanup,
    driver::{
        DeadMapping,
        TyrDrmDevice,
        TyrDrmDeviceData,
        TyrDrmDriver,
        TyrDrmRegistrationData, //
    },
    gem,
    gem::{
        Bo,
        BoData, //
    },
    gpu::GpuInfo,
    heap,
    mmu::{
        address_space::{
            VmAsData,
            VmOpGuard, //
        },
        Mmu, //
    },
    pool::Pool as ObjectPool,
    reclaim::{
        self,
        VmReclaim, //
    },
    regs::gpu_control::MMU_FEATURES,
    reset::hw_gate::HwReadGuard,
    sched::{
        deps::{
            self,
            PreparedJob, //
        },
        queue::wait_for_fence, //
    },
    trace, //
};

#[cfg(CONFIG_DEBUG_FS)]
use kernel::seq_file::SeqFile;

/// Maximum number of live VMs per file.
const MAX_VMS_PER_POOL: u32 = 32;

pub(crate) struct Pool {
    entries: ObjectPool<Vm>,
    /// Buffer object that backs the sparse mappings of every VM in this pool.
    sparse_bo: ARef<Bo>,
    /// Keeps the pages of `sparse_bo` in memory from its first sparse mapping.
    sparse_pin: SetOnce<shmem::PinGuard<BoData>>,
}

impl Pool {
    pub(crate) fn create(ddev: &TyrDrmDevice) -> Result<Self> {
        Ok(Self {
            entries: ObjectPool::create(MAX_VMS_PER_POOL)?,
            sparse_bo: gem::new_sparse_bo(ddev, ddev.coherent)?,
            sparse_pin: SetOnce::new(),
        })
    }

    /// Pins the pages of the BO that backs sparse mappings, unless already pinned.
    pub(crate) fn pin_sparse_bo(&self) -> Result {
        if self.sparse_pin.as_ref().is_none() {
            let pin = self.sparse_bo.lock_resv().pin()?;

            // A concurrent caller may have pinned it first, which drops this pin.
            self.sparse_pin.populate(pin);
        }

        Ok(())
    }

    fn create_vm_range(
        &self,
        ddev: &TyrDrmDevice,
        reg_data: &TyrDrmRegistrationData<'_>,
        requested_user_va_range: u64,
    ) -> Result<(usize, u64)> {
        let user_va_range = normalize_user_va_range(&reg_data.gpu_info, requested_user_va_range)?;
        let kernel_range = kernel_va_window(&reg_data.gpu_info, user_va_range)?;
        let user_va_limit = kernel_range.start;

        let vm = Vm::new_for_user(
            reg_data.pdev,
            ddev,
            reg_data.mmu.as_arc_borrow(),
            &reg_data.gpu_info,
            kernel_range,
            reg_data.wq.clone(),
            self.sparse_bo.clone(),
        )?;

        // Register before the pool can reach the VM by index, so a concurrent
        // destroy never races ahead of the registration.
        ddev.vm_registry.register(&vm);
        let index = self.entries.insert(vm.clone()).inspect_err(|_| {
            ddev.vm_registry.unregister(&vm);
        })?;
        vm.set_handle(index as u64);

        Ok((index, user_va_limit))
    }

    pub(crate) fn create_vm(
        &self,
        ddev: &TyrDrmDevice,
        reg_data: &TyrDrmRegistrationData<'_>,
        vmcreate: &mut uapi::drm_panthor_vm_create,
    ) -> Result {
        let (id, user_va_range) = self.create_vm_range(ddev, reg_data, vmcreate.user_va_range)?;

        vmcreate.id = id as u32;
        vmcreate.user_va_range = user_va_range;
        Ok(())
    }

    pub(crate) fn get_vm(&self, index: usize) -> Option<Arc<Vm>> {
        self.entries.get(index)
    }

    pub(crate) fn for_each<F>(&self, f: F) -> Result
    where
        F: FnMut(usize, Arc<Vm>) -> Result,
    {
        self.entries.for_each(f)
    }

    pub(crate) fn get_vm_state(&self, vmgetstate: &mut uapi::drm_panthor_vm_get_state) -> Result {
        let vm = self.get_vm(vmgetstate.vm_id as usize).ok_or(EINVAL)?;

        vmgetstate.state = if vm.is_unusable() {
            uapi::drm_panthor_vm_state_DRM_PANTHOR_VM_STATE_UNUSABLE
        } else {
            uapi::drm_panthor_vm_state_DRM_PANTHOR_VM_STATE_USABLE
        };

        Ok(())
    }

    fn destroy_vm_index(&self, tdev: &TyrDrmDevice, index: usize) -> Result {
        let vm = self.entries.remove(index)?;

        // Unregister while the removed `Arc` still holds the VM alive.
        tdev.vm_registry.unregister(&vm);

        vm.mark_unusable();
        if vm.as_slot().is_some() {
            tdev.flush_tick();
            tdev.wait_unbind_halt();
        }

        vm.kill();
        Ok(())
    }

    pub(crate) fn destroy_vm(
        &self,
        tdev: &TyrDrmDevice,
        vmdestroy: &uapi::drm_panthor_vm_destroy,
    ) -> Result {
        if vmdestroy.pad != 0 {
            return Err(EINVAL);
        }

        self.destroy_vm_index(tdev, vmdestroy.id as usize)
    }

    pub(crate) fn destroy_all(&self, tdev: &TyrDrmDevice) -> Result {
        self.entries.for_each(|index, _| {
            let _ = self.destroy_vm_index(tdev, index);

            Ok(())
        })
    }
}

/// Minimum VA space every VM leaves for kernel objects.
const MIN_KERNEL_VA_SIZE: u64 = 0x10000000;

const SZ_4G: u64 = 4 * u64::SZ_1G;

/// Size of the window a sparse mapping repeats over its range.
///
/// The object bound over a sparse range is exactly this large.
pub(crate) const SPARSE_WINDOW_SIZE: u64 = u64::SZ_2M;

// A remap rebuilds the split block of a sparse mapping from a single window.
static_assert!(SPARSE_WINDOW_SIZE == casts::usize_as_u64(pt_alloc::PT_MIN_BLOCK_SIZE));

impl_flags!(
    /// Flags controlling virtual memory mapping behavior.
    ///
    /// These flags control access permissions and caching behavior for GPU virtual
    /// memory mappings.
    #[derive(Debug, Clone, Default, Copy, PartialEq, Eq)]
    pub(crate) struct VmMapFlags(u32);

    /// Individual flags that can be combined in [`VmMapFlags`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum VmFlag {
        /// Map as read-only.
        Readonly = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_MAP_READONLY as u32,
        /// Map as non-executable.
        Noexec = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_MAP_NOEXEC as u32,
        /// Map as uncached.
        Uncached = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_MAP_UNCACHED as u32,
        /// Map the range over the buffer object repeatedly.
        Sparse = uapi::drm_panthor_vm_bind_op_flags_DRM_PANTHOR_VM_BIND_OP_MAP_SPARSE as u32,
    }
);

impl VmMapFlags {
    /// Convert the flags to `pgtable::prot`.
    fn to_prot(self) -> u32 {
        let mut prot = 0;

        if self.contains(VmFlag::Readonly) {
            prot |= prot::READ;
        } else {
            prot |= prot::READ | prot::WRITE;
        }

        if self.contains(VmFlag::Noexec) {
            prot |= prot::NOEXEC;
        }

        if !self.contains(VmFlag::Uncached) {
            prot |= prot::CACHE;
        }

        prot
    }
}

impl fmt::Display for VmMapFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;

        if self.contains(VmFlag::Readonly) {
            write!(f, "READONLY")?;
            first = false;
        }
        if self.contains(VmFlag::Noexec) {
            if !first {
                write!(f, " | ")?;
            }
            write!(f, "NOEXEC")?;
            first = false;
        }

        if self.contains(VmFlag::Uncached) {
            if !first {
                write!(f, " | ")?;
            }
            write!(f, "UNCACHED")?;
            first = false;
        }

        if self.contains(VmFlag::Sparse) {
            if !first {
                write!(f, " | ")?;
            }
            write!(f, "SPARSE")?;
        }

        Ok(())
    }
}

pub(crate) enum VmBindJobOp {
    Map {
        bo_offset: u64,
        size: u64,
        va: u64,
        flags: VmMapFlags,
        resources: Pin<KBox<Mutex<Option<VmOpResources>>>>,
    },
    Unmap {
        va: u64,
        size: u64,
        resources: Pin<KBox<Mutex<Option<VmOpResources>>>>,
    },
}

pub(crate) struct VmBindJob {
    ops: KVec<VmBindJobOp>,
}

impl VmBindJob {
    pub(crate) fn new() -> Self {
        Self { ops: KVec::new() }
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn push_map(
        &mut self,
        dev: &Device<Bound>,
        vm: &Vm,
        bo: ARef<Bo>,
        bo_offset: u64,
        size: u64,
        va: u64,
        flags: VmMapFlags,
    ) -> Result {
        let handoff = cleanup::Handoff::new(bo.dev().into())?;
        let (pin, map_sgt) = prefetch_map_sgt(
            &bo,
            dev,
            bo_offset,
            size,
            flags,
            GFP_KERNEL_ACCOUNT | __GFP_NOWARN,
        )?;
        let pt_reserve = pt_alloc::PtReserve::for_map(
            &vm.as_data.pt_allocator,
            va,
            size,
            GFP_KERNEL_ACCOUNT | __GFP_NOWARN,
        )?;
        let resources = VmOpResources {
            preallocated_gpuvas: [
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
            ],
            vm_bo: Some(vm.exec.obtain(&bo)?),
            map_sgt: Some(map_sgt),
            _map_pin: Some(MapPin::Deferred(Some((pin, handoff)))),
            pt_reserve,
        };
        let resources = KBox::pin_init(new_mutex!(Some(resources)), GFP_KERNEL)?;
        self.ops
            .push(
                VmBindJobOp::Map {
                    bo_offset,
                    size,
                    va,
                    flags,
                    resources,
                },
                GFP_KERNEL,
            )
            .map_err(Error::from)
    }

    pub(crate) fn push_unmap(&mut self, vm: &Vm, va: u64, size: u64) -> Result {
        let pt_reserve = pt_alloc::PtReserve::for_unmap(
            &vm.as_data.pt_allocator,
            va,
            size,
            GFP_KERNEL_ACCOUNT | __GFP_NOWARN,
        )?;
        let resources = VmOpResources {
            preallocated_gpuvas: [
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
            ],
            vm_bo: None,
            map_sgt: None,
            _map_pin: None,
            pt_reserve,
        };
        let resources = KBox::pin_init(new_mutex!(Some(resources)), GFP_KERNEL)?;
        self.ops
            .push(
                VmBindJobOp::Unmap {
                    va,
                    size,
                    resources,
                },
                GFP_KERNEL,
            )
            .map_err(Error::from)
    }
}

pub(crate) struct VmBindQueueOps {
    ddev: ARef<TyrDrmDevice>,
    exec: Arc<VmExec>,
    wq: Arc<DmaFenceWorkqueue>,
    _hold: cleanup::JobQueueHold,
}

/// Classifies a VM_BIND batch by op kind for the
/// [`trace::vm_bind_fence_signal`] tracepoint, returning `Map` / `Unmap` when
/// every op is the same kind and `Mixed` otherwise. Returns `Mixed` for an
/// empty batch (the count is then `0` and the kind is unused).
fn batch_op_kind(ops: &[VmBindJobOp]) -> trace::VmBindFenceOpKind {
    let mut seen_map = false;
    let mut seen_unmap = false;
    for op in ops.iter() {
        match op {
            VmBindJobOp::Map { .. } => seen_map = true,
            VmBindJobOp::Unmap { .. } => seen_unmap = true,
        }
    }
    match (seen_map, seen_unmap) {
        (true, false) => trace::VmBindFenceOpKind::Map,
        (false, true) => trace::VmBindFenceOpKind::Unmap,
        _ => trace::VmBindFenceOpKind::Mixed,
    }
}

/// A job on a VM's bind queue.
pub(crate) struct BindQueueJob {
    job: VmBindJob,
    /// The VM whose bind queue runs the job, for `VmBindQueueOps::run_job`
    /// to complete it.
    vm: Arc<Vm>,
}

impl JobQueueOps for VmBindQueueOps {
    type JobDataType = BindQueueJob;

    /// Performs the bind ops of the job and completes it.
    fn run_job<'a>(&self, job: JobRunnable<'a, BindQueueJob>) -> RunResult {
        let _section = SignallingSection::begin();
        let JobRunnable { seqno, data } = job;
        let Ok(queue) = data.vm.bind_queue() else {
            return RunResult::Ran;
        };

        let vm_id = self.exec.handle();

        let Some(guard) = self.ddev.registration_guard() else {
            queue.complete_jobs_up_to_seqno(seqno, Err(ENODEV));
            return RunResult::Ran;
        };

        let result: Result = guard.registration_data_with(|reg_data| {
            for op in data.job.ops.iter() {
                match op {
                    VmBindJobOp::Map {
                        bo_offset,
                        size,
                        va,
                        flags,
                        resources,
                    } => {
                        trace::vm_bind_op_run(
                            vm_id,
                            trace::VmBindOpRunKind::Map,
                            *va,
                            *size,
                            *bo_offset,
                        );
                        let mut resources = resources.lock().take().ok_or(EINVAL)?;
                        self.exec.map_bo_range_inner(
                            reg_data.pdev.as_ref(),
                            *bo_offset,
                            *size,
                            *va,
                            *flags,
                            &mut resources,
                        )?
                    }
                    VmBindJobOp::Unmap {
                        va,
                        size,
                        resources,
                    } => {
                        if trace::vm_bind_unmap_exec_enabled() {
                            let in_flight = self.exec.count_inflight_bookkeep_fences();
                            trace::vm_bind_unmap_exec(vm_id, *va, *size, in_flight);
                        }
                        trace::vm_bind_op_run(vm_id, trace::VmBindOpRunKind::Unmap, *va, *size, 0);
                        let mut resources = resources.lock().take().ok_or(EINVAL)?;
                        self.exec.unmap_range_inner(*va, *size, &mut resources)?
                    }
                }
            }

            Ok(())
        });

        if result.is_err() {
            self.exec.declare_unusable();
        }
        if trace::vm_bind_fence_signal_enabled() {
            let op_count = data.job.ops.len() as u32;
            let op_kind = batch_op_kind(&data.job.ops);
            trace::vm_bind_fence_signal(
                vm_id,
                queue.id(),
                seqno,
                op_kind,
                op_count,
                match result {
                    Ok(()) => 0,
                    Err(e) => e.to_errno(),
                },
            );
        }
        queue.complete_jobs_up_to_seqno(seqno, result);

        // A pending flush also covers the vm_bos this job deferred.
        let _ = cleanup::enqueue(self.exec.clone());
        RunResult::Ran
    }

    fn workqueue(&self) -> &workqueue::Queue {
        self.wq.queue()
    }

    fn kill(&self, _jq_id: u64, _err: Error) {
        // A dependency of a bind failed. As in panthor under drm_sched, the
        // bind still runs.
    }
}

pub(crate) type PreparedVmBindJob<'a> = PreparedJob<'a, VmBindQueueOps>;

/// Runs the ops of an async VM bind through `deps::Context`.
pub(crate) struct BindOps<'a> {
    vm: &'a Arc<Vm>,
}

impl<'a> BindOps<'a> {
    pub(crate) fn new(vm: &'a Arc<Vm>) -> Self {
        Self { vm }
    }
}

impl<'a> deps::BatchOps for BindOps<'a> {
    type Job = VmBindJob;
    type Prepared = PreparedVmBindJob<'a>;

    fn prepare(
        &self,
        job: VmBindJob,
        deps: &[ARef<Fence>],
        extra_dep_capacity: usize,
    ) -> Result<PreparedVmBindJob<'a>> {
        let vm: &'a Arc<Vm> = self.vm;
        vm.prepare_bind_job(job, deps, extra_dep_capacity)
    }

    fn add_dep(&self, prepared: &mut PreparedVmBindJob<'a>, fence: ARef<Fence>) -> Result {
        prepared.add_dep(&fence)
    }

    fn commit(&self, prepared: PreparedVmBindJob<'a>) -> Result<ARef<Fence>> {
        Ok(self.vm.commit_bind_job(prepared))
    }

    fn trace_dep(
        &self,
        job_idx: usize,
        _prepared: &PreparedVmBindJob<'a>,
        dep: &deps::ResolvedDep<'_>,
    ) {
        if !trace::vm_bind_wait_fence_enabled() {
            return;
        }
        // The batch holds one job per bind op, so `job_idx` is the op
        // index the `vm_bind_syncop` events are keyed by.
        trace::vm_bind_wait_fence(
            self.vm.handle(),
            job_idx as u32,
            dep.key.syncop_index as u32,
            dep.fence.context_id(),
            dep.fence.seqno(),
            !matches!(dep.fence.status(), FenceStatus::Unsignaled),
        );
    }
}

impl TryFrom<u32> for VmMapFlags {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        let valid = VmFlag::Readonly as u32
            | VmFlag::Noexec as u32
            | VmFlag::Uncached as u32
            | VmFlag::Sparse as u32;

        if value & !valid != 0 {
            return Err(EINVAL);
        }
        Ok(Self(value))
    }
}

/// Arguments for a virtual memory map operation.
struct VmMapArgs<'a> {
    /// Access permissions and caching behavior for the mapping.
    flags: VmMapFlags,
    /// GEM buffer object registered with the GPUVM framework.
    vm_bo: ARef<GpuVmBo<GpuVmData>>,
    /// Offset in bytes from the start of the buffer object.
    bo_offset: u64,
    /// Device the buffer object is mapped for.
    dev: &'a Device<Bound>,
}

/// Type of virtual memory operation.
enum VmOpType<'a> {
    /// Map a GEM buffer object into the virtual address space.
    Map(VmMapArgs<'a>),
    /// Unmap a region from the virtual address space.
    Unmap,
}

/// Preallocated resources needed to execute a VM operation.
///
/// VM operations may require allocating new GPUVA objects to track mappings.
/// To avoid allocation failures during the operation, preallocate the
/// maximum number of GPUVAs that might be needed.
pub(crate) struct VmOpResources {
    /// Preallocated GPUVA objects for remap operations.
    ///
    /// Partial unmap requests or map requests overlapping existing mappings
    /// will trigger a remap call, which needs to register up to three VA
    /// objects (one for the new mapping, and two for the previous and next
    /// mappings).
    preallocated_gpuvas: [Option<GpuVaAlloc<GpuVmData>>; 3],
    /// The `drm_gpuvm_bo` for the Map path, obtained outside the VM_BIND
    /// signalling section so its external-object `dma_resv_lock`
    /// registration does not run on the path to `dma_fence_signal()`.
    /// `None` for Unmap.
    vm_bo: Option<ARef<GpuVmBo<GpuVmData>>>,
    /// SG-table segments backing the BO range being mapped, trimmed to the
    /// range and prefetched outside the VM_BIND dma-fence signalling section.
    /// Each entry is a `(dma_address, len)` pair, in the order yielded by the
    /// BO's scatter-gather table. `None` for Unmap.
    map_sgt: Option<KVVec<(u64, u64)>>,
    /// Keeps `map_sgt` valid until the op is cleaned up. `None` for Unmap.
    _map_pin: Option<MapPin>,
    /// Page tables the operation can need, reserved outside the VM_BIND
    /// dma-fence signalling section because that section must not make
    /// allocations that can wait for reclaim.
    pt_reserve: pt_alloc::PtReserve,
}

impl VmOpResources {
    /// Returns the resources of an update that creates and splits no mapping.
    fn with_pt_reserve(pt_reserve: pt_alloc::PtReserve) -> Self {
        Self {
            preallocated_gpuvas: [None, None, None],
            vm_bo: None,
            map_sgt: None,
            _map_pin: None,
            pt_reserve,
        }
    }
}

/// A pin on the BO of a map op.
///
/// `Deferred` unpins on the cleanup workqueue, because unpinning takes
/// `dma_resv_lock`, which the VM_BIND signalling section must not take.
/// The cleanup work holds a device reference until it drops the pin.
/// `Inline` unpins when dropped, so the signalling section must not drop it.
enum MapPin {
    Inline { _pin: BoPin },
    Deferred(Option<(BoPin, PinHandoff)>),
}

type BoPin = shmem::PinGuard<BoData>;
type PinHandoff = cleanup::Handoff<BoPin, ARef<TyrDrmDevice>>;

impl Drop for MapPin {
    fn drop(&mut self) {
        if let Self::Deferred(deferred) = self {
            if let Some((pin, handoff)) = deferred.take() {
                handoff.spawn(pin, drop);
            }
        }
    }
}

/// Request to execute a virtual memory operation.
struct VmOpRequest<'a> {
    /// Request type.
    op_type: VmOpType<'a>,

    /// Region of the virtual address space covered by this request.
    region: Range<u64>,
}

/// Arguments for a page table map operation.
struct PtMapArgs<'a> {
    /// Memory protection flags describing allowed accesses for this mapping.
    ///
    /// This is directly derived from [`VmMapFlags`] via [`VmMapFlags::to_prot`].
    prot: u32,

    /// Whether the mapping repeats the buffer object over its range.
    sparse: bool,

    /// Device used to DMA-map the buffer object and to reach the page table.
    dev: &'a Device<Bound>,
}

/// Type of page table operation.
enum PtOpType<'a> {
    /// Map pages into the page table.
    Map(PtMapArgs<'a>),
    /// Unmap pages from the page table.
    Unmap,
}

/// Context for updating the GPU page table.
///
/// This context is created when beginning a page table update operation and
/// automatically flushes changes when dropped. It ensures that the
/// Memory Management Unit (MMU) state is properly managed and Translation
/// Lookaside Buffer (TLB) entries are flushed.
pub(crate) struct PtUpdateContext<'ctx> {
    /// VM being updated.
    vm: &'ctx VmExec,

    /// Region of the virtual address space covered by this request.
    region: Range<u64>,

    /// Operation type.
    op_type: PtOpType<'ctx>,

    /// Preallocated resources that can be used when executing the request.
    resources: &'ctx mut VmOpResources,

    /// Mappings this update removed, which keep their BOs until the flush on drop ends.
    removed: RemovedVas,

    /// Set once an unmap or remap step has changed the VA tree and page
    /// table. A later failure then leaves the op partly applied.
    mutated: bool,

    /// VM pool handle, propagated into gpuvm step-callback tracepoints.
    vm_id: u64,

    /// Held for the whole update, so the reset worker drains it before
    /// wiping the hardware that the flush on drop polls.
    hw: HwReadGuard<'ctx>,

    /// Serializes this span against hardware residency changes on the VM
    /// for its whole life and grants access to its page table. Declared after
    /// `hw` so the op lock is released after the gate read, reversing the
    /// acquisition order.
    op_lock: VmOpGuard<'ctx>,
}

impl<'ctx> PtUpdateContext<'ctx> {
    /// Creates a new page table update context.
    ///
    /// This prepares the MMU for a page table update.
    /// The context will automatically flush the TLB and
    /// complete the update when dropped.
    fn new(
        vm: &'ctx VmExec,
        region: Range<u64>,
        op_type: PtOpType<'ctx>,
        resources: &'ctx mut VmOpResources,
    ) -> Result<PtUpdateContext<'ctx>> {
        let op_lock = vm.as_data.lock_ops();
        let hw = vm.mmu.begin_hw_access();

        Self::start(vm, region, op_type, resources, op_lock, hw)
    }

    /// Creates a page table update context like `new`, but fails with `EBUSY` instead of
    /// waiting for the op lock or for a GPU reset.
    fn try_new(
        vm: &'ctx VmExec,
        region: Range<u64>,
        op_type: PtOpType<'ctx>,
        resources: &'ctx mut VmOpResources,
    ) -> Result<PtUpdateContext<'ctx>> {
        let op_lock = vm.as_data.try_lock_ops().ok_or(EBUSY)?;
        let hw = vm.mmu.try_begin_hw_access().ok_or(EBUSY)?;

        Self::start(vm, region, op_type, resources, op_lock, hw)
    }

    fn start(
        vm: &'ctx VmExec,
        region: Range<u64>,
        op_type: PtOpType<'ctx>,
        resources: &'ctx mut VmOpResources,
        op_lock: VmOpGuard<'ctx>,
        hw: HwReadGuard<'ctx>,
    ) -> Result<PtUpdateContext<'ctx>> {
        vm.mmu.start_vm_update(&op_lock, &hw, &region)?;
        vm.as_data
            .pt_allocator
            .set_reserve(core::mem::take(&mut resources.pt_reserve));

        Ok(Self {
            vm,
            region,
            op_type,
            resources,
            removed: RemovedVas::default(),
            mutated: false,
            vm_id: vm.handle(),
            hw,
            op_lock,
        })
    }

    /// Returns the device used for logging.
    fn dev(&self) -> &'ctx Device {
        self.vm.dev()
    }

    /// Returns the page table.
    fn pt(&self) -> &pt_alloc::DevresPageTable {
        self.op_lock.page_table()
    }

    /// Finds one of our pre-allocated VAs.
    fn preallocated_gpuva(&mut self) -> Result<GpuVaAlloc<GpuVmData>> {
        self.resources
            .preallocated_gpuvas
            .iter_mut()
            .find_map(|f| f.take())
            .ok_or(EINVAL)
    }

    /// Returns an unused GPUVA object to the preallocated pool.
    /// If the pool is already full, the unused allocation is simply dropped.
    fn return_preallocated_gpuva(&mut self, gpuva: GpuVaAlloc<GpuVmData>) {
        if let Some(slot) = self
            .resources
            .preallocated_gpuvas
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(gpuva);
        }
    }

    fn remove_va<'op>(&mut self, op: OpUnmap<'op, GpuVmData>) -> OpUnmapped<'op, GpuVmData> {
        self.mutated = true;
        let vm_bo = ARef::from(op.va().vm_bo());
        let (op_unmapped, va_removed) = op.remove();
        self.removed.push(va_removed, vm_bo);
        op_unmapped
    }

    /// Widens the AS lock to also cover `region`.
    ///
    /// A remap can rebuild fragments beyond the originally locked request,
    /// so the lock is grown to the union of the two before those fragments
    /// are torn down. The locked region only ever grows, so several remaps
    /// in one unmap union onto a single widening lock.
    fn extend_lock(&mut self, region: Range<u64>) -> Result {
        let union = self.region.start.min(region.start)..self.region.end.max(region.end);
        if union.start < self.region.start || union.end > self.region.end {
            self.vm
                .mmu
                .extend_vm_update(&self.op_lock, &self.hw, &union)?;
            self.region = union;
        }
        Ok(())
    }
}

impl Drop for PtUpdateContext<'_> {
    fn drop(&mut self) {
        if let Err(e) =
            self.vm
                .mmu
                .end_vm_update(&self.op_lock, &self.hw, &self.region, &mut self.removed)
        {
            dev_err!(self.dev(), "Failed to end VM update {:?}", e);
        }

        // The cache keeps the leftovers it has room for. The rest go back to
        // the resources and are freed after this context releases the op lock.
        self.resources.pt_reserve = self.vm.as_data.pt_allocator.take_reserve();
    }
}

/// Driver implementation for the GPUVM framework.
///
/// Implements [`DriverGpuVm`] to provide VM operation callbacks (map, unmap, remap)
/// and associated types for buffer objects, virtual addresses, and contexts.
pub(crate) struct GpuVmData {
    /// Range that failed page-table updates may have left out of sync with
    /// the VA tree. Outside it, the page table matches the VA tree. It is
    /// empty until the first failure.
    pt_out_of_sync: Range<u64>,
}

impl GpuVmData {
    /// Marks the VM unusable and disables its address space after a failed
    /// page-table update to `region`.
    ///
    /// The recorded range is widened to whole `PT_MIN_BLOCK_SIZE` blocks, so
    /// splitting an unmap at the range edges never cuts a block mapping.
    fn mark_failed(&mut self, context: &PtUpdateContext<'_>, region: &Range<u64>) {
        let block = Alignment::new::<{ pt_alloc::PT_MIN_BLOCK_SIZE }>();
        let end = region.end.align_up(block).unwrap_or(u64::MAX);
        let region = region.start.align_down(block)..end;
        let span = &mut self.pt_out_of_sync;

        *span = if span.is_empty() {
            region
        } else {
            span.start.min(region.start)..span.end.max(region.end)
        };
        context.vm.mark_unusable();
        context.vm.disable_as(&context.op_lock, &context.hw);
    }

    /// Unmaps `region` from the page table, marking the VM unusable on failure.
    ///
    /// A failed update can leave holes in the range it covered, so only the
    /// part of `region` inside `pt_out_of_sync` is unmapped page by page.
    fn unmap(&mut self, context: &PtUpdateContext<'_>, region: Range<u64>) -> Result {
        let span = &self.pt_out_of_sync;
        let probed = region.start.max(span.start)..region.end.min(span.end);

        if probed.is_empty() {
            return self.unmap_in_sync(context, region);
        }

        self.unmap_in_sync(context, region.start..probed.start)
            .and_then(|()| pt_unmap_mapped(context.dev(), context.pt(), probed.clone()))
            .and_then(|()| self.unmap_in_sync(context, probed.end..region.end))
            .inspect_err(|_| self.mark_failed(context, &region))
    }

    /// Unmaps `region`, which lies outside `pt_out_of_sync` and so is fully mapped.
    fn unmap_in_sync(&mut self, context: &PtUpdateContext<'_>, region: Range<u64>) -> Result {
        if pt_unmap(context.dev(), context.pt(), region.clone()).is_ok() {
            return Ok(());
        }

        self.mark_failed(context, &region);
        pt_unmap_mapped(context.dev(), context.pt(), region)
    }
}

/// A mapping whose page table entries were removed to reclaim the pages of
/// its BO.
struct EvictedVa {
    range: Range<u64>,
    gem_offset: u64,
    prot: u32,
    sparse: bool,
}

/// Per-BO private data stored on each `GpuVmBo`.
pub(crate) struct VmBoData {
    /// The BO, whose reclaim state changes when the `GpuVmBo` is freed.
    bo: ARef<Bo>,
    /// Reclaim state of the VM.
    vm: Arc<VmReclaim>,
}

impl VmBoData {
    pub(crate) fn vm(&self) -> &Arc<VmReclaim> {
        &self.vm
    }
}

impl Drop for VmBoData {
    fn drop(&mut self) {
        // A `GpuVmBo` is only freed by the deferred cleanup of its VM or by
        // discarding a preallocated one, and neither holds the BO's
        // reservation lock.
        let resv = self.bo.lock_resv();
        reclaim::update_state(&resv, None);
    }
}

/// Per-mapping private data stored on each `GpuVa`.
///
/// A remap splits an existing mapping and may have to rebuild page-table
/// entries for the surviving fragments. Those fragments inherit the
/// properties of the mapping being split, so the mapping records them here.
pub(crate) struct GpuVaData {
    /// Memory protection flags of this mapping, as passed to `pt_map`.
    prot: u32,
    /// Whether this mapping repeats the buffer object over its range.
    sparse: bool,
    /// Whether the page table entries of this mapping were removed. Written
    /// with the op lock held.
    evicted: Atomic<bool>,
    /// Holds the BO while the mapping is on a `RemovedVas`.
    removed_vm_bo: Option<ARef<GpuVmBo<GpuVmData>>>,
    /// The next mapping on a `RemovedVas`.
    next_removed: RemovedVas,
}

impl GpuVaData {
    fn new(prot: u32, sparse: bool, evicted: bool) -> Self {
        Self {
            prot,
            sparse,
            evicted: Atomic::new(evicted),
            removed_vm_bo: None,
            next_removed: RemovedVas::default(),
        }
    }

    pub(crate) fn is_evicted(&self) -> bool {
        self.evicted.load(Relaxed)
    }

    fn set_evicted(&self, evicted: bool) {
        self.evicted.store(evicted, Relaxed);
    }
}

/// Mappings that left the VA tree, each with a reference to its `GpuVmBo`. They link through their
/// `GpuVaData`, so the list grows without allocating in a signalling section.
#[derive(Default)]
pub(crate) struct RemovedVas(Option<GpuVaRemoved<GpuVmData>>);

impl RemovedVas {
    fn push(&mut self, mut va: GpuVaRemoved<GpuVmData>, vm_bo: ARef<GpuVmBo<GpuVmData>>) {
        va.removed_vm_bo = Some(vm_bo);
        va.next_removed.0 = self.0.take();
        self.0 = Some(va);
    }

    fn pop(&mut self) -> Option<ARef<GpuVmBo<GpuVmData>>> {
        let mut va = self.0.take()?;
        self.0 = va.next_removed.0.take();
        va.removed_vm_bo.take()
    }

    pub(crate) fn append(&mut self, other: &mut Self) {
        while let Some(mut va) = other.0.take() {
            other.0 = va.next_removed.0.take();
            va.next_removed.0 = self.0.take();
            self.0 = Some(va);
        }
    }

    /// Drops the references and cleans up each `GpuVmBo` that lost its last one, which can free
    /// the BO. Takes reservation locks, so it must not run in a dma-fence signalling section.
    pub(crate) fn release(mut self) {
        while let Some(vm_bo) = self.pop() {
            let gpuvm = ARef::from(vm_bo.gpuvm());
            drop(vm_bo);
            gpuvm.deferred_cleanup();
        }
    }
}

impl Drop for RemovedVas {
    /// Leaves the `GpuVmBo`s on the deferred list of their VM.
    fn drop(&mut self) {
        // Dropping the head alone would recurse through the links.
        while self.pop().is_some() {}
    }
}

fn max_va_range(gpu_info: &GpuInfo) -> u64 {
    1u64 << MMU_FEATURES::from_raw(gpu_info.mmu_features)
        .va_bits()
        .get()
}

/// The user VA range of a new VM, derived from the VM_CREATE request.
///
/// A request of zero picks a default from the task and GPU address space
/// sizes, preferring the task size so userspace can map a buffer at the same
/// address on the CPU and the GPU. Any other value is validated to ensure
/// sufficient space remains for the kernel window.
fn normalize_user_va_range(gpu_info: &GpuInfo, requested: u64) -> Result<u64> {
    let full_va_range = max_va_range(gpu_info);
    if full_va_range <= MIN_KERNEL_VA_SIZE {
        return Err(EINVAL);
    }

    let max_va_range = full_va_range - MIN_KERNEL_VA_SIZE;
    if requested != 0 {
        if requested > max_va_range {
            return Err(EINVAL);
        }
        return Ok(requested);
    }

    let task_size = current!().task_size() as u64;
    let default = if task_size < full_va_range {
        task_size
    } else if full_va_range > SZ_4G {
        full_va_range / 2
    } else {
        max_va_range
    };

    Ok(default.min(max_va_range))
}

/// The kernel window at the top of the VA space, given the user range.
///
/// The window is the largest power of two that fits in the space remaining after
/// the user range. The address space is itself a power of two, so the window
/// base is aligned to the window size.
fn kernel_va_window(gpu_info: &GpuInfo, user_va_range: u64) -> Result<Range<u64>> {
    let full_va_range = max_va_range(gpu_info);
    let leftover = full_va_range.checked_sub(user_va_range).ok_or(EINVAL)?;
    let kernel_va_range = 1u64 << leftover.checked_ilog2().ok_or(EINVAL)?;
    let kernel_va_start = full_va_range.checked_sub(kernel_va_range).ok_or(EINVAL)?;

    Ok(kernel_va_start..full_va_range)
}

/// GPU virtual address space.
///
/// Each VM can be mapped into a hardware address space slot.
#[pin_data(PinnedDrop)]
pub(crate) struct VmExec {
    /// Data referenced by an AS when the VM is active.
    pub(crate) as_data: Arc<VmAsData>,
    /// MMU manager.
    mmu: Arc<Mmu>,
    /// Parent device used for logging.
    pdev: ARef<platform::Device>,
    /// DRM GPUVM core for managing virtual address space.
    ///
    /// `Some` for the entire lifetime of the value; taken to `None`
    /// only by `Drop`.
    #[pin]
    gpuvm_unique: Mutex<Option<UniqueRefGpuVm<GpuVmData>>>,
    /// Non-core part of the GPUVM. Can be used for stuff that doesn't modify the
    /// internal mapping tree, like GpuVm::obtain()
    ///
    /// Wrapped in `ManuallyDrop` so `Drop` can pass this reference to
    /// `release_gpuvm`.
    gpuvm: ManuallyDrop<ARef<GpuVm<GpuVmData>>>,
    /// Whether the VM can no longer service user requests.
    unusable: Atomic<bool>,
    /// Reclaim state of the VM.
    reclaim: Arc<VmReclaim>,
    /// Whether this is the firmware VM.
    fw: bool,
    /// VA range for this VM.
    va_range: Range<u64>,
    /// Passes the gpuvm references to the cleanup workqueue. `None` for the
    /// firmware VM. Taken by `Drop`.
    handoff: Option<cleanup::Handoff<GpuVmRelease>>,
    /// Flushes the deferred `vm_bo` list on the cleanup workqueue.
    #[pin]
    cleanup_work: Work<VmExec>,
    /// Links the VM into the device list of failed unmaps.
    #[pin]
    dead_links: ListLinks,
    #[pin]
    dead_tracker: AtomicTracker<0>,
    /// Pool handle assigned by [`Pool::create_vm_range`] before the VM
    /// is published to any path that can emit a tracepoint. Stable
    /// after publish and used as the userspace-visible VM identifier
    /// in tracepoints. `0` for the firmware VM and until a user VM
    /// insert completes, matching the unallocated value of the
    /// underlying allocating XArray (whose first allocated index is
    /// `1`).
    handle: Atomic<u64>,
}

impl_has_work! {
    impl HasWork<Self> for VmExec { self.cleanup_work }
}

impl_list_arc_safe! {
    impl ListArcSafe<0> for VmExec {
        tracked_by dead_tracker: AtomicTracker<0>;
    }
}

impl_list_item! {
    impl ListItem<0> for VmExec {
        using ListLinks { self.dead_links };
    }
}

impl WorkItem for VmExec {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.flush_deferred_cleanup();
    }
}

/// References that `VmExec::drop` passes to `release_gpuvm`.
struct GpuVmRelease {
    gpuvm: ARef<GpuVm<GpuVmData>>,
    unique: Option<UniqueRefGpuVm<GpuVmData>>,
}

/// Flushes the deferred `vm_bo` list, then drops the gpuvm references
/// that `VmExec::drop` moved out.
///
/// The flush takes the gpuvm reservation lock, so `VmExec::drop` defers
/// it to the cleanup workqueue, except for the firmware VM.
fn release_gpuvm(release: GpuVmRelease) {
    let GpuVmRelease { gpuvm, unique } = release;
    gpuvm.deferred_cleanup();
    drop(unique);
    drop(gpuvm);
}

#[pinned_drop]
impl PinnedDrop for VmExec {
    fn drop(self: Pin<&mut Self>) {
        // SAFETY: We do not move out of any structurally pinned field.
        // The `Mutex` is only accessed through `try_lock` in place, and
        // the only fields moved out are `gpuvm` and `handoff`, neither of
        // which is `#[pin]`.
        let this = unsafe { self.get_unchecked_mut() };

        // SAFETY: `Drop` runs at most once, and this is the only
        // `ManuallyDrop::take` of `gpuvm`. The field is never read again
        // afterward. Dropping `reclaim` can free the root GEM object
        // inline, without waiting for a reservation lock.
        let gpuvm = unsafe { ManuallyDrop::take(&mut this.gpuvm) };
        // The last `VmExec` reference is dropping, so nothing else can
        // hold the lock and `try_lock` cannot block here on the
        // signalling path. `None` only on the impossible contended case,
        // in which the inner reference drops inline with the mutex.
        let gpuvm_unique = this.gpuvm_unique.try_lock().and_then(|mut g| g.take());
        let release = GpuVmRelease {
            gpuvm,
            unique: gpuvm_unique,
        };
        // The firmware VM is dropped only by probe, unbind and the cleanup
        // workqueue, outside any signalling section.
        match this.handoff.take() {
            Some(handoff) => handoff.spawn(release, release_gpuvm),
            None => release_gpuvm(release),
        }
    }
}

/// GPU virtual address space.
///
/// Owns the user-visible VM lifetime and the kernel-only VA allocators, while
/// [`VmExec`] carries the execution-facing state that async VM_BIND will need
/// to reference independently.
#[pin_data(PinnedDrop)]
pub(crate) struct Vm {
    exec: Arc<VmExec>,
    bind_queue: Option<Pin<KBox<JobQueue<VmBindQueueOps>>>>,
    /// Passes `bind_queue` to the cleanup workqueue when the VM drops.
    /// `Some` exactly when `bind_queue` is, taken by `Drop`.
    bind_queue_handoff: Option<cleanup::Handoff<BindQueueRelease>>,
    /// Serializes the window from prepare to commit of an async bind,
    /// so the bind queue's fences reach the reservations in sequence
    /// number order and each replaces the one before it.
    #[pin]
    bind_lock: Mutex<()>,
    /// Submit fence of the most recently committed async bind.
    #[pin]
    last_bind_fence: Mutex<Option<ARef<Fence>>>,
    /// Exclusive upper bound on what user space may bind.
    user_va_limit: u64,
    /// Kernel VA allocator for auto-placement of kernel buffer objects.
    kernel_va: range::RangeAlloc,
    /// Kernel VA reservations that must live as long as the VM.
    #[pin]
    kernel_reservations: Mutex<KVec<range::LiveRange>>,
    /// Tiler heap pool of this VM.
    ///
    /// Lock order `heap_pool > {kernel VA, gpuvm, drm_exec, dma_resv, AS slot
    /// manager}`, because creating a pool maps buffer objects into this VM.
    /// Never taken under the scheduler mutex. `kill()` breaks the reference
    /// cycle between the pool and the VM.
    #[pin]
    heap_pool: Mutex<HeapPoolState>,
    /// Dummy GEM object that anchors the VM's `dma_resv`.
    ///
    /// Every kernel-owned BO in this VM aliases this `dma_resv`, so a
    /// fence on one blocks operations on the others.
    root_gem: ARef<Bo>,
    /// GEM object that this VM's sparse mappings are bound over.
    ///
    /// A user VM can outlive the file it was created from, so it holds a
    /// reference of its own. `None` for the firmware VM.
    sparse_bo: Option<ARef<Bo>>,
    /// Declared last, so the device outlives the drop of every other field.
    ddev: ARef<TyrDrmDevice>,
}

/// State of a VM's tiler heap pool.
enum HeapPoolState {
    /// The VM has no pool yet. The first heap context creates one.
    Empty,
    /// The VM has a pool.
    Live(Arc<heap::Pool>),
    /// The VM has been killed and cannot take a new pool.
    Destroyed,
}

impl Vm {
    #[expect(clippy::too_many_arguments)]
    fn new_with_ranges(
        pdev: &platform::Device<Bound>,
        ddev: &TyrDrmDevice,
        mmu: ArcBorrow<'_, Mmu>,
        gpu_info: &GpuInfo,
        total_range: Range<u64>,
        kernel_range: Range<u64>,
        bind_wq: Option<Arc<DmaFenceWorkqueue>>,
        sparse_bo: Option<ARef<Bo>>,
        coherent: bool,
        fw: bool,
    ) -> Result<Arc<Vm>> {
        let mmu_features = MMU_FEATURES::from_raw(gpu_info.mmu_features);
        let va_bits = mmu_features.va_bits().get();
        let pa_bits = mmu_features.pa_bits().get();

        let reserve_range = 0..0u64;

        // Initializes the GPUVM tree and is kept as the VM's root_gem.
        let dummy_obj = gem::new_dummy_object(ddev, coherent).inspect_err(|e| {
            dev_err!(pdev, "Failed to create dummy GEM object: {:?}", e);
        })?;

        let gpuvm_unique = GpuVm::new::<Error, _>(
            c"Tyr::GpuVm",
            ddev,
            &*dummy_obj,
            total_range.clone(),
            reserve_range,
            GpuVmData {
                pt_out_of_sync: 0..0,
            },
        )
        .inspect_err(|e| {
            dev_err!(pdev, "Failed to create GpuVm: {:?}", e);
        })?;
        let gpuvm = ARef::from(&*gpuvm_unique);

        let as_data = Arc::pin_init(
            VmAsData::new(&mmu, pdev.as_ref(), va_bits, pa_bits, coherent)?,
            GFP_KERNEL,
        )?;
        let kernel_va = range::RangeAlloc::new(kernel_range.start, kernel_range.end, GFP_KERNEL)?;
        let handoff = if fw {
            None
        } else {
            Some(cleanup::Handoff::new(())?)
        };
        let vm_reclaim = UniqueArc::pin_init(VmReclaim::new(ddev, &dummy_obj), GFP_KERNEL)?;
        let vm_reclaim = ListArc::<VmReclaim>::from(vm_reclaim);
        let reclaim = vm_reclaim.clone_arc();

        let exec = Arc::pin_init(
            pin_init!(VmExec {
                as_data,
                pdev: pdev.into(),
                mmu: mmu.into(),
                gpuvm: ManuallyDrop::new(gpuvm),
                gpuvm_unique <- new_mutex!(Some(gpuvm_unique)),
                unusable: Atomic::new(false),
                reclaim,
                fw,
                va_range: total_range,
                handoff,
                cleanup_work <- new_work!("tyr-vm-cleanup"),
                dead_links <- ListLinks::new(),
                dead_tracker <- AtomicTracker::new(),
                handle: Atomic::new(0),
            }),
            GFP_KERNEL,
        )?;

        // A bind completes in `VmBindQueueOps::run_job`, so the queue runs
        // one at a time.
        let bind_queue = match bind_wq {
            Some(wq) => Some(KBox::pin_init(
                JobQueue::new(
                    CString::try_from_fmt(fmt!("tyr"))?,
                    CString::try_from_fmt(fmt!("tyr_vm_bind"))?,
                    1,
                    VmBindQueueOps {
                        ddev: ddev.into(),
                        exec: exec.clone(),
                        wq,
                        _hold: cleanup::JobQueueHold::new(),
                    },
                ),
                GFP_KERNEL,
            )?),
            None => None,
        };
        let bind_queue_handoff = match bind_queue {
            Some(_) => Some(cleanup::Handoff::new(())?),
            None => None,
        };

        let vm = Arc::pin_init(
            pin_init!(Self {
                exec,
                bind_queue,
                bind_queue_handoff,
                bind_lock <- new_mutex!(()),
                last_bind_fence <- new_mutex!(None),
                user_va_limit: kernel_range.start,
                kernel_va,
                kernel_reservations <- new_mutex!(KVec::new()),
                heap_pool <- new_mutex!(HeapPoolState::Empty),
                root_gem: dummy_obj,
                sparse_bo,
                ddev: ddev.into(),
            }),
            GFP_KERNEL,
        )?;

        vm.exec.reclaim.attach(vm.exec.clone());
        if !fw {
            reclaim::add_vm(vm_reclaim);
        }

        Ok(vm)
    }

    fn set_handle(&self, handle: u64) {
        self.exec.handle.store(handle, Relaxed);
        self.exec.as_data.set_vm_id(handle);
        if let Some(queue) = self.bind_queue.as_deref() {
            trace::vm_bind_jq(handle, queue.id());
        }
    }

    /// Creates the firmware MCU VM with an explicit kernel auto-VA window.
    ///
    /// Callers must reserve any explicit-VA sections inside the window with
    /// `reserve_kernel_range` before
    /// `alloc_kernel_range` is called.
    pub(crate) fn new_fw(
        pdev: &platform::Device<Bound>,
        ddev: &TyrDrmDevice,
        mmu: ArcBorrow<'_, Mmu>,
        gpu_info: &GpuInfo,
        auto_kernel_va_start: u64,
        auto_kernel_va_size: u64,
        coherent: bool,
    ) -> Result<Arc<Vm>> {
        let total_range = 0..max_va_range(gpu_info);
        let kernel_range = auto_kernel_va_start..(auto_kernel_va_start + auto_kernel_va_size);

        Self::new_with_ranges(
            pdev,
            ddev,
            mmu,
            gpu_info,
            total_range,
            kernel_range,
            None,
            None,
            coherent,
            true,
        )
    }

    pub(crate) fn new_for_user(
        pdev: &platform::Device<Bound>,
        ddev: &TyrDrmDevice,
        mmu: ArcBorrow<'_, Mmu>,
        gpu_info: &GpuInfo,
        kernel_range: Range<u64>,
        bind_wq: Arc<DmaFenceWorkqueue>,
        sparse_bo: ARef<Bo>,
    ) -> Result<Arc<Vm>> {
        let total_range = 0..max_va_range(gpu_info);

        Self::new_with_ranges(
            pdev,
            ddev,
            mmu,
            gpu_info,
            total_range,
            kernel_range,
            Some(bind_wq),
            Some(sparse_bo),
            ddev.coherent,
            false,
        )
    }

    /// Returns this VM's tiler heap pool, if it has one.
    pub(crate) fn heap_pool(&self) -> Option<Arc<heap::Pool>> {
        match &*self.heap_pool.lock() {
            HeapPoolState::Live(pool) => Some(pool.clone()),
            HeapPoolState::Empty | HeapPoolState::Destroyed => None,
        }
    }

    /// Returns this VM's tiler heap pool without blocking, or `None` when
    /// the VM has no pool or the pool mutex is contended.
    pub(crate) fn try_heap_pool(&self) -> Option<Arc<heap::Pool>> {
        match &*self.heap_pool.try_lock()? {
            HeapPoolState::Live(pool) => Some(pool.clone()),
            HeapPoolState::Empty | HeapPoolState::Destroyed => None,
        }
    }

    /// Returns this VM's tiler heap pool, creating it on first use.
    ///
    /// Returns `EINVAL` once the VM has been killed.
    pub(crate) fn get_or_create_heap_pool(
        self: &Arc<Self>,
        ddev: &TyrDrmDevice,
        reg_data: &TyrDrmRegistrationData<'_>,
    ) -> Result<Arc<heap::Pool>> {
        let mut guard = self.heap_pool.lock();

        match &*guard {
            HeapPoolState::Live(pool) => Ok(pool.clone()),
            HeapPoolState::Destroyed => Err(EINVAL),
            HeapPoolState::Empty => {
                let pool = heap::Pool::create(ddev, reg_data, self.clone())?;
                let pool = Arc::new(pool, GFP_KERNEL)?;
                *guard = HeapPoolState::Live(pool.clone());

                Ok(pool)
            }
        }
    }

    /// Kills the VM by releasing its heap pool, deactivating it, and
    /// unmapping all regions.
    pub(crate) fn kill(&self) {
        self.exec.mark_unusable();

        let previous = {
            let mut guard = self.heap_pool.lock();
            core::mem::replace(&mut *guard, HeapPoolState::Destroyed)
        };

        drop(previous);

        let unmapped = self.exec.unmap_all().inspect_err(|e| {
            dev_err!(self.dev(), "Failed to unmap range in kill(): {:?}", e);
        });
        let _ = self.exec.deactivate();
        if unmapped.is_err() {
            TyrDrmDeviceData::defer_unmap(&self.ddev, DeadMapping::Vm(self.exec.clone()));
        }
    }

    pub(crate) fn alloc_kernel_range(&self, size: usize) -> Result<range::LiveRange> {
        let align = if size >= SZ_2M {
            Alignment::new::<SZ_2M>()
        } else {
            Alignment::new::<SZ_4K>()
        };

        self.kernel_va.allocate(size, align, GFP_KERNEL)
    }

    /// Returns whether `[va, va + size)` lies wholly below the exclusive
    /// user VA limit.
    pub(crate) fn in_user_va_range(&self, va: u64, size: u64) -> bool {
        va < self.user_va_limit && size <= self.user_va_limit - va
    }

    /// Bytes reserved in the kernel VA window and the window size, for
    /// debug occupancy reporting.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn kernel_va_occupancy(&self) -> (u64, u64) {
        self.kernel_va.occupancy()
    }

    /// Returns the dummy GEM object whose `dma_resv` anchors this VM.
    pub(crate) fn root_gem(&self) -> &Bo {
        &self.root_gem
    }

    /// Returns the GEM object that this VM's sparse mappings are bound over.
    pub(crate) fn sparse_bo(&self) -> Option<&Bo> {
        self.sparse_bo.as_deref()
    }

    /// Returns whether this is the firmware MCU VM.
    ///
    /// Detected by the absence of a bind queue, which only user VMs have.
    pub(crate) fn is_fw(&self) -> bool {
        self.bind_queue.is_none()
    }

    /// Dumps this VM's GPU VA space to `m`, holding the lock that guards the
    /// VA tree against concurrent bind and unbind.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn show_gpuvas(&self, m: &SeqFile) -> Result {
        match self.exec.gpuvm_unique.lock().as_ref() {
            Some(unique) => unique.dump_gpuva_info(m),
            None => Ok(()),
        }
    }

    /// Locks this VM's reservation together with those of every external
    /// object mapped in it, reserving `num_slots` fence slots on each,
    /// restores the evicted BOs of the VM, and runs `f` while the locks are
    /// held.
    ///
    /// May sleep and allocate memory, so it must not run in a dma-fence
    /// signalling section. The caller holds no lock of this VM, and may hold
    /// `mmap_lock`. A caller outside GROUP_SUBMIT can pass zero fence slots
    /// to restore the evicted BOs.
    pub(crate) fn with_prepared_vm<R>(
        &self,
        dev: &Device<Bound>,
        num_slots: u32,
        f: impl FnOnce(&GpuVmExec<'_, GpuVmData>) -> Result<R>,
    ) -> Result<R> {
        let mut vm_exec = KBox::pin_init(
            self.exec.gpuvm.prepare(
                ExecFlag::InterruptibleWait | ExecFlag::IgnoreDuplicates,
                num_slots,
            ),
            GFP_KERNEL,
        )?;

        self.restore_locked(dev, vm_exec.as_mut())?;
        f(&vm_exec)
    }

    /// Makes the evicted BOs of this VM resident, and maps them again.
    ///
    /// `vm_exec` holds the reservation locks of this VM and of its external
    /// objects. Allocates memory, so it must not run in a dma-fence signalling
    /// section.
    fn restore_locked(
        &self,
        dev: &Device<Bound>,
        vm_exec: Pin<&mut GpuVmExec<'_, GpuVmData>>,
    ) -> Result {
        vm_exec.validate(|vm_bo, resv| {
            self.exec.restore_vm_bo(dev, vm_bo, resv)?;
            vm_bo.evict(resv, false)?;
            reclaim::update_state(resv, None);
            Ok(())
        })
    }

    /// Locks this VM's reservation in `ctx` and reserves one fence slot on it.
    pub(crate) fn prepare_resv(&self, ctx: &mut ExecCtx<'_>) -> Result<Prepared> {
        self.exec.gpuvm.prepare_resv(ctx, 1)
    }

    /// Reserves `[start, end)` in the kernel auto-VA window so future
    /// `alloc_kernel_range` calls cannot hand
    /// out an overlapping range. Used for explicit-VA mappings created
    /// before the auto-allocator opens.
    pub(crate) fn reserve_kernel_range(&self, start: u64, end: u64) -> Result {
        let node = self.kernel_va.insert(start, end, GFP_KERNEL)?;
        self.kernel_reservations.lock().push(node, GFP_KERNEL)?;
        Ok(())
    }

    /// Returns the bind queue, which only a user VM has.
    fn bind_queue(&self) -> Result<&JobQueue<VmBindQueueOps>> {
        self.bind_queue.as_deref().ok_or(EINVAL)
    }

    /// Acquires the lock that serializes the window from prepare to
    /// commit of an async bind on this VM.
    ///
    /// Lock order `bind_lock > {drm_exec, job queue}`, with nothing else
    /// held when it is taken. The window allocates and holds the VM
    /// reservation lock, so the lock is off limits to dma-fence
    /// signalling sections and must not cover a userspace copy.
    pub(crate) fn lock_binds(&self) -> MutexGuard<'_, ()> {
        self.bind_lock.lock()
    }

    pub(crate) fn prepare_bind_job(
        self: &Arc<Self>,
        job: VmBindJob,
        deps: &[ARef<Fence>],
        extra_dep_capacity: usize,
    ) -> Result<PreparedVmBindJob<'_>> {
        self.flush_deferred_cleanup();

        let data = BindQueueJob {
            job,
            vm: self.clone(),
        };
        PreparedJob::new(self.bind_queue()?, 1, data, deps, extra_dep_capacity)
    }

    pub(crate) fn commit_bind_job(&self, prepared: PreparedVmBindJob<'_>) -> ARef<Fence> {
        let fence = prepared.submit();
        *self.last_bind_fence.lock() = Some(fence.clone());
        fence
    }
}

/// The bind queue, fence and sparse object that `Vm::drop` passes to
/// `release_bind_queue`.
struct BindQueueRelease {
    queue: Pin<KBox<JobQueue<VmBindQueueOps>>>,
    last_fence: Option<ARef<Fence>>,
    sparse_bo: Option<ARef<Bo>>,
}

/// Drops the bind queue once its last committed bind has signaled, so no
/// bind is canceled before its dependencies signal.
fn release_bind_queue(release: BindQueueRelease) {
    let BindQueueRelease {
        queue,
        last_fence,
        sparse_bo,
    } = release;
    if let Some(fence) = last_fence {
        wait_for_fence(&fence);
    }
    // The queue may hold the last device reference.
    drop(sparse_bo);
    drop(queue);
}

#[pinned_drop]
impl PinnedDrop for Vm {
    fn drop(self: Pin<&mut Self>) {
        let this = self.project();
        drop(this.exec.reclaim.remove());
        drop(this.exec.reclaim.detach());

        let (Some(queue), Some(handoff)) = (this.bind_queue.take(), this.bind_queue_handoff.take())
        else {
            return;
        };
        let last_fence = this.last_bind_fence.lock().take();
        let sparse_bo = this.sparse_bo.take();
        handoff.spawn(
            BindQueueRelease {
                queue,
                last_fence,
                sparse_bo,
            },
            release_bind_queue,
        );
    }
}

impl Deref for Vm {
    type Target = VmExec;

    fn deref(&self) -> &Self::Target {
        &self.exec
    }
}

/// One mapping of a VM, as reported by `VmExec::try_classify_va`.
pub(crate) struct MappedRange {
    pub(crate) va: u64,
    pub(crate) size: u64,
    /// Address the mapped buffer object starts at.
    pub(crate) bo_va_base: u64,
    pub(crate) bo_size: u64,
}

impl MappedRange {
    fn from_va(gpuva: &GpuVa<GpuVmData>) -> Self {
        Self {
            va: gpuva.addr(),
            size: gpuva.length(),
            bo_va_base: gpuva.addr().saturating_sub(gpuva.gem_offset()),
            bo_size: gpuva.obj().size() as u64,
        }
    }
}

/// Offset of `va` within the buffer object of the mapping `gpuva`.
fn bo_offset_for_va(gpuva: &GpuVa<GpuVmData>, va: u64) -> u64 {
    if gpuva.data_ref().sparse {
        va & (SPARSE_WINDOW_SIZE - 1)
    } else {
        gpuva.gem_offset() + (va - gpuva.addr())
    }
}

/// Where an address sits in a VM's mapping tree, as reported by
/// `VmExec::try_classify_va`.
pub(crate) enum VaClass {
    /// A mapping covers the address, `bo_offset` bytes into its buffer
    /// object.
    Mapped { map: MappedRange, bo_offset: u64 },
    /// No mapping covers the address.
    Unmapped {
        below: Option<MappedRange>,
        above: Option<MappedRange>,
    },
}

impl VmExec {
    /// Returns the parent device of this VM.
    pub(crate) fn dev(&self) -> &Device {
        self.pdev.as_ref()
    }

    /// Pool handle assigned at insert time. Returns `0` if this is the
    /// firmware VM, or if a user VM has not yet been inserted into the
    /// [`Pool`].
    pub(crate) fn handle(&self) -> u64 {
        self.handle.load(Relaxed)
    }

    /// Activate the VM in a hardware address space slot.
    pub(crate) fn activate(&self) -> Result {
        if !self.fw {
            self.reclaim.activate();
        }

        let vm_id = self.handle();
        self.mmu
            .activate_vm(self.as_data.as_arc_borrow(), || self.must_disable_as())
            .inspect_err(|e| {
                dev_err!(self.dev(), "Failed to activate VM: {:?}", e);
            })?;
        if trace::as_slot_assign_enabled() {
            if let Some(as_slot) = self.as_slot() {
                trace::as_slot_assign(vm_id, u32::from(as_slot), true);
            }
        }
        Ok(())
    }

    /// Returns the AS slot index this VM is currently bound to.
    ///
    /// Returns `None` while the VM has no resident AS slot. See
    /// `Mmu::vm_as_slot` for the
    /// stability rules around the returned value.
    pub(crate) fn as_slot(&self) -> Option<u8> {
        self.mmu.vm_as_slot(&self.as_data)
    }

    /// Returns the buffer object mapped at `va` and its offset within
    /// that buffer object, or `None` if no mapping covers `va`.
    ///
    /// The lookup is a snapshot taken under `gpuvm_unique`. The
    /// returned `ARef<Bo>` keeps the BO alive, but a subsequent
    /// unmap+remap at `va` will not invalidate it. Callers that need
    /// the mapping to remain stable past the call must hold a lock
    /// that serializes against `unmap_range`.
    pub(crate) fn get_bo_for_va(&self, va: u64) -> Option<(ARef<Bo>, u64)> {
        let guard = self.gpuvm_unique.lock();
        let gpuva = guard.as_ref()?.find_first(va, 1)?;
        let bo = gpuva.obj();
        let bo_offset = bo_offset_for_va(gpuva, va);
        Some((ARef::from(bo), bo_offset))
    }

    /// Returns whether any mapping overlaps `[va, va + size)`.
    ///
    /// The lookup is a snapshot taken under `gpuvm_unique`.
    pub(crate) fn overlaps_mapping(&self, va: u64, size: u64) -> bool {
        let guard = self.gpuvm_unique.lock();
        guard
            .as_ref()
            .is_some_and(|gpuvm| gpuvm.find_first(va, size).is_some())
    }

    pub(crate) fn is_unusable(&self) -> bool {
        self.unusable.load(Relaxed)
    }

    /// Marks the VM unusable, returning whether it was usable before.
    ///
    /// Unlike `declare_unusable`, does not disable the address space.
    pub(crate) fn mark_unusable(&self) -> bool {
        !self.unusable.xchg(true, Relaxed)
    }

    /// Marks the VM unusable after a failed update and disables its address
    /// space.
    fn declare_unusable(&self) {
        if self.mark_unusable() {
            let op = self.as_data.lock_ops();
            let hw = self.mmu.begin_hw_access();
            self.disable_as(&op, &hw);
        }
    }

    /// Returns whether the address space must be kept disabled.
    ///
    /// Disabling the firmware VM stalls the MCU until a reset, which programs
    /// the same page table again.
    fn must_disable_as(&self) -> bool {
        !self.fw && self.is_unusable()
    }

    /// Disables the address space of this unusable VM.
    fn disable_as(&self, op: &VmOpGuard<'_>, hw: &HwReadGuard<'_>) {
        if !self.must_disable_as() {
            return;
        }

        if let Err(e) = self.mmu.disable_vm(op, hw) {
            dev_err!(self.dev(), "Failed to disable unusable VM: {:?}\n", e);
        }
    }

    /// Flag the VM idle, keeping its address space slot resident.
    ///
    /// The slot is reclaimed lazily under pressure. Use `deactivate`
    /// instead when the address space must be torn down.
    pub(crate) fn idle(&self) -> Result {
        self.mmu.idle_vm(&self.as_data).inspect_err(|e| {
            dev_err!(self.dev(), "Failed to idle VM: {:?}", e);
        })
    }

    /// Classifies `va` against this VM's mapping tree.
    ///
    /// Returns `Err(())` when `gpuvm_unique` is held by another thread, like
    /// `try_with_bo_for_va`, or when the VM is tearing down.
    pub(crate) fn try_classify_va(&self, va: u64) -> Result<VaClass, ()> {
        let guard = self.gpuvm_unique.try_lock().ok_or(())?;
        let gpuvm = guard.as_ref().ok_or(())?;

        if let Some(gpuva) = gpuvm.find_first(va, 1) {
            return Ok(VaClass::Mapped {
                map: MappedRange::from_va(gpuva),
                bo_offset: bo_offset_for_va(gpuva, va),
            });
        }

        let range = gpuvm.va_range();
        let above = (va < range.end)
            .then(|| gpuvm.find_first(va, range.end - va))
            .flatten()
            .map(MappedRange::from_va);

        // A scan of `[start, va)` finds a mapping for every `start` up to
        // the last byte the nearest mapping below covers, and for none
        // after it, so bisecting on that boundary lands on the mapping.
        // The scan is monotone only because this VM reserves no range
        // and creates no sparse mappings, which `find_first` would both
        // report as a miss.
        let mut below = None;
        if va > range.start && gpuvm.find_first(range.start, va - range.start).is_some() {
            let mut lo = range.start;
            let mut hi = va;
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if gpuvm.find_first(mid, va - mid).is_some() {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            below = gpuvm.find_first(lo, va - lo).map(MappedRange::from_va);
        }

        Ok(VaClass::Unmapped { below, above })
    }

    /// Non-blocking variant of [`get_bo_for_va`].
    ///
    /// Returns `Err(())` when `gpuvm_unique` is currently held by
    /// another thread, `Ok(None)` when no mapping covers `va`, and
    /// `Ok(Some(f(bo, offset)))` on a hit.
    ///
    /// `get_bo_for_va` is unsafe to call from a dma-fence signalling section,
    /// because `gpuvm_unique` composes with `GFP_KERNEL` allocation on the
    /// `vm_bind_ioctl` paths, which creates a `dma_fence_map ->
    /// fs_reclaim` edge. Tracing helpers that fire from such sections
    /// (e.g. the CS_FAULT / CS_FATAL paths under
    /// `Scheduler::process_fw_events`) must use this variant and treat
    /// `Err(())` as a transient best-effort miss.
    ///
    /// `f` runs with `gpuvm_unique` held. It borrows the BO instead of
    /// taking a reference, because dropping the last reference to an
    /// imported BO takes a blocking reservation lock.
    ///
    /// [`get_bo_for_va`]: Self::get_bo_for_va
    pub(crate) fn try_with_bo_for_va<R>(
        &self,
        va: u64,
        f: impl FnOnce(&Bo, u64) -> R,
    ) -> Result<Option<R>, ()> {
        let guard = self.gpuvm_unique.try_lock().ok_or(())?;
        let Some(gpuva) = guard.as_ref().and_then(|g| g.find_first(va, 1)) else {
            return Ok(None);
        };
        let bo = gpuva.obj();
        let bo_offset = bo_offset_for_va(gpuva, va);
        Ok(Some(f(bo, bo_offset)))
    }

    /// Counts unsignalled fences currently attached to the VM's reservation
    /// object at `BOOKKEEP` usage class. It takes no `dma_resv` lock, using the RCU-based
    /// `dma_resv_iter_*_unlocked` cursor, so it is safe to call from a
    /// dma-fence signalling section (no
    /// `dma_resv_lock`, no `GFP_KERNEL` allocation). The unlocked
    /// iterator can restart if the resv is mutated concurrently;
    /// per `dma_resv_iter_is_restarted` the accumulator is reset on
    /// each restart.
    pub(crate) fn count_inflight_bookkeep_fences(&self) -> u32 {
        // SAFETY: `self.gpuvm` is a valid `GpuVm` for the lifetime of
        // `self`; `(*r_obj).resv` is initialised for the lifetime of
        // the GEM object embedded in the gpuvm and is the documented
        // way to reach the gpuvm's reservation object.
        let resv = unsafe { (*(*self.gpuvm.as_raw()).r_obj).resv };
        if resv.is_null() {
            return 0;
        }

        let mut cursor = kernel::bindings::dma_resv_iter {
            obj: resv,
            usage: kernel::bindings::dma_resv_usage_DMA_RESV_USAGE_BOOKKEEP,
            fence: core::ptr::null_mut(),
            fence_usage: kernel::bindings::dma_resv_usage_DMA_RESV_USAGE_BOOKKEEP,
            index: 0,
            fences: core::ptr::null_mut(),
            num_fences: 0,
            is_restarted: false,
        };

        let mut count: u32 = 0;
        // SAFETY: `cursor` is a stack-local, freshly initialised
        // `dma_resv_iter`; `dma_resv_iter_first_unlocked` reads the
        // resv pointer it was seeded with under RCU and returns
        // either a refcounted fence pointer or NULL.
        let mut fence = unsafe { kernel::bindings::dma_resv_iter_first_unlocked(&mut cursor) };
        while !fence.is_null() {
            if cursor.is_restarted {
                count = 0;
            }
            // SAFETY: `fence` was returned by the iterator, which holds a
            // reference to it until the next iter call, and `fence_ref` is
            // not used past that call. `Fence` is a transparent wrapper of
            // a `struct dma_fence`.
            let fence_ref = unsafe { Fence::from_raw(fence) };
            if matches!(fence_ref.status(), FenceStatus::Unsignaled) {
                count = count.saturating_add(1);
            }
            // SAFETY: same justification as the `_first_` call; the
            // iterator drops its reference to the previously returned
            // fence as part of fetching the next one.
            fence = unsafe { kernel::bindings::dma_resv_iter_next_unlocked(&mut cursor) };
        }

        // SAFETY: `cursor.fence` is either NULL (no remaining
        // reference) or a refcounted fence pointer the iterator
        // handed us; `dma_fence_put` accepts both.
        unsafe { kernel::bindings::dma_fence_put(cursor.fence) };

        count
    }

    /// Deactivate the VM by evicting it from its address space slot.
    pub(crate) fn deactivate(&self) -> Result {
        let pre_slot = if trace::as_slot_assign_enabled() {
            self.as_slot()
        } else {
            None
        };
        self.mmu.deactivate_vm(&self.as_data).inspect_err(|e| {
            dev_err!(self.dev(), "Failed to deactivate VM: {:?}", e);
        })?;
        if let Some(as_slot) = pre_slot {
            trace::as_slot_assign(self.handle(), u32::from(as_slot), false);
        }
        Ok(())
    }

    /// Executes a virtual memory operation.
    ///
    /// This handles both map and unmap operations by coordinating between the
    /// GPUVM framework and the hardware page table.
    fn exec_op(
        &self,
        gpuvm_unique: &mut UniqueRefGpuVm<GpuVmData>,
        req: &VmOpRequest<'_>,
        resources: &mut VmOpResources,
    ) -> Result {
        let op_type = match &req.op_type {
            VmOpType::Map(args) => PtOpType::Map(PtMapArgs {
                prot: args.flags.to_prot(),
                sparse: args.flags.contains(VmFlag::Sparse),
                dev: args.dev,
            }),
            VmOpType::Unmap => PtOpType::Unmap,
        };
        let mut pt_upd = PtUpdateContext::new(self, req.region.clone(), op_type, resources)?;

        let result = match &req.op_type {
            VmOpType::Map(args) => {
                let gem_offset = if args.flags.contains(VmFlag::Sparse) {
                    pt_upd.region.start & (SPARSE_WINDOW_SIZE - 1)
                } else {
                    args.bo_offset
                };

                gpuvm_unique.sm_map(OpMapRequest {
                    addr: pt_upd.region.start,
                    range: pt_upd.region.end - pt_upd.region.start,
                    gem_offset,
                    vm_bo: &args.vm_bo,
                    context: &mut pt_upd,
                })
            }
            VmOpType::Unmap => gpuvm_unique.sm_unmap(
                pt_upd.region.start,
                pt_upd.region.end - pt_upd.region.start,
                &mut pt_upd,
            ),
        };

        if result.is_err() && pt_upd.mutated && !self.fw {
            self.mark_unusable();
            self.disable_as(&pt_upd.op_lock, &pt_upd.hw);
        }

        result
        // PtUpdateContext drops here flushing the page table
    }

    /// Maps a GEM buffer object range into the VM at the specified virtual address.
    ///
    /// This creates a mapping from GPU virtual address `va` to the physical pages
    /// backing the GEM object, starting at `bo_offset` bytes into the object and
    /// spanning `map_size` bytes. The mapping respects the access permissions and
    /// caching behavior specified in `flags`.
    fn map_bo_range_inner(
        &self,
        dev: &Device<Bound>,
        bo_offset: u64,
        map_size: u64,
        va: u64,
        flags: VmMapFlags,
        resources: &mut VmOpResources,
    ) -> Result {
        let r = (|| -> Result {
            let vm_bo = resources.vm_bo.take().ok_or(EINVAL)?;

            if map_size == 0
                || va % SZ_4K as u64 != 0
                || bo_offset % SZ_4K as u64 != 0
                || map_size % SZ_4K as u64 != 0
            {
                return Err(EINVAL);
            }

            let bo_size = u64::try_from(vm_bo.obj().size()).map_err(|_| EOVERFLOW)?;
            let bo_end = bo_offset.checked_add(map_size).ok_or(EINVAL)?;

            // A sparse map repeats the VM's sparse object over the range, so the
            // object size does not bound the mapping.
            if !flags.contains(VmFlag::Sparse) && bo_end > bo_size {
                dev_err!(
                    self.dev(),
                    "BO mapping range {:#x}..{:#x} exceeds BO size {:#x}",
                    bo_offset,
                    bo_end,
                    bo_size
                );
                return Err(EINVAL);
            }

            let va_end: u64 = va.checked_add(map_size).ok_or(EINVAL)?;

            let req = VmOpRequest {
                op_type: VmOpType::Map(VmMapArgs {
                    vm_bo,
                    flags,
                    bo_offset,
                    dev,
                }),
                region: va..va_end,
            };
            let mut gpuvm_unique = self.gpuvm_unique.lock();

            // kill() marks the VM unusable before its unmap takes gpuvm_unique,
            // so a map that passes this check is removed by that unmap.
            if self.is_unusable() {
                return Err(EINVAL);
            }

            self.exec_op((*gpuvm_unique).as_mut().ok_or(EINVAL)?, &req, resources)
        })();

        let errno = match &r {
            Ok(()) => 0,
            Err(e) => e.to_errno(),
        };
        trace::vm_map_bo(self.handle(), va, map_size, u32::from(flags), errno);
        r
    }

    pub(crate) fn flush_deferred_cleanup(&self) {
        self.gpuvm.deferred_cleanup();
    }

    /// Fails with `EBUSY` while an update of this VM can still be flushing. A mapping added after
    /// an eviction and then unmapped leaves a fully evicted `GpuVmBo` while its flush runs.
    pub(crate) fn check_no_update(&self) -> Result {
        self.gpuvm_unique.try_lock().map(drop).ok_or(EBUSY)
    }

    /// Returns whether the VM has no jobs in flight, waiting up to `timeout`
    /// for them to finish.
    ///
    /// Returns `false` unless `resv` holds the reservation lock of the VM.
    pub(crate) fn wait_idle(&self, resv: &ResvGuard<'_, Bo>, timeout: Jiffies) -> bool {
        if !self.reclaim.shares_resv(resv.obj()) {
            return false;
        }

        // SAFETY: `resv.obj()` is a valid GEM object, so its reservation object is valid.
        let ret = unsafe {
            bindings::dma_resv_wait_timeout(
                (*resv.obj().as_raw()).resv,
                DmaResvUsage::Bookkeep as bindings::dma_resv_usage,
                false,
                timeout,
            )
        };

        ret > 0
    }

    /// Removes the page table entries of the mappings of `vm_bo`, and marks
    /// `vm_bo` and its mappings evicted.
    ///
    /// `resv` and `gpuva` hold the reservation lock and the gpuva lock of the
    /// BO, and the caller holds the reservation lock of this VM. Fails with
    /// `EBUSY` instead of waiting for a VM lock or a GPU reset.
    pub(crate) fn evict_mappings(
        &self,
        vm_bo: &GpuVmBo<GpuVmData>,
        resv: &ResvGuard<'_, Bo>,
        gpuva: &GemGpuvaGuard<'_, GpuVmData>,
    ) -> Result {
        let _reg = vm_bo.obj().dev().registration_guard().ok_or(ENODEV)?;
        let mut unique = self.gpuvm_unique.try_lock().ok_or(EBUSY)?;
        let gpuvm = (*unique).as_mut().ok_or(EINVAL)?;

        let region = vm_bo
            .vas(gpuva)?
            .filter(|va| !va.data_ref().is_evicted())
            .map(|va| va.range())
            .reduce(|a, b| a.start.min(b.start)..a.end.max(b.end));

        let mut resources = VmOpResources::with_pt_reserve(pt_alloc::PtReserve::default());
        let context = match region {
            Some(region) => Some(PtUpdateContext::try_new(
                self,
                region,
                PtOpType::Unmap,
                &mut resources,
            )?),
            None => None,
        };

        if !vm_bo.is_evicted(resv)? {
            vm_bo.evict(resv, true)?;
        }

        let Some(context) = context else {
            return Ok(());
        };

        for va in vm_bo.vas(gpuva)? {
            let data = va.data_ref();
            if !data.is_evicted() {
                gpuvm.data().unmap(&context, va.range())?;
                data.set_evicted(true);
            }
        }

        Ok(())
    }

    /// Makes the BO of `vm_bo` resident, and maps the evicted mappings of
    /// `vm_bo` again.
    fn restore_vm_bo(
        &self,
        dev: &Device<Bound>,
        vm_bo: &GpuVmBo<GpuVmData>,
        resv: &mut ResvGuard<'_, Bo>,
    ) -> Result {
        let bo_size = u64::from_safe_cast(vm_bo.obj().size());
        let segments = dma_segments_in_range(resv.sg_table(dev)?, 0..bo_size, GFP_KERNEL)?;

        while let Some(va) = self.first_evicted_va(vm_bo)? {
            let size = va.range.end - va.range.start;
            let pt_reserve = pt_alloc::PtReserve::for_map(
                &self.as_data.pt_allocator,
                va.range.start,
                size,
                GFP_KERNEL_ACCOUNT,
            )?;

            self.map_evicted_va(dev, vm_bo, &va, &segments, pt_reserve)?;
        }

        Ok(())
    }

    /// Returns the first evicted mapping of `vm_bo`.
    fn first_evicted_va(&self, vm_bo: &GpuVmBo<GpuVmData>) -> Result<Option<EvictedVa>> {
        let _unique = self.gpuvm_unique.lock();
        let gpuva = GemGpuvaGuard::lock(vm_bo.obj());

        let va = vm_bo
            .vas(&gpuva)?
            .find(|va| va.data_ref().is_evicted())
            .map(|va| EvictedVa {
                range: va.range(),
                gem_offset: va.gem_offset(),
                prot: va.data_ref().prot,
                sparse: va.data_ref().sparse,
            });

        Ok(va)
    }

    /// Maps the evicted mapping `va` of `vm_bo` from `segments`.
    ///
    /// Does nothing if the mapping was unmapped or replaced since it was found.
    fn map_evicted_va(
        &self,
        dev: &Device<Bound>,
        vm_bo: &GpuVmBo<GpuVmData>,
        va: &EvictedVa,
        segments: &[(u64, u64)],
        pt_reserve: pt_alloc::PtReserve,
    ) -> Result {
        let mut resources = VmOpResources::with_pt_reserve(pt_reserve);
        let mut unique = self.gpuvm_unique.lock();
        let gpuvm = (*unique).as_mut().ok_or(EINVAL)?;
        let size = va.range.end - va.range.start;

        let Some(found) = gpuvm.find_first(va.range.start, size) else {
            return Ok(());
        };

        if found.vm_bo() != vm_bo
            || found.range() != va.range
            || found.gem_offset() != va.gem_offset
            || !found.data_ref().is_evicted()
        {
            return Ok(());
        }

        let op_type = PtOpType::Map(PtMapArgs {
            prot: va.prot,
            sparse: va.sparse,
            dev,
        });
        let context = PtUpdateContext::new(self, va.range.clone(), op_type, &mut resources)?;

        match pt_map_va(
            dev,
            context.pt(),
            context.vm_id,
            va.range.clone(),
            va.gem_offset,
            va.prot,
            va.sparse,
            segments,
        ) {
            Ok(()) => {
                found.data_ref().set_evicted(false);
                Ok(())
            }
            Err(e) => {
                gpuvm.data().mark_failed(&context, &va.range);
                Err(e)
            }
        }
    }

    /// Returns the `GpuVmBo` of `bo` in this VM, creating it if needed.
    fn obtain(&self, bo: &Bo) -> Result<ARef<GpuVmBo<GpuVmData>>> {
        let data = VmBoData {
            bo: bo.into(),
            vm: self.reclaim.clone(),
        };

        Ok(self.gpuvm.obtain(bo, data)?)
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn map_bo_range(
        &self,
        dev: &Device<Bound>,
        bo: &Bo,
        bo_offset: u64,
        map_size: u64,
        va: u64,
        flags: VmMapFlags,
        pt_gfp: Flags,
    ) -> Result {
        // Flush inline here. The bind queue's run_job() defers this to the
        // cleanup workqueue instead.
        let _flush = ScopeGuard::new(|| self.flush_deferred_cleanup());
        let (pin, map_sgt) = prefetch_map_sgt(bo, dev, bo_offset, map_size, flags, pt_gfp)?;
        let pt_reserve =
            pt_alloc::PtReserve::for_map(&self.as_data.pt_allocator, va, map_size, pt_gfp)?;
        let mut resources = VmOpResources {
            preallocated_gpuvas: [
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
            ],
            vm_bo: Some(self.obtain(bo)?),
            map_sgt: Some(map_sgt),
            _map_pin: Some(MapPin::Inline { _pin: pin }),
            pt_reserve,
        };

        self.map_bo_range_inner(dev, bo_offset, map_size, va, flags, &mut resources)
    }

    /// Unmaps a virtual address range from the VM.
    ///
    /// This removes any existing mappings in the specified range, freeing the
    /// virtual address space for reuse.
    fn unmap_range_inner(&self, va: u64, size: u64, resources: &mut VmOpResources) -> Result {
        let r = (|| -> Result {
            if size == 0 || va % SZ_4K as u64 != 0 || size % SZ_4K as u64 != 0 {
                return Err(EINVAL);
            }

            let end = va.checked_add(size).ok_or(EINVAL)?;

            if va < self.va_range.start || end > self.va_range.end {
                dev_err!(
                    self.dev(),
                    "Unmap range {:#x}..{:#x} exceeds VM range {:#x}..{:#x}",
                    va,
                    end,
                    self.va_range.start,
                    self.va_range.end
                );
                return Err(EINVAL);
            }

            let req = VmOpRequest {
                op_type: VmOpType::Unmap,
                region: va..end,
            };

            let mut gpuvm_unique = self.gpuvm_unique.lock();
            self.exec_op((*gpuvm_unique).as_mut().ok_or(EINVAL)?, &req, resources)
        })();

        let errno = match &r {
            Ok(()) => 0,
            Err(e) => e.to_errno(),
        };
        trace::vm_unmap_bo(self.handle(), va, size, errno);
        r
    }

    /// Unmaps the whole VA range of the VM.
    pub(crate) fn unmap_all(&self) -> Result {
        self.unmap_range(
            self.va_range.start,
            self.va_range.end - self.va_range.start,
            GFP_KERNEL,
        )
    }

    pub(crate) fn unmap_range(&self, va: u64, size: u64, pt_gfp: Flags) -> Result {
        let end = va.checked_add(size).ok_or(EINVAL)?;
        let full_vm = va == self.va_range.start && end == self.va_range.end;

        let pt_reserve =
            pt_alloc::PtReserve::for_unmap(&self.as_data.pt_allocator, va, size, pt_gfp)?;
        let mut resources = VmOpResources {
            preallocated_gpuvas: if full_vm {
                // Unmapping the entire VM cannot split an existing mapping,
                // so no GPUVA objects are needed for remap operations.
                [None, None, None]
            } else {
                [
                    Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                    Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                    Some(GpuVaAlloc::<GpuVmData>::new(GFP_KERNEL)?),
                ]
            },
            vm_bo: None,
            map_sgt: None,
            _map_pin: None,
            pt_reserve,
        };
        let result = self.unmap_range_inner(va, size, &mut resources);

        // Flush inline here. The asynchronous VM_BIND path defers this to
        // the cleanup workqueue instead.
        self.flush_deferred_cleanup();
        result
    }

    /// Unmaps `va..va + size`. The unmap must not split a mapping.
    ///
    /// Only a split needs GPUVA objects or page tables, so this does not
    /// allocate. A split fails with `EINVAL`.
    pub(crate) fn unmap_exact(&self, va: u64, size: u64) -> Result {
        let mut resources = VmOpResources {
            preallocated_gpuvas: [None, None, None],
            vm_bo: None,
            map_sgt: None,
            _map_pin: None,
            pt_reserve: pt_alloc::PtReserve::default(),
        };
        let result = self.unmap_range_inner(va, size, &mut resources);

        self.flush_deferred_cleanup();
        result
    }
}

impl DriverGpuVm for GpuVmData {
    type Driver = TyrDrmDriver;
    type Object = Bo;
    type VmBoData = VmBoData;
    type VaData = GpuVaData;
    type SmContext<'ctx>
        = PtUpdateContext<'ctx>
    where
        Self: 'ctx;

    /// Create a new mapping.
    fn sm_step_map<'op>(
        &mut self,
        op: OpMap<'op, Self>,
        context: &mut Self::SmContext<'_>,
    ) -> Result<OpMapped<'op, Self>, Error> {
        trace::gpuvm_node_op(
            context.vm_id,
            trace::GpuVmNodeOp::Map,
            op.addr(),
            op.length(),
        );

        let (prot, sparse, dev) = match &context.op_type {
            PtOpType::Map(args) => (args.prot, args.sparse, args.dev),
            _ => {
                return Err(EINVAL);
            }
        };

        if !sparse {
            // Make sure that the end of the requested GEM range doesn't run past the
            // end of the GEM buffer itself.
            let gem_range_end = op.gem_offset().checked_add(op.length()).ok_or(EINVAL)?;

            if gem_range_end > u64::from_safe_cast(op.obj().size()) {
                dev_err!(
                    context.dev(),
                    "Requested GEM range ends at {} which is beyond the GEM buffer size {}",
                    gem_range_end,
                    op.obj().size()
                );
                return Err(EINVAL);
            }
        }

        let map_sgt = context.resources.map_sgt.as_ref().ok_or(EINVAL)?;
        let range = op.addr()..op.addr() + op.length();

        pt_map_va(
            dev,
            context.pt(),
            context.vm_id,
            range.clone(),
            0,
            prot,
            sparse,
            map_sgt,
        )
        .inspect_err(|_| self.mark_failed(context, &range))?;

        let gpuva = context.preallocated_gpuva()?;
        let op = op.insert(gpuva, GpuVaData::new(prot, sparse, false));

        Ok(op)
    }

    /// Indicates that an existing mapping should be removed.
    fn sm_step_unmap<'op>(
        &mut self,
        op: OpUnmap<'op, Self>,
        context: &mut Self::SmContext<'_>,
    ) -> Result<OpUnmapped<'op, Self>, Error> {
        let start_iova = op.va().addr();
        let length = op.va().length();
        trace::gpuvm_node_op(context.vm_id, trace::GpuVmNodeOp::Unmap, start_iova, length);

        if op.va().data_ref().is_evicted() {
            return Ok(context.remove_va(op));
        }

        let region = start_iova..(start_iova + length);
        let result = self.unmap(context, region.clone()).inspect_err(|e| {
            dev_err!(
                context.dev(),
                "Failed to unmap region {:#x}..{:#x}: {:?}",
                region.start,
                region.end,
                e
            );
        });

        // Keep the VA so its BO outlives any PTE left in an enabled address space.
        if !context.vm.must_disable_as() {
            result?;
        }

        Ok(context.remove_va(op))
    }

    /// Split up an existing mapping.
    fn sm_step_remap<'op>(
        &mut self,
        mut op: OpRemap<'op, Self>,
        context: &mut Self::SmContext<'_>,
    ) -> Result<OpRemapped<'op, Self>, Error> {
        let unmap_start = if let Some(prev) = op.prev() {
            prev.addr() + prev.length()
        } else {
            op.va_to_unmap().addr()
        };

        let unmap_end = if let Some(next) = op.next() {
            next.addr()
        } else {
            op.va_to_unmap().addr() + op.va_to_unmap().length()
        };

        trace::gpuvm_node_op(
            context.vm_id,
            trace::GpuVmNodeOp::Remap,
            unmap_start,
            unmap_end - unmap_start,
        );

        let data = op.va_to_unmap().data_ref();
        let (prot, sparse, evicted) = (data.prot, data.sparse, data.is_evicted());

        let block = Alignment::new::<{ pt_alloc::PT_MIN_BLOCK_SIZE }>();
        let aligned_start = unmap_start.align_down(block);
        let aligned_end = unmap_end.align_up(block).ok_or(EINVAL)?;

        // An end may only be expanded if the fragment the expansion sweeps and
        // rebuilds is fully mapped and physically contiguous, because the
        // rebuild maps it linearly from a single recovered address. A genuine
        // 2MB block is always contiguous, so this never misses one and the
        // partial-block unmap can never reach arm-lpae. A fragmented region is
        // never expanded, so its sub-range unmap stays correct.
        let head_paddr = match op.prev() {
            Some(prev)
                if !evicted && aligned_start < unmap_start && prev.addr() <= aligned_start =>
            {
                contiguous_phys(context.pt(), aligned_start..unmap_start)
            }
            _ => None,
        };
        let tail_paddr = match op.next() {
            Some(next)
                if !evicted
                    && aligned_end > unmap_end
                    && next.addr() + next.length() >= aligned_end =>
            {
                contiguous_phys(context.pt(), unmap_end..aligned_end)
            }
            _ => None,
        };

        let region_start = if head_paddr.is_some() {
            aligned_start
        } else {
            unmap_start
        };
        let region_end = if tail_paddr.is_some() {
            aligned_end
        } else {
            unmap_end
        };

        let prev_va = context.preallocated_gpuva()?;
        let next_va = context.preallocated_gpuva()?;

        if !evicted && region_end > region_start {
            let region = region_start..region_end;
            context.extend_lock(region.clone())?;
            self.unmap(context, region.clone()).inspect_err(|e| {
                dev_err!(
                    context.dev(),
                    "Failed to unmap remap region {:#x}..{:#x}: {:?}",
                    region.start,
                    region.end,
                    e
                );
            })?;
        }

        if let Some(head_paddr) = head_paddr {
            pt_map_fragment(
                context.dev(),
                context.pt(),
                context.vm_id,
                aligned_start,
                head_paddr,
                unmap_start - aligned_start,
                prot,
            )
            .inspect_err(|_| self.mark_failed(context, &(region_start..region_end)))?;
        }
        if let Some(tail_paddr) = tail_paddr {
            pt_map_fragment(
                context.dev(),
                context.pt(),
                context.vm_id,
                unmap_end,
                tail_paddr,
                aligned_end - unmap_end,
                prot,
            )
            .inspect_err(|_| self.mark_failed(context, &(region_start..region_end)))?;
        }

        if sparse {
            if let Some(addr) = op.next().map(|next| next.addr()) {
                op.set_next_gem_offset(addr & (SPARSE_WINDOW_SIZE - 1));
            }
        }

        context.mutated = true;
        let (op_remapped, remap_ret) = op.remap(
            [prev_va, next_va],
            GpuVaData::new(prot, sparse, evicted),
            GpuVaData::new(prot, sparse, evicted),
        );

        if let Some(unused_va) = remap_ret.unused_va {
            context.return_preallocated_gpuva(unused_va);
        }

        Ok(op_remapped)
    }
}

// SAFETY: Tyr BOs are only mapped by Tyr VMs, which are all `GpuVm<GpuVmData>`.
unsafe impl ExclusiveObjects for GpuVmData {}

/// Returns the base physical address of `range` if every 4KB page in it is
/// mapped and the whole range is physically contiguous, otherwise `None`.
///
/// `range` is a sub-block fragment, so its length is below 2MB and the walk
/// visits at most 511 pages. The walk is read-only, lock-free and does not
/// allocate, so it is safe on the dma-fence signalling path. A revoked page
/// table also reports `None`, leaving the unmap unexpanded.
fn contiguous_phys(page_table: &pt_alloc::DevresPageTable, range: Range<u64>) -> Option<PhysAddr> {
    let start_usize = usize::try_from(range.start).ok()?;
    let pt = page_table.try_access()?;

    // SAFETY: The page table is exclusively accessed through the
    // &mut UniqueRefGpuVm held under the gpuvm_unique mutex for the duration of
    // the VM update, so no other io-pgtable operation runs concurrently.
    let base = unsafe { pt.iova_to_phys(start_usize) }?;

    let mut iova = range.start + SZ_4K as u64;
    while iova < range.end {
        let offset = (iova - range.start) as PhysAddr;
        let iova_usize = usize::try_from(iova).ok()?;
        // SAFETY: The page table is accessed exclusively through the
        // &mut UniqueRefGpuVm held under the gpuvm_unique mutex, so no
        // concurrent io-pgtable operation runs.
        let paddr = unsafe { pt.iova_to_phys(iova_usize) }?;
        if paddr != base + offset {
            return None;
        }
        iova += SZ_4K as u64;
    }

    Some(base)
}

/// This function selects the largest supported block size (currently 4KB or 2MB)
/// that can be used for a mapping at the given address and size, respecting alignment constraints.
///
/// We can map multiple pages at once but we can't exceed the size of the
/// table entry itself. So, if mapping 4KB pages, figure out how many pages
/// can be mapped before we hit the 2MB boundary. Or, if mapping 2MB pages,
/// figure out how many pages can be mapped before hitting the 1GB boundary
/// Returns the page size (4KB or 2MB) and the number of pages that can be mapped at that size.
fn get_pgsize(addr: u64, size: u64) -> (u64, u64) {
    // Get the distance to the next boundary of 2MB block
    let blk_offset_2m = addr.wrapping_neg() % (SZ_2M as u64);

    // Use 4K blocks if the address is not 2MB aligned, or we have less than 2MB to map
    if blk_offset_2m != 0 || size < SZ_2M as u64 {
        let pgcount = if blk_offset_2m == 0 {
            size / SZ_4K as u64
        } else {
            u64::min(blk_offset_2m, size) / SZ_4K as u64
        };
        return (SZ_4K as u64, pgcount);
    }

    let blk_offset_1g = addr.wrapping_neg() % (SZ_1G as u64);
    let blk_offset = if blk_offset_1g == 0 {
        SZ_1G as u64
    } else {
        blk_offset_1g
    };
    let pgcount = u64::min(blk_offset, size) / SZ_2M as u64;

    (SZ_2M as u64, pgcount)
}

/// Pins the BO and collects its scatter-gather segments outside the VM_BIND
/// signalling section. The segments are trimmed to the `size` bytes at
/// `bo_offset`, or to the window that a sparse map repeats.
///
/// Reading the SG table takes `dma_resv_lock`, which must not be taken on
/// the path to `dma_fence_signal()`. An async bind consumes the segments
/// lock-free inside the signalling section.
fn prefetch_map_sgt(
    bo: &Bo,
    dev: &Device<Bound>,
    bo_offset: u64,
    size: u64,
    flags: VmMapFlags,
    gfp: Flags,
) -> Result<(BoPin, KVVec<(u64, u64)>)> {
    let range = if flags.contains(VmFlag::Sparse) {
        0..SPARSE_WINDOW_SIZE
    } else {
        bo_offset..bo_offset.saturating_add(size)
    };

    let mut resv = bo.lock_resv();
    let pin = resv.pin()?;
    let segments = resv
        .sg_table(dev)
        .inspect_err(|e| {
            dev_err!(dev, "Failed to get sg_table: {:?}", e);
        })
        .and_then(|sgt| dma_segments_in_range(sgt, range, gfp));

    // Dropping the pin takes `dma_resv_lock`, so unlock before an error
    // drops it.
    drop(resv);
    let segments = segments?;

    Ok((pin, segments))
}

/// Returns the segments of `sgt` that back `range` of its BO, trimmed to it.
fn dma_segments_in_range(
    sgt: &SGTable,
    range: Range<u64>,
    gfp: Flags,
) -> Result<KVVec<(u64, u64)>> {
    let segments_in_range = || {
        sgt.iter()
            .scan(0u64, |offset, sgt_entry| {
                let start = *offset;
                *offset = start.saturating_add(u64::from(sgt_entry.dma_len()));
                (start < range.end).then_some((sgt_entry, start..*offset))
            })
            .filter_map(|(sgt_entry, entry_range)| {
                let start = entry_range.start.max(range.start);
                let end = entry_range.end.min(range.end);
                if start >= end {
                    return None;
                }

                // Expressly convert to u64 to work with arm 32-bit builds.
                #[allow(clippy::useless_conversion)]
                let paddr = u64::from(sgt_entry.dma_address());

                Some((paddr.saturating_add(start - entry_range.start), end - start))
            })
    };

    let count = segments_in_range().fold(0, |n: usize, _| n.saturating_add(1));
    let mut segments = KVVec::with_capacity(count, gfp)?;
    for segment in segments_in_range() {
        segments.push(segment, gfp)?;
    }

    Ok(segments)
}

/// Maps `range` from `sgt`, starting `gem_offset` bytes into `sgt`.
///
/// A sparse mapping repeats `sgt` over `range` instead.
#[expect(clippy::too_many_arguments)]
fn pt_map_va(
    dev: &Device<Bound>,
    page_table: &pt_alloc::DevresPageTable,
    vm_id: u64,
    range: Range<u64>,
    gem_offset: u64,
    prot: u32,
    sparse: bool,
    sgt: &[(u64, u64)],
) -> Result {
    let size = range.end - range.start;

    if sparse {
        pt_map_sgt_cyclic(dev, page_table, vm_id, range.start, size, prot, sgt)
    } else {
        pt_map_sgt(
            dev,
            page_table,
            vm_id,
            range.start,
            gem_offset,
            size,
            prot,
            sgt,
        )
    }
}

/// Maps `size` bytes of `sgt` into the page table at `iova`, starting
/// `sgt_offset` bytes into `sgt`.
///
/// If a segment fails to map, the part of the range already mapped is torn
/// down before returning.
#[expect(clippy::too_many_arguments)]
fn pt_map_sgt(
    dev: &Device<Bound>,
    page_table: &pt_alloc::DevresPageTable,
    vm_id: u64,
    iova: u64,
    sgt_offset: u64,
    size: u64,
    prot: u32,
    sgt: &[(u64, u64)],
) -> Result {
    let start_iova = iova;
    let mut iova = iova;
    let mut bytes_left_to_map = size;
    let mut sgt_offset = sgt_offset;

    for &(mut paddr, mut sgt_entry_length) in sgt.iter() {
        if bytes_left_to_map == 0 {
            break;
        }

        if sgt_offset > 0 {
            let skip = u64::min(sgt_entry_length, sgt_offset);
            paddr += skip;
            sgt_entry_length -= skip;
            sgt_offset -= skip;
        }

        if sgt_entry_length == 0 {
            continue;
        }

        let len = u64::min(sgt_entry_length, bytes_left_to_map);

        let segment_mapped = match pt_map(dev, page_table, vm_id, iova, paddr, len, prot) {
            Ok(segment_mapped) => segment_mapped,
            Err(e) => {
                // clean up any successful mappings from previous SGT entries.
                let total_mapped = iova - start_iova;
                if total_mapped > 0 {
                    let _ = pt_unmap(dev, page_table, start_iova..(start_iova + total_mapped));
                }
                return Err(e);
            }
        };

        bytes_left_to_map -= segment_mapped;
        iova += segment_mapped;
    }

    if bytes_left_to_map != 0 {
        let total_mapped = iova - start_iova;

        if total_mapped > 0 {
            let _ = pt_unmap(dev, page_table, start_iova..iova);
        }

        dev_err!(
            dev,
            "SG table is too small for requested mapping: {} bytes remain",
            bytes_left_to_map
        );

        return Err(EINVAL);
    }

    Ok(())
}

/// Maps `size` bytes at `iova` by repeating `sgt` over the range.
///
/// An address in the range maps to the byte of `sgt` at that address modulo
/// `SPARSE_WINDOW_SIZE`, so the walk is cut at every window boundary and `sgt`
/// must span a full window. If a window fails to map, the part of the range
/// already mapped is torn down before returning.
fn pt_map_sgt_cyclic(
    dev: &Device<Bound>,
    page_table: &pt_alloc::DevresPageTable,
    vm_id: u64,
    iova: u64,
    size: u64,
    prot: u32,
    sgt: &[(u64, u64)],
) -> Result {
    let mut mapped = 0;

    while mapped < size {
        let addr = iova + mapped;
        let sgt_offset = addr & (SPARSE_WINDOW_SIZE - 1);
        let chunk = u64::min(size - mapped, SPARSE_WINDOW_SIZE - sgt_offset);

        if let Err(e) = pt_map_sgt(dev, page_table, vm_id, addr, sgt_offset, chunk, prot, sgt) {
            if mapped > 0 {
                let _ = pt_unmap(dev, page_table, iova..addr);
            }
            return Err(e);
        }

        mapped += chunk;
    }

    Ok(())
}

/// Maps a physical address range into the page table at the specified virtual address.
///
/// This function maps `len` bytes of physical memory starting at `paddr` to the
/// virtual address `iova`, using the protection flags specified in `prot`. It
/// automatically selects optimal page sizes to minimize page table overhead.
///
/// If the mapping fails partway through, all successfully mapped pages are
/// unmapped before returning an error.
///
/// Returns the number of bytes successfully mapped.
fn pt_map(
    dev: &Device<Bound>,
    page_table: &pt_alloc::DevresPageTable,
    vm_id: u64,
    iova: u64,
    paddr: u64,
    len: u64,
    prot: u32,
) -> Result<u64> {
    let pt = page_table.access(dev)?;

    let (mapped, result) = pt_map_pages(dev, pt, vm_id, iova, paddr, len, prot);
    if let Err(e) = result {
        if mapped > 0 {
            let _ = pt_unmap(dev, page_table, iova..(iova + mapped));
        }
        return Err(e);
    }

    Ok(mapped)
}

/// Maps the fragment a remap expansion swept away.
///
/// Same as `pt_map`, but the page table is resolved through the revocable
/// guard because the remap path has no `&Device<Bound>` to resolve it with.
///
/// A revoked page table is an error here. `pt_unmap` instead succeeds
/// because a freed table has nothing left to unmap.
fn pt_map_fragment(
    dev: &Device,
    page_table: &pt_alloc::DevresPageTable,
    vm_id: u64,
    iova: u64,
    paddr: PhysAddr,
    len: u64,
    prot: u32,
) -> Result {
    // Expressly convert to u64 to work with arm 32-bit builds.
    #[allow(clippy::useless_conversion)]
    let paddr = u64::from(paddr);

    let (mapped, result) = {
        let pt = page_table.try_access().ok_or(ENODEV)?;
        pt_map_pages(dev, &pt, vm_id, iova, paddr, len, prot)
    };

    if result.is_err() && mapped > 0 {
        let _ = pt_unmap(dev, page_table, iova..(iova + mapped));
    }

    result
}

/// Maps `len` bytes at `paddr` to `iova` in an already-resolved page table.
///
/// Returns how many bytes were mapped along with the outcome, so the caller
/// can decide whether to unmap a partial mapping.
fn pt_map_pages(
    dev: &Device,
    pt: &pt_alloc::PageTable<'_>,
    vm_id: u64,
    iova: u64,
    paddr: u64,
    len: u64,
    prot: u32,
) -> (u64, Result) {
    let mut segment_mapped = 0u64;
    while segment_mapped < len {
        let remaining = len - segment_mapped;
        let curr_iova = iova + segment_mapped;
        let curr_paddr = paddr + segment_mapped;

        let (pgsize, pgcount) = get_pgsize(curr_iova | curr_paddr, remaining);

        trace::mmu_map_segment(vm_id, curr_iova, curr_paddr, pgsize * pgcount);

        // On 32-bit systems, usize is only 32 bits, so check that
        // the iova can be converted without truncation.
        let curr_iova = match usize::try_from(curr_iova) {
            Ok(curr_iova) => curr_iova,
            Err(_) => {
                dev_err!(
                    dev,
                    "curr_iova {:#x} cannot be represented as usize (max {:#x})",
                    curr_iova,
                    usize::MAX
                );

                return (segment_mapped, Err(EOVERFLOW));
            }
        };

        // The page tables for this map come from the reserve. The flags only
        // reach the fallback path, which runs in the VM_BIND dma-fence
        // signalling section and so must not wait for reclaim.
        //
        // SAFETY:
        // No other io-pgtable operation can currently access this range because Tyr holds
        // the gpuvm_unique mutex for the entire sm_map() operation.
        // The addresses being mapped won't overlap any existing mappings in this
        // page table because drm_gpuvm_sm_map() checks each requested mapping and either unmaps
        // or remaps any overlap before creating the new mapping.
        let (mapped, result) = unsafe {
            pt.map_pages(
                curr_iova,
                curr_paddr as PhysAddr,
                pgsize as usize,
                pgcount as usize,
                prot,
                GFP_NOWAIT,
            )
        };

        if let Err(e) = result {
            // If map_pages fails, mapped will be zero because the ARM LPAE backend
            // only updates the mapped value after the entire request succeeds.
            dev_err!(dev, "pt.map_pages failed at iova {:#x}: {:?}", curr_iova, e);
            return (segment_mapped, Err(e));
        }

        if mapped == 0 {
            dev_err!(dev, "Failed to map any pages at iova {:#x}", curr_iova);
            return (segment_mapped, Err(ENOMEM));
        }

        segment_mapped += mapped as u64;
    }

    (segment_mapped, Ok(()))
}

/// Unmaps a virtual address range from the page table.
///
/// This function removes all page table entries in the specified range,
/// automatically handling different page sizes that may be present.
fn pt_unmap(dev: &Device, page_table: &pt_alloc::DevresPageTable, range: Range<u64>) -> Result {
    let mut iova = range.start;
    let mut bytes_left_to_unmap = range.end - range.start;

    while bytes_left_to_unmap > 0 {
        // It is fine to use just the iova to determine the page size
        // because if the actual mapping was represented with smaller page sizes,
        // (e.g. because the physical address was not 2MiB aligned)
        // the ARM LPAE backend will notice and handle the lower-level table correctly.
        let (pgsize, pgcount) = get_pgsize(iova, bytes_left_to_unmap);

        // On 32-bit systems, usize is only 32 bits, so check that
        // the iova can be converted without truncation.
        let iova_usize = usize::try_from(iova).map_err(|_| {
            dev_err!(
                dev,
                "IOVA {:#x} cannot be represented as usize (max {:#x})",
                iova,
                usize::MAX
            );
            EOVERFLOW
        })?;

        // The guard is taken per chunk so the RCU read-side section covers a single
        // `unmap_pages()` call. The page table is freed when the device is unbound, leaving
        // nothing to unmap. Rollback calls from `pt_map()` never observe that, since
        // `pt_map()` holds a `&Device<Bound>`. A fragment rollback can.
        let Some(pt) = page_table.try_access() else {
            return Ok(());
        };

        // SAFETY:
        // No other io-pgtable operation can currently access this range because Tyr holds
        // the gpuvm_unique mutex for the entire sm_unmap() operation.
        // Every range passed here is fully mapped, so this page table has one
        // or more consecutive mappings starting at `iova` with the total size
        // of `pgcount * pgsize`.
        let unmapped = unsafe { pt.unmap_pages(iova_usize, pgsize as usize, pgcount as usize) };

        if unmapped == 0 {
            dev_err!(dev, "Failed to unmap any bytes at iova {:#x}", iova_usize);
            return Err(EINVAL);
        }

        bytes_left_to_unmap = bytes_left_to_unmap
            .checked_sub(unmapped as u64)
            .ok_or(EINVAL)?;
        iova += unmapped as u64;
    }

    Ok(())
}

/// Unmaps the pages of `range` that are still mapped, skipping any holes.
fn pt_unmap_mapped(
    dev: &Device,
    page_table: &pt_alloc::DevresPageTable,
    range: Range<u64>,
) -> Result {
    let mut run_start = None;
    let mut iova = range.start;

    while iova < range.end {
        let iova_usize = usize::try_from(iova).map_err(|_| EOVERFLOW)?;
        let Some(pt) = page_table.try_access() else {
            return Ok(());
        };

        // SAFETY: The VM update holds the `gpuvm_unique` mutex, so no other
        // io-pgtable operation runs on this page table.
        let mapped = unsafe { pt.iova_to_phys(iova_usize) }.is_some();
        drop(pt);

        match (mapped, run_start) {
            (true, None) => run_start = Some(iova),
            (false, Some(start)) => {
                pt_unmap(dev, page_table, start..iova)?;
                run_start = None;
            }
            _ => {}
        }

        iova += SZ_4K as u64;
    }

    match run_start {
        Some(start) => pt_unmap(dev, page_table, start..range.end),
        None => Ok(()),
    }
}
