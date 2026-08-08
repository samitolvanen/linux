// SPDX-License-Identifier: GPL-2.0 or MIT

use core::ops::{
    Deref,
    Range, //
};
use core::sync::atomic::{
    AtomicU64,
    Ordering, //
};

use kernel::{
    alloc::KVec,
    c_str,
    dma_buf::dma_fence::{
        DmaFenceSignallingAnnotation,
        DmaFenceWorkqueue,
        DriverDmaFence,
        DriverDmaFenceOps,
        FenceWaitResult,
        PublicDmaFence,
        Published, //
    },
    drm::{
        gem::BaseObject,
        job_queue::{
            JobQueue, JobQueueLockClasses, JobRef, PipelineBuilder, PreparedJob, QueueOps,
            StageAdvance, StageContext, StageOps, SubmitResult,
        },
    },
    io::register::Array,
    io::Io,
    new_mutex,
    new_spinlock,
    pr_err_once,
    pr_warn_once,
    prelude::*,
    sizes::SZ_4K,
    sizes::SZ_64K,
    sync::{
        aref::ARef,
        atomic::{
            Atomic,
            Relaxed, //
        },
        barrier::dma_rmb,
        Arc,
        LockClassKey,
        Mutex,
        SpinLock, //
    },
    time::{
        msecs_to_jiffies,
        Delta,
        Instant,
        Jiffies,
        Monotonic, //
    },
    transmute::FromBytes,
    uapi, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmDeviceData,
        DEVICE_PROFILING_CYCLES,
        DEVICE_PROFILING_TIMESTAMP, //
    },
    fw::{
        global::CsActivateInputs,
        CsDbMask,
        CsWaitCondition,
        Firmware, //
    },
    gem,
    regs::doorbell_block,
    trace,
    vm::{Vm, VmFlag, VmMapFlags},
};

use super::{
    group::{
        Group,
        QueueIdx,
        State, //
    },
    job::JobProfilingData,
    SubmitTick, //
};

const UNASSIGNED_DOORBELL_ID: usize = usize::MAX;
const JOB_TIMEOUT_MS: u32 = 5000;

/// Smallest ringbuffer byte count one wrapped job stream consumes.
///
/// `sched::job::build_wrapped_stream` emits 11 8-byte instructions and
/// pads them up to a 64-byte boundary, so the minimum is
/// `next_multiple_of(88, 64) == 128`. Profiled wrappers are larger, so
/// this stays a lower bound. Used to size the pre-allocated pending-fence
/// vec and the per-queue profiling slot count to an upper bound on the
/// number of jobs a `ringbuf_size`-byte ring can hold. Sync-only jobs take
/// no ring space but still take a vec entry.
const WRAPPER_RINGBUF_BYTES: usize = 128;

/// The hardware considers a CSF ring buffer full one 64-byte cache
/// line short of its allocated size.
pub(super) const RINGBUF_RESERVED_BYTES: usize = 64;

/// Smallest ring buffer size a queue can be created with.
pub(super) const MIN_RINGBUF_SIZE: usize = SZ_4K;

// SAFETY: todo
static TYR_QUEUE_INBOX_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_STATE_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_WORK_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_CLEANUP_WORK_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_STAGE_WORK_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_STAGE_TIMER_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };
// SAFETY: todo
static TYR_QUEUE_DRIVER_FENCE_LOCK_CLASS: LockClassKey = unsafe { LockClassKey::new_static() };

#[repr(transparent)]
pub(crate) struct QueueCreate(uapi::drm_panthor_queue_create);

// SAFETY: This wrapper is layout-identical to the UAPI queue-create record
// read from userspace.
unsafe impl FromBytes for QueueCreate {}

impl QueueCreate {
    pub(crate) fn validate(&self) -> Result {
        if self.0.pad != [0; 3] {
            return Err(EINVAL);
        }

        if self.0.priority > 15 {
            return Err(EINVAL);
        }

        if self.0.ringbuf_size < MIN_RINGBUF_SIZE as u32
            || self.0.ringbuf_size > SZ_64K as u32
            || !self.0.ringbuf_size.is_power_of_two()
        {
            return Err(EINVAL);
        }

        Ok(())
    }

    pub(crate) fn priority(&self) -> u8 {
        self.0.priority
    }

    pub(crate) fn ringbuf_size(&self) -> u32 {
        self.0.ringbuf_size
    }
}

#[derive(Default)]
pub(super) struct QueueFenceData;

#[vtable]
impl DriverDmaFenceOps for QueueFenceData {
    fn driver_name(&self) -> &'static CStr {
        c_str!("tyr")
    }

    fn timeline_name(&self) -> &'static CStr {
        c_str!("tyr_queue")
    }
}

struct PendingSubmitFence {
    /// Per-queue syncobj seqno value at or above which this fence is
    /// considered complete. Matches the seqno claimed by
    /// `QueueData::claim_seqno` for the wrapped job. A sync-only entry
    /// shares the seqno of the command-stream job before it. The firmware's
    /// `SYNC_ADD64` retires after the wrapper's `WAIT(all scoreboards)`
    /// so the syncobj only reaches this value once every dispatched
    /// async sub-job has landed in memory.
    done_seqno: u64,
    /// Ring buffer offsets of the job's wrapped stream. Empty for a
    /// sync-only job.
    ringbuf_range: Range<u64>,
    /// Profiling slot the wrapped stream sampled into, read back at
    /// completion to accumulate the group's GPU usage.
    profiling_slot: u32,
    /// Profiling flags the wrapped stream emitted samples for. `0` when
    /// profiling was disabled for this job or its submit failed.
    profiling_mask: u32,
    fence: Option<DriverDmaFence<QueueFenceData, Published>>,
}

/// State protected by the pending-submit-fences spinlock.
///
/// `vec` carries the live ordered list of in-flight per-job fences.
///
/// `head` is the cursor into `vec` past which entries are live: the
/// prefix `vec[..head]` is drained but not yet truncated and every
/// such entry has `fence == None`. The suffix `vec[head..]` is the
/// live ordered list; an entry inside it may still have `fence ==
/// None` if the completion stage or `QueueData::fail_submit_fence`
/// signaled it as the oldest live entry. Such a hole is skipped on
/// drain.
/// `Queue::maybe_truncate_pending` compacts the prefix away once
/// `head` reaches `max(len / 2, 16)`, or once `head` is non-zero in a
/// full vec.
///
/// `next_profiling_slot` is the sample slot the next profiled job takes
/// when its fence is pushed. Slots are assigned round robin.
struct PendingFences {
    vec: KVec<PendingSubmitFence>,
    head: usize,
    next_profiling_slot: u32,
    /// `done_seqno` and error of the last job a CS fault failed. A sync-only
    /// job pushed later with the same seqno takes the error.
    fault: Option<(u64, Error)>,
}

/// Per-queue snapshot of the active GPU sync-wait. Populated when the
/// firmware reports `CsBlockedReason::SyncWait` for the queue's CS.
///
/// `cached` carries a BO resolution from a prior evaluation; it
/// stores its own `(gpu_va, sync64)` so the next evaluation can
/// detect when the live wait has moved on and rebuild rather than
/// read from a stale BO.
#[derive(Default, Clone)]
pub(crate) struct SyncWait {
    /// GPU virtual address of the awaited sync object.
    pub(crate) gpu_va: u64,
    /// Reference value the wait compares against.
    pub(crate) ref_val: u64,
    /// Whether the awaited sync object is 64-bit (`true`) or 32-bit.
    pub(crate) sync64: bool,
    /// Wait condition, or `None` for a reserved encoding.
    pub(crate) condition: Option<CsWaitCondition>,
    /// Memoized BO resolution from a prior evaluation, keyed by its
    /// own `(gpu_va, sync64)`.
    ///
    /// Only populated when the awaited sync object lives in a
    /// userspace-mapped BO reached via `Vm::get_bo_for_va`; sync
    /// waits targeting the group's own per-queue syncobjs pool do
    /// not allocate this cache.
    pub(crate) cached: Option<CachedBo>,
}

/// Memoized BO resolution for a foreign-BO sync-wait. Keyed by its
/// own `(gpu_va, sync64)` so an evaluation against a wait whose live
/// `(gpu_va, sync64)` no longer matches falls through to a fresh
/// gpuvm walk instead of reading from a stale BO.
#[derive(Clone)]
pub(crate) struct CachedBo {
    pub(crate) gpu_va: u64,
    pub(crate) sync64: bool,
    pub(crate) bo: Arc<gem::MappedUserBo>,
    pub(crate) offset: usize,
}

pub(super) struct QueueJob {
    stream: KVec<u8>,
    /// Per-queue syncobj seqno at which this job is complete, set at commit
    /// time. A sync-only job takes the seqno of the last command-stream job
    /// on its queue, or zero if there is none.
    done_seqno: Atomic<u64>,
    /// Back-reference to the owning group; used by
    /// `TyrQueueOps::submit` to reach the scheduler workqueue when
    /// no CSG doorbell has been assigned to the queue yet.
    pub(super) group: Arc<Group>,
    /// Index of the owning queue inside `Group::queues`. Captured
    /// at prepare time so the timeout stage can read the per-queue
    /// syncobj without an extra lookup.
    queue_index: QueueIdx,
    /// Snapshot of the device profile mask taken at submit time. Selects
    /// which sample deltas the completion path accumulates. `0` when the
    /// job carries no profiling slot.
    profiling_mask: u32,
    /// Offsets in `stream` of the `MOV48`s that load the profiling sample
    /// addresses, moved from slot 0 to the job's slot at exec.
    profiling_relocs: KVec<usize>,
}

impl QueueJob {
    pub(super) fn new(
        stream: KVec<u8>,
        group: Arc<Group>,
        queue_index: QueueIdx,
        profiling_mask: u32,
        profiling_relocs: KVec<usize>,
    ) -> Self {
        Self {
            stream,
            done_seqno: Atomic::new(0),
            group,
            queue_index,
            profiling_mask,
            profiling_relocs,
        }
    }

    fn done_seqno(&self) -> Option<u64> {
        match self.done_seqno.load(Relaxed) {
            0 => None,
            v => Some(v),
        }
    }

    pub(super) fn set_done_seqno(&self, done_seqno: u64) {
        self.done_seqno.store(done_seqno, Relaxed);
    }
}

/// Per-queue accounting of time spent off the CSG slot.
struct SuspendState {
    /// `Some(t)` when the queue is currently suspended off its CSG
    /// slot; `t` is the monotonic instant at which the suspend began.
    since: Option<Instant<Monotonic>>,
    /// Total time the queue has spent suspended off its CSG slot
    /// since creation.
    accumulated: Delta,
    /// Set when `QueueData::stop_suspend_credit` ends an open interval,
    /// cleared by `QueueData::restart_suspend_credit`.
    credit_stopped: bool,
}

impl Default for SuspendState {
    fn default() -> Self {
        Self {
            since: None,
            accumulated: Delta::ZERO,
            credit_stopped: false,
        }
    }
}

/// Timeout start of the job at the head of the completion stage, or of a
/// submit that waits for ring space.
#[derive(Clone, Copy)]
struct HeadClock {
    /// Job counter of the timed job.
    counter: u64,
    /// When the timeout started.
    since: Instant<Monotonic>,
    /// Queue suspend time at `since`.
    suspended: Delta,
}

#[pin_data]
pub(crate) struct QueueData {
    priority: u8,
    /// Index of this queue within its owning group's `queues` vec.
    cs_id: u32,
    /// Owning group's pool handle, captured at queue-create time so
    /// tracepoints emitted without a `&Group` can carry a stable
    /// identifier.
    ///
    /// Set once by `set_group_id` before the queue is published to any
    /// path that can emit a tracepoint; reads after publish are stable.
    group_id: AtomicU64,
    /// Owning group's reuse-proof uid, captured alongside `group_id` so
    /// tracepoints emitted without a `&Group` can carry a handle-reuse
    /// proof identity. Published once by `set_group_id`.
    group_uid: AtomicU64,
    ringbuf: Arc<gem::MappedBo>,
    interfaces: Interfaces,
    doorbell_id: Atomic<usize>,
    /// Set while a submit waits for ring space. Changed under the
    /// slot-manager mutex.
    ring_full: Atomic<bool>,
    next_seqno: Atomic<u64>,
    /// Per-job profiling sample slots, mapped into the VM and the
    /// kernel. Holds `profiling_slot_count` `JobProfilingData` records.
    profiling_slots: Arc<gem::MappedBo>,
    /// Number of `JobProfilingData` records in `profiling_slots`. Sized
    /// to an upper bound on the number of jobs a `ringbuf_size`-byte
    /// ring can hold.
    profiling_slot_count: u32,
    iomem: Arc<kernel::devres::Devres<IoMem>>,
    #[pin]
    pending_submit_fences: SpinLock<PendingFences>,
    /// Submit fence of the most recently committed job of any kind.
    #[pin]
    last_job_fence: Mutex<Option<ARef<PublicDmaFence>>>,
    /// Active GPU sync-wait captured for this queue.
    #[pin]
    syncwait: Mutex<SyncWait>,
    /// Per-queue accounting of off-slot suspend time, credited against
    /// the job deadline.
    #[pin]
    suspend_state: Mutex<SuspendState>,
    /// Timeout start of the completion-stage head.
    #[pin]
    head_clock: SpinLock<Option<HeadClock>>,
    /// Timeout start of a submit that waits for ring space.
    #[pin]
    ring_clock: SpinLock<Option<HeadClock>>,
}

impl QueueData {
    /// Total size of the queue's kernel BOs, summed into a group's
    /// fdinfo memory footprint.
    pub(super) fn mem_size(&self) -> usize {
        self.ringbuf.size() + self.interfaces.mem_size() + self.profiling_slots.size()
    }

    fn ringbuf_capacity(&self) -> usize {
        self.ringbuf.size() - RINGBUF_RESERVED_BYTES
    }

    /// The distance from `EXTRACT` to `INSERT` uses only the low 32 bits, so a
    /// torn read of `EXTRACT` still gives an exact distance.
    fn ringbuf_space_for(&self, instr_count: usize) -> Result<RingBufferInput, RingBufferError> {
        let ringbuf_input = self.interfaces.read_input()?;
        let capacity = self.ringbuf_capacity() as u64;
        let ringbuf_output = self.interfaces.read_output()?;
        let used =
            u64::from((ringbuf_input.insert as u32).wrapping_sub(ringbuf_output.extract as u32));

        if used > capacity {
            return Err(RingBufferError::Inconsistent {
                insert: ringbuf_input.insert,
                extract: ringbuf_output.extract,
            });
        }

        if instr_count as u64 > capacity - used {
            return Err(RingBufferError::Full);
        }

        Ok(ringbuf_input)
    }

    fn doorbell_id(&self) -> Option<usize> {
        let doorbell_id = self.doorbell_id.load(Relaxed);

        if doorbell_id == UNASSIGNED_DOORBELL_ID {
            None
        } else {
            Some(doorbell_id)
        }
    }

    pub(super) fn set_doorbell_id(&self, doorbell_id: Option<usize>) {
        self.doorbell_id
            .store(doorbell_id.unwrap_or(UNASSIGNED_DOORBELL_ID), Relaxed);
    }

    /// Sets the owning group's pool handle and reuse-proof uid. Must be
    /// called once after the group's pool index is reserved, before any
    /// path that can emit a tracepoint runs.
    pub(crate) fn set_group_id(&self, group_id: u64, group_uid: u64) {
        self.group_id.store(group_id, Ordering::Relaxed);
        self.group_uid.store(group_uid, Ordering::Relaxed);
    }

    fn group_id(&self) -> u64 {
        self.group_id.load(Ordering::Relaxed)
    }

    fn group_uid(&self) -> u64 {
        self.group_uid.load(Ordering::Relaxed)
    }

    pub(super) fn can_append(&self, instr_count: usize) -> Result<(), RingBufferError> {
        self.ringbuf_space_for(instr_count)?;
        Ok(())
    }

    /// Claims the next seqno and returns it.
    pub(super) fn claim_seqno(&self) -> u64 {
        self.next_seqno.fetch_add(1, Relaxed).wrapping_add(1)
    }

    /// Returns the highest seqno claimed so far on this queue.
    pub(crate) fn next_seqno(&self) -> u64 {
        self.next_seqno.load(Relaxed)
    }

    /// GPU virtual address of the profiling sample slot `slot`.
    pub(super) fn profiling_slot_va(&self, slot: u32) -> Result<u64> {
        let base = self.profiling_slots.kernel_va().ok_or(EINVAL)?.start;
        Ok(base + u64::from(slot) * size_of::<super::job::JobProfilingData>() as u64)
    }

    /// Copies `instrs` into the ringbuffer at the current `INSERT` and returns
    /// the ring offsets they occupy. The range end is the `INSERT` value
    /// `Self::commit_ringbuf_range` will publish once the caller has
    /// registered the matching pending submit fence.
    pub(super) fn claim_ringbuf_range(&self, instrs: &[u8]) -> Result<Range<u64>, RingBufferError> {
        let ringbuf_input = self.ringbuf_space_for(instrs.len())?;
        let ringbuf_sz = self.ringbuf.size() as u64;

        let ringbuf_start = ringbuf_input.insert;
        let completion_point = ringbuf_start.checked_add(instrs.len() as u64).ok_or(EIO)?;
        let cs_insert = (ringbuf_start & (ringbuf_sz - 1)) as usize;

        self.with_ringbuf(|bytes| -> Result {
            let (wrapped, linear) = bytes.split_at_mut_checked(cs_insert).ok_or(EIO)?;
            let (first, rest) = instrs.split_at(core::cmp::min(linear.len(), instrs.len()));
            linear
                .get_mut(..first.len())
                .ok_or(EIO)?
                .copy_from_slice(first);
            wrapped
                .get_mut(..rest.len())
                .ok_or(EIO)?
                .copy_from_slice(rest);
            Ok(())
        })?;

        Ok(ringbuf_start..completion_point)
    }

    /// Points the ring copy of `job` at sample slot `slot`. The copy ends at
    /// `completion_point`.
    ///
    /// The addresses stay inside `profiling_slots`, so the add never carries
    /// out of the 48-bit `MOV48` operand.
    fn relocate_profiling(&self, job: &QueueJob, completion_point: u64, slot: u32) {
        let delta = u64::from(slot) * size_of::<JobProfilingData>() as u64;
        let ringbuf_start = completion_point - job.stream.len() as u64;

        self.with_ringbuf(|bytes| {
            let ring_mask = bytes.len() as u64 - 1;
            for &offset in job.profiling_relocs.iter() {
                let pos = ((ringbuf_start + offset as u64) & ring_mask) as usize;
                let instr = job.stream.get(offset..).and_then(|s| s.first_chunk());
                let dst = bytes.get_mut(pos..).and_then(|b| b.first_chunk_mut());
                if let (Some(instr), Some(dst)) = (instr, dst) {
                    *dst = (u64::from_le_bytes(*instr) + delta).to_le_bytes();
                } else {
                    pr_err_once!("profiling relocation out of range\n");
                }
            }
        });
    }

    /// Calls `f` with the CPU mapping of the ring buffer.
    ///
    /// Only the `TyrQueueOps::submit` path may call this, and only to write
    /// past `INSERT`.
    fn with_ringbuf<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let ringbuf = self.ringbuf.vmap();
        let size = ringbuf.owner().size();
        // SAFETY: `ringbuf` owns a writable CPU mapping of `size` bytes. Callers
        // write only past `INSERT` and the firmware reads only up to it. The job
        // queue serializes the only writer.
        let bytes = unsafe { core::slice::from_raw_parts_mut(ringbuf.addr() as *mut u8, size) };
        f(bytes)
    }

    /// Publishes a previously claimed ringbuffer range to the firmware.
    ///
    /// `completion_point` must equal the range end returned by the matching
    /// `claim_ringbuf_range`. `extract_init` and the ringbuffer bytes are
    /// written before the leading `wmb()`, so they land before `insert`. The
    /// trailing `wmb()` orders `insert` before the doorbell ring.
    pub(super) fn commit_ringbuf_range(&self, completion_point: u64) -> Result {
        let prev_insert = self.interfaces.read_input()?.insert;
        let ringbuf_output = self.interfaces.read_output()?;
        self.interfaces.write_extract_init(ringbuf_output.extract)?;

        kernel::sync::barrier::wmb();
        self.interfaces.write_insert(completion_point)?;
        trace::fw_cs_ringbuf_publish(
            self.group_id(),
            self.cs_id,
            completion_point,
            ringbuf_output.extract,
        );

        // Dump the first 32 bytes of the just-committed range so the
        // Mali prologue can be inspected from trace alone. Wraparound
        // is handled by masking each 8-byte offset into the ringbuf.
        let ringbuf_sz = self.ringbuf.size() as u64;
        if ringbuf_sz != 0 && completion_point > prev_insert {
            let ringbuf = self.ringbuf.vmap();
            let size = ringbuf.owner().size();
            // SAFETY: `ringbuf` owns a readable CPU mapping for the
            // queue ring buffer and `size` matches the mapped object
            // size; the previously-written bytes at `prev_insert` are
            // already ordered-before by the leading `wmb()`.
            let bytes = unsafe { core::slice::from_raw_parts(ringbuf.addr() as *const u8, size) };
            let mut words = [0u64; 4];
            let payload = completion_point - prev_insert;
            for (i, word) in words.iter_mut().enumerate() {
                let off = prev_insert + (i as u64) * 8;
                if off + 8 > prev_insert + payload {
                    break;
                }
                let cs_off = (off & (ringbuf_sz - 1)) as usize;
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&bytes[cs_off..cs_off + 8]);
                *word = u64::from_le_bytes(buf);
            }
            trace::cs_ringbuf_dump(
                self.group_id(),
                self.cs_id,
                prev_insert,
                words[0],
                words[1],
                words[2],
                words[3],
            );
        }

        kernel::sync::barrier::wmb();
        trace::cs_ring_ptrs(
            self.group_id(),
            self.group_uid(),
            self.cs_id,
            completion_point,
            ringbuf_output.extract,
        );
        Ok(())
    }

    pub(super) fn kick(&self) -> Result {
        let io = self.iomem.try_access().ok_or(EINVAL)?;
        let doorbell_id = self.doorbell_id().ok_or(EINVAL)?;
        let doorbell_reg = doorbell_block::DOORBELL::try_at(doorbell_id).ok_or(EINVAL)?;

        trace::fw_doorbell_ring(doorbell_id as u32);
        io.try_write(
            doorbell_reg,
            doorbell_block::DOORBELL::zeroed().with_ring(true),
        )
    }

    fn signal_submit_fences_up_to(&self, up_to_seqno: u64, result: Result) {
        loop {
            let _annotation = DmaFenceSignallingAnnotation::new();
            let mut pending = self.pending_submit_fences.lock();
            let head = pending.head;
            let Some(entry) = pending.vec.get_mut(head) else {
                Self::maybe_truncate_pending(&mut pending);
                break;
            };
            if entry.done_seqno > up_to_seqno {
                Self::maybe_truncate_pending(&mut pending);
                break;
            }
            let fence = entry.fence.take();
            pending.head = head + 1;

            if let Some(fence) = fence {
                fence.signal(result);
            }
        }
    }

    /// Signals each leading pending submit fence whose `done_seqno` is
    /// `<= up_to_seqno`. Each fence signals under `pending_submit_fences`,
    /// so concurrent drains signal in seqno order.
    ///
    /// For each completed job, the per-job profiling samples are read
    /// back from the slot BO and accumulated into `group`'s fdinfo after
    /// the job's fence signals. The readback runs under the
    /// pending-submit-fences spinlock, so it must not sleep.
    ///
    /// Obeys the dma-fence signalling-section constraints, because the
    /// readback only reads a kernel-mapped BO (normal memory) and takes the
    /// fdinfo spinlock. It allocates nothing, takes no `dma_resv` lock, and
    /// waits on no fence.
    ///
    /// `up_to_seqno` is the raw `SyncObj64b::seqno` read from the
    /// per-queue syncobj and `raw_status` its `SyncObj64b::status`;
    /// both are recorded in the `sync_upd_drain` trace.
    fn complete_pending_fences_up_to(&self, group: &Group, up_to_seqno: u64, raw_status: u32) {
        // No sample may be read before the sync object that marks it complete.
        dma_rmb();
        let mut drained_count: u32 = 0;
        let mut last_done_seqno: u64 = 0;

        loop {
            let _annotation = DmaFenceSignallingAnnotation::new();
            let mut pending = self.pending_submit_fences.lock();
            let head = pending.head;
            let Some(entry) = pending.vec.get_mut(head) else {
                Self::maybe_truncate_pending(&mut pending);
                break;
            };
            if entry.done_seqno > up_to_seqno {
                Self::maybe_truncate_pending(&mut pending);
                break;
            }
            let done_seqno = entry.done_seqno;
            let fence = entry.fence.take();
            if let Some(fence) = fence {
                fence.signal(Ok(()));
                trace::submit_fence_signal(
                    self.group_id(),
                    self.group_uid(),
                    self.cs_id,
                    done_seqno,
                    0,
                );
                drained_count += 1;
                last_done_seqno = done_seqno;
            }
            if entry.profiling_mask != 0 {
                // Read the sample before the head advance lets its slot be
                // reassigned.
                let sample = self.read_profiling_sample(entry.profiling_slot);
                Self::accumulate_profiling_sample(group, sample, entry.profiling_mask);
            }
            pending.head = head + 1;
        }

        if drained_count > 0 {
            trace::sync_upd_drain(
                self.group_id(),
                self.cs_id,
                last_done_seqno,
                drained_count,
                up_to_seqno,
                raw_status,
            );
        }
    }

    /// Reads the profiling sample in slot `slot`.
    fn read_profiling_sample(&self, slot: u32) -> Result<JobProfilingData> {
        let offset = slot as usize * size_of::<JobProfilingData>();
        JobProfilingData::read(&*self.profiling_slots, offset)
    }

    /// Accumulates the enabled before/after deltas of `sample` into
    /// `group`'s fdinfo.
    ///
    /// A read error is logged and skipped, because a missed sample must not
    /// abort fence completion.
    fn accumulate_profiling_sample(group: &Group, sample: Result<JobProfilingData>, mask: u32) {
        let data = match sample {
            Ok(data) => data,
            Err(err) => {
                pr_err!("profiling slot read failed: {}\n", err.to_errno());
                return;
            }
        };

        let cycles = if mask & DEVICE_PROFILING_CYCLES != 0 {
            data.cycles_after.wrapping_sub(data.cycles_before)
        } else {
            0
        };
        let time = if mask & DEVICE_PROFILING_TIMESTAMP != 0 {
            data.time_after.wrapping_sub(data.time_before)
        } else {
            0
        };
        group.accumulate_fdinfo(cycles, time);
    }

    /// Compacts the drained prefix away once `head` reaches
    /// `max(len / 2, 16)`, or once `head` is non-zero in a full vec so that
    /// `push_submit_fence` finds room.
    ///
    /// Must preserve `vec.capacity()`, which bounds the submitted jobs whose
    /// fences have not drained yet. `KVec::retain` shifts surviving entries
    /// in place and only adjusts `len`, leaving the underlying allocation
    /// intact.
    fn maybe_truncate_pending(pending: &mut PendingFences) {
        let len = pending.vec.len();
        let threshold = if len == pending.vec.capacity() {
            1
        } else {
            core::cmp::max(len / 2, 16)
        };
        if pending.head < threshold {
            return;
        }
        let drop_count = pending.head;
        let mut i = 0usize;
        pending.vec.retain(|_| {
            let keep = i >= drop_count;
            i += 1;
            keep
        });
        pending.head = 0;
    }

    /// Pushes `fence` into the pending list, or hands it back when every
    /// entry holds a job that has not drained yet.
    ///
    /// Returns the profiling sample slot assigned to `job`, if it is
    /// profiled.
    ///
    /// It must not sleep or allocate under the pending-submit-fences spinlock.
    fn push_submit_fence(
        &self,
        job: &QueueJob,
        done_seqno: u64,
        ringbuf_range: Range<u64>,
        fence: DriverDmaFence<QueueFenceData, Published>,
    ) -> Result<Option<u32>, DriverDmaFence<QueueFenceData, Published>> {
        let mut pending = self.pending_submit_fences.lock();
        Self::maybe_truncate_pending(&mut pending);
        let profiling_slot = (job.profiling_mask != 0).then_some(pending.next_profiling_slot);
        let fault = pending.fault.filter(|(seqno, _)| *seqno == done_seqno);
        // The fence goes in after the push, so a failed push can hand it back.
        let pending_fence = PendingSubmitFence {
            done_seqno,
            ringbuf_range,
            profiling_slot: profiling_slot.unwrap_or(0),
            profiling_mask: job.profiling_mask,
            fence: None,
        };
        if pending.vec.push_within_capacity(pending_fence).is_err() {
            return Err(fence);
        }
        let Some(entry) = pending.vec.last_mut() else {
            return Err(fence);
        };
        let fence = entry.fence.insert(fence);
        if let Some((_, err)) = fault {
            fence.set_error(err);
        }
        if let Some(slot) = profiling_slot {
            let next = slot + 1;
            pending.next_profiling_slot = if next < self.profiling_slot_count {
                next
            } else {
                0
            };
        }
        Ok(profiling_slot)
    }

    fn signal_submit_fence(&self, done_seqno: u64, result: Result) -> bool {
        let _annotation = DmaFenceSignallingAnnotation::new();
        let mut pending = self.pending_submit_fences.lock();
        let head = pending.head;
        let mut position = None;
        for (idx, entry) in pending.vec.iter().enumerate().skip(head) {
            if entry.done_seqno == done_seqno && entry.fence.is_some() {
                position = Some(idx);
                break;
            }
        }
        let fence = position.and_then(|idx| pending.vec.get_mut(idx).and_then(|e| e.fence.take()));

        let Some(fence) = fence else {
            return false;
        };

        let result_errno = match result {
            Ok(()) => 0,
            Err(e) => e.to_errno(),
        };
        fence.signal(result);
        trace::submit_fence_signal(
            self.group_id(),
            self.group_uid(),
            self.cs_id,
            done_seqno,
            result_errno,
        );
        true
    }

    /// Returns whether a pushed submit fence has not signaled yet.
    fn has_live_fence(&self) -> bool {
        let pending = self.pending_submit_fences.lock();
        let head = pending.head;
        pending.vec.iter().skip(head).any(|e| e.fence.is_some())
    }

    /// Returns whether a job pushed to the ring completes only past
    /// `syncobj_seqno`.
    pub(super) fn has_unfinished_job(&self, syncobj_seqno: u64) -> bool {
        let pending = self.pending_submit_fences.lock();
        let head = pending.head;
        pending
            .vec
            .iter()
            .skip(head)
            .any(|e| e.fence.is_some() && e.done_seqno > syncobj_seqno)
    }

    /// Signals `fence`, which was never pushed, with `err`. Hands it back
    /// instead while an older pending fence is live.
    fn signal_unpushed_fence(
        &self,
        fence: DriverDmaFence<QueueFenceData, Published>,
        err: Error,
    ) -> Result<(), DriverDmaFence<QueueFenceData, Published>> {
        let _annotation = DmaFenceSignallingAnnotation::new();
        let pending = self.pending_submit_fences.lock();
        let head = pending.head;
        if pending.vec.iter().skip(head).any(|e| e.fence.is_some()) {
            return Err(fence);
        }
        fence.signal(Err(err));
        Ok(())
    }

    /// Fails the pending fence for `done_seqno` with `err`. While an older
    /// pending fence is live, the error is staged for the in-order drain.
    fn fail_submit_fence(&self, done_seqno: u64, err: Error) {
        let _annotation = DmaFenceSignallingAnnotation::new();
        let mut pending = self.pending_submit_fences.lock();
        let head = pending.head;
        let mut older_live = false;
        for entry in pending.vec.iter_mut().skip(head) {
            if entry.done_seqno == done_seqno {
                entry.profiling_mask = 0;
                if older_live {
                    if let Some(fence) = entry.fence.as_mut() {
                        fence.set_error(err);
                    }
                } else if let Some(fence) = entry.fence.take() {
                    fence.signal(Err(err));
                    trace::submit_fence_signal(
                        self.group_id(),
                        self.group_uid(),
                        self.cs_id,
                        done_seqno,
                        err.to_errno(),
                    );
                }
                return;
            }
            older_live |= entry.fence.is_some();
        }
    }

    /// Signals every leading pending submit fence whose stored
    /// `done_seqno` is at or below `syncobj_seqno`.
    ///
    /// The caller is expected to pass the `seqno` and `status` of the
    /// per-queue syncobj, read with `Group::read_syncobj`; `status` is
    /// carried only into the `sync_upd_drain` trace. The wrapped command
    /// stream emitted by
    /// `Job::build_wrapped_stream`
    /// ends with `WAIT(all scoreboards) ; SYNC_ADD64(+1)`, so
    /// the syncobj advances by one only after every async
    /// sub-job the job dispatched has retired through the scoreboards.
    /// Gating signalling on the syncobj therefore guarantees waiters see
    /// the fence only once the GPU work is actually complete, where
    /// gating on `CS_EXTRACT` would race the dispatched work.
    ///
    /// Called from both the IRQ-driven completion path on the scheduler
    /// side and from `QueueCompletionStage::process` as a defensive
    /// backstop in case a sync-update IRQ was missed.
    ///
    /// `group` owns the fdinfo accumulator the per-job profiling samples
    /// are folded into as each fence completes.
    pub(in crate::sched) fn complete_submit_fences(
        &self,
        group: &Group,
        syncobj_seqno: u64,
        syncobj_status: u32,
    ) {
        self.complete_pending_fences_up_to(group, syncobj_seqno, syncobj_status);
    }

    /// Returns the firmware's current `EXTRACT` offset.
    pub(super) fn read_extract(&self) -> Result<u64> {
        Ok(self.interfaces.read_output()?.extract)
    }

    /// Stages `err` on the pending submit fence of the job whose ring range
    /// holds `extract`, and on the sync-only jobs that complete with it. The
    /// in-order drain signals the fences once the job retires.
    pub(in crate::sched) fn fail_job_at_extract(&self, extract: u64, err: Error) {
        let mut pending = self.pending_submit_fences.lock();
        let head = pending.head;
        let Some(done_seqno) = pending
            .vec
            .iter()
            .skip(head)
            .find(|entry| entry.ringbuf_range.contains(&extract))
            .map(|entry| entry.done_seqno)
        else {
            return;
        };
        pending.fault = Some((done_seqno, err));
        for entry in pending.vec.iter_mut().skip(head) {
            if entry.done_seqno == done_seqno {
                if let Some(fence) = entry.fence.as_mut() {
                    fence.set_error(err);
                }
            }
        }
    }

    /// Returns a clone of the active sync-wait snapshot.
    pub(crate) fn syncwait_snapshot(&self) -> SyncWait {
        self.syncwait.lock().clone()
    }

    /// Updates the firmware-reported fields of the active sync-wait
    /// snapshot. The cached BO resolution is keyed independently by
    /// its own `(gpu_va, sync64)`; `Group::eval_syncwait` detects
    /// when the live wait has moved to a different key and rebuilds.
    pub(crate) fn set_syncwait(
        &self,
        gpu_va: u64,
        ref_val: u64,
        sync64: bool,
        condition: Option<CsWaitCondition>,
    ) {
        let mut wait = self.syncwait.lock();
        wait.gpu_va = gpu_va;
        wait.ref_val = ref_val;
        wait.sync64 = sync64;
        wait.condition = condition;
        drop(wait);
        trace::queue_state(self.group_id(), self.cs_id, gpu_va != 0);
    }

    /// Stores a resolved BO cache on the active sync-wait snapshot if
    /// `gpu_va` and `sync64` still match.
    ///
    /// Both `gpu_va` and `sync64` are re-checked under the lock so a
    /// concurrent `set_syncwait` that reuses the same address with a
    /// different sync-object width does not install a stale resolution
    /// that would later be read with the wrong type. Returns `true` if
    /// the cache was applied.
    pub(crate) fn cache_syncwait_bo(
        &self,
        gpu_va: u64,
        sync64: bool,
        bo: Arc<gem::MappedUserBo>,
        offset: usize,
    ) -> bool {
        let mut wait = self.syncwait.lock();
        if wait.gpu_va != gpu_va || wait.sync64 != sync64 {
            return false;
        }
        wait.cached = Some(CachedBo {
            gpu_va,
            sync64,
            bo,
            offset,
        });
        true
    }

    /// Removes and returns the cached BO resolution from the active
    /// sync-wait snapshot.
    pub(crate) fn take_syncwait_bo(&self) -> Option<Arc<gem::MappedUserBo>> {
        let mut wait = self.syncwait.lock();
        wait.cached.take().map(|c| c.bo)
    }

    /// Returns `true` if the firmware-visible ring buffer is currently
    /// empty (`INSERT == EXTRACT`).
    pub(crate) fn is_ringbuf_empty(&self) -> Result<bool> {
        let input = self.interfaces.read_input()?;
        let output = self.interfaces.read_output()?;
        Ok(input.insert == output.extract)
    }

    /// Returns the current `(insert, extract)` ringbuffer cursor pair
    /// read from the kernel-visible mailbox pages. Used by the MMU
    /// fault path to capture the GPU's view of the queue without
    /// going through the firmware interface.
    pub(crate) fn ringbuf_ptrs(&self) -> Result<(u64, u64)> {
        let input = self.interfaces.read_input()?;
        let output = self.interfaces.read_output()?;
        Ok((input.insert, output.extract))
    }

    /// Reads up to 256 bytes from the BO that contains the GPU VA
    /// derived from `cs_extract`, centred on that VA. Used by the
    /// CS_FAULT / CS_FATAL trace path to capture the instructions at
    /// CS_EXTRACT at the fault.
    ///
    /// `cs_extract` is a monotonic byte counter relative to the per-queue
    /// ring buffer base, so the GPU VA used for the lookup is
    /// `ringbuf_base + (cs_extract % ringbuf_size)`.
    ///
    /// This is best-effort tracing. The GPU VA lookup uses
    /// [`Vm::try_get_bo_for_va`], which takes `gpuvm_unique` via
    /// `try_lock()` to keep the helper safe from the dma-fence
    /// signalling section in `Scheduler::process_fw_events`, because
    /// that mutex composes with `GFP_KERNEL` allocation on the
    /// `vm_bind_ioctl` paths, so a blocking acquisition would create a
    /// `dma_fence_map -> fs_reclaim` edge. If the lock is held
    /// elsewhere the helper returns a `LockContended` sentinel
    /// rather than waiting. The read goes through the queue's
    /// existing kernel vmap; no allocation, no `dma_resv_lock`, no
    /// `mmu_notifier` callback.
    ///
    /// [`Vm::try_get_bo_for_va`]: crate::vm::Vm::try_get_bo_for_va
    pub(crate) fn user_stream_window_around(
        &self,
        cs_extract: u64,
        vm: &Vm,
    ) -> trace::CsUserStreamDump {
        let ringbuf_size = self.ringbuf.size() as u64;
        if ringbuf_size == 0 || !ringbuf_size.is_power_of_two() {
            return trace::CsUserStreamDump::default();
        }
        let Some(ringbuf_base) = self.ringbuf.kernel_va().map(|r| r.start) else {
            return trace::CsUserStreamDump::default();
        };
        let gpu_va = ringbuf_base.wrapping_add(cs_extract & (ringbuf_size - 1));

        let (bo, bo_offset) = match vm.try_get_bo_for_va(gpu_va) {
            Ok(Some(hit)) => hit,
            Ok(None) => return trace::CsUserStreamDump::default(),
            Err(()) => {
                return trace::CsUserStreamDump {
                    status: trace::CsUserStreamDumpStatus::LockContended,
                    ..Default::default()
                };
            }
        };

        let bo_raw = kernel::drm::gem::IntoGEMObject::as_raw(&*bo);
        // SAFETY: `bo_raw` is a valid pointer to a `drm_gem_object`
        // for the lifetime of the `ARef<Bo>` held in `bo`.
        // `import_attach` is set at most once at gem creation and
        // never cleared, so a plain read is sound. The same idiom is
        // used in `gem::sync`.
        let imported = unsafe { !(*bo_raw).import_attach.is_null() };
        let bo_va_base = gpu_va.saturating_sub(bo_offset);
        if imported {
            return trace::CsUserStreamDump {
                bo_va_base,
                bo_offset,
                status: trace::CsUserStreamDumpStatus::BoImported,
                ..Default::default()
            };
        }

        // The only BO we know is guaranteed to have a stable kernel
        // vmap in this dma-fence signalling section is the queue's
        // own ring buffer, which is held vmapped by `MappedBo` for
        // the queue's lifetime. For any other BO (e.g. a Mesa-owned
        // user CS BO) `MappedUserBo::new` would have to take
        // `dma_resv_lock` and a `GFP_KERNEL` vmap, both forbidden
        // here. Report those cases via `BoNotVmapped` so the trace
        // consumer can see that we located the BO but could not read.
        let ringbuf_obj = core::ptr::eq(
            kernel::drm::gem::IntoGEMObject::as_raw(&**self.ringbuf),
            bo_raw,
        );
        if !ringbuf_obj {
            return trace::CsUserStreamDump {
                bo_va_base,
                bo_offset,
                status: trace::CsUserStreamDumpStatus::BoNotVmapped,
                ..Default::default()
            };
        }

        let vmap = self.ringbuf.vmap();
        let bo_size = vmap.owner().size();
        let offset = bo_offset as usize;
        if offset > bo_size {
            return trace::CsUserStreamDump {
                bo_va_base,
                bo_offset,
                status: trace::CsUserStreamDumpStatus::WindowClamped,
                ..Default::default()
            };
        }

        let start = offset.saturating_sub(128);
        let end = offset.saturating_add(128).min(bo_size);
        let len = end - start;
        let mut bytes = [0u8; 256];
        // SAFETY: `vmap` owns a CPU mapping of the queue ringbuffer
        // and `bo_size` matches the mapped object size; `start..end`
        // is in bounds of that mapping by construction above.
        let src =
            unsafe { core::slice::from_raw_parts((vmap.addr() as *const u8).add(start), len) };
        bytes[..len].copy_from_slice(src);

        let status = if len < 256 {
            trace::CsUserStreamDumpStatus::WindowClamped
        } else {
            trace::CsUserStreamDumpStatus::Ok
        };
        trace::CsUserStreamDump {
            bo_va_base,
            bo_offset,
            payload_offset: start as u64,
            status,
            bytes,
            len: len as u32,
        }
    }

    /// Reads the 64 bytes (eight Mali CSF instructions) starting at
    /// `cs_extract`, taken from the queue's ringbuffer vmap with the
    /// standard `extract % size` wrap. Returns `(ringbuf_va, bytes, len)`
    /// where `ringbuf_va` is the GPU VA the first byte was read from.
    /// `len` is the number of valid bytes in `bytes` (always 64 on a
    /// clean read; 0 if the ringbuf has no vmap or no GPU VA). Used by
    /// the CS_FAULT / CS_FATAL trace path to feed
    /// [`crate::trace::cs_fault_instruction_decode`].
    pub(crate) fn ringbuf_instructions_at_extract(&self, cs_extract: u64) -> (u64, [u8; 64], u32) {
        let vmap = self.ringbuf.vmap();
        let size = vmap.owner().size();
        if size == 0 || !size.is_power_of_two() {
            return (0, [0u8; 64], 0);
        }
        let Some(ringbuf_base) = self.ringbuf.kernel_va().map(|r| r.start) else {
            return (0, [0u8; 64], 0);
        };

        let mask = (size as u64).wrapping_sub(1);
        let start = (cs_extract & mask) as usize;
        let ringbuf_va = ringbuf_base.wrapping_add(cs_extract & mask);

        let mut bytes = [0u8; 64];
        // SAFETY: `vmap` owns a CPU mapping of the queue ringbuffer
        // of `size` bytes. Reads are masked into `0..size` via the
        // power-of-two wrap, aligned for `u8`, and the mapping is
        // shared with the GPU (volatile read).
        unsafe {
            let base = vmap.addr() as *const u8;
            for (i, slot) in bytes.iter_mut().enumerate() {
                let pos = ((start + i) as u64 & mask) as usize;
                *slot = core::ptr::read_volatile(base.add(pos));
            }
        }
        (ringbuf_va, bytes, 64)
    }

    /// Reads eight u64 ringbuffer words around `extract`, the four words
    /// immediately before it (at offsets -32, -24,
    /// -16, -8 from `extract`) followed by the four words at and ahead of
    /// `extract` (offsets 0, +8, +16, +24). All offsets are taken modulo the
    /// ringbuffer size so the window wraps correctly. Used by the MMU fault
    /// path to attach a ringbuf snapshot covering the instructions at
    /// CS_EXTRACT to the fault trace.
    pub(crate) fn ringbuf_window_around_extract(&self, extract: u64) -> [u64; 8] {
        let vmap = self.ringbuf.vmap();
        let size = vmap.owner().size();
        if size == 0 || !size.is_power_of_two() {
            return [0u64; 8];
        }
        // SAFETY: `vmap` owns a CPU mapping of the queue ringbuffer
        // and `size` matches the mapped object size.
        let bytes = unsafe { core::slice::from_raw_parts(vmap.addr() as *const u8, size) };

        let mask = (size as u64).wrapping_sub(1);
        let offsets: [i64; 8] = [-32, -24, -16, -8, 0, 8, 16, 24];
        let mut words = [0u64; 8];
        for (i, off) in offsets.iter().enumerate() {
            let start = ((extract as i64).wrapping_add(*off) as u64) & mask;
            let mut buf = [0u8; 8];
            for j in 0..8 {
                let pos = ((start + j) & mask) as usize;
                buf[j as usize] = bytes[pos];
            }
            words[i] = u64::from_le_bytes(buf);
        }
        words
    }

    /// Synchronizes the queue's `input.extract_init` from the firmware's
    /// current `output.extract` value.
    ///
    /// Must be called before staging `CS_REQ.state = Start` at CSG-bind
    /// time so the firmware sees a consistent `(insert, extract_init)`
    /// snapshot when it starts reading the per-queue ringbuf mailbox.
    pub(crate) fn sync_extract_init(&self) -> Result {
        let ringbuf_output = self.interfaces.read_output()?;
        self.interfaces.write_extract_init(ringbuf_output.extract)
    }

    /// Reads back the firmware-visible ringbuf mailbox pointers for tracing.
    /// Returns `(insert, extract, extract_init)` sampled from the queue
    /// interface BO. Intended to be called at CSG-bind time,
    /// after `sync_extract_init`, so `extract_init` reflects the
    /// `EXTRACT_INIT` value written for the slot at bind.
    pub(crate) fn ringbuf_state_for_trace(&self) -> Result<(u64, u64, u64)> {
        let input = self.interfaces.read_input()?;
        let output = self.interfaces.read_output()?;
        Ok((input.insert, output.extract, input.extract_init))
    }

    /// Builds the `CsActivateInputs` needed to program this queue's
    /// CS slot at CSG-bind time.
    ///
    /// `doorbell_id` is the per-CS doorbell index assigned by the
    /// caller (in practice `slot_idx + 1`).
    pub(crate) fn cs_activate_inputs(&self, doorbell_id: u32) -> Result<CsActivateInputs> {
        Ok(CsActivateInputs {
            ringbuf_base: self.ringbuf.kernel_va().ok_or(EINVAL)?.start,
            ringbuf_size: self.ringbuf.size() as u32,
            ringbuf_input_va: self.interfaces.input_va.start,
            ringbuf_output_va: self.interfaces.output_va.start,
            priority: self.priority,
            doorbell_id,
        })
    }

    /// Atomic snapshot of `(accumulated, in_flight_since)` for the
    /// timeout stage. The returned `since` is `Some(t)` when the queue
    /// is currently suspended off its CSG slot; `t` is the monotonic
    /// instant at which that suspend interval began. Reads `None` while
    /// `Self::stop_suspend_credit` is in effect.
    fn suspend_snapshot(&self) -> (Delta, Option<Instant<Monotonic>>) {
        let state = self.suspend_state.lock();
        (state.accumulated, state.since)
    }

    /// Returns the timeout start of the head with job counter `counter`. A
    /// new head starts its timeout at `now`, with `suspended` as its baseline.
    fn head_start(&self, counter: u64, now: Instant<Monotonic>, suspended: Delta) -> HeadClock {
        let mut head = self.head_clock.lock();
        match *head {
            Some(clock) if clock.counter == counter => clock,
            _ => *head.insert(HeadClock {
                counter,
                since: now,
                suspended,
            }),
        }
    }

    /// Returns how long the submit with job counter `counter` has waited for
    /// ring space, not counting the time the queue spent off its CSG slot, and
    /// whether the queue is off its slot. A new counter starts the wait.
    fn ring_wait_elapsed(&self, counter: u64) -> (Jiffies, bool) {
        let (accumulated, in_flight_since) = self.suspend_snapshot();
        let now = Instant::<Monotonic>::now();
        let mut suspended = accumulated;
        if let Some(start) = in_flight_since {
            suspended += now - start;
        }
        let clock = {
            let mut ring = self.ring_clock.lock();
            match *ring {
                Some(clock) if clock.counter == counter => clock,
                _ => *ring.insert(HeadClock {
                    counter,
                    since: now,
                    suspended,
                }),
            }
        };
        let waited = (now - clock.since) - (suspended - clock.suspended);
        let ms = u32::try_from(waited.as_millis().max(0)).unwrap_or(u32::MAX);
        (msecs_to_jiffies(ms), in_flight_since.is_some())
    }

    /// Marks the queue as suspended off its CSG slot.
    ///
    /// Records the current monotonic instant so a later
    /// `Self::resume_timeout` can fold the interval into
    /// `SuspendState::accumulated`. No-op when the queue is already
    /// suspended; this preserves the existing start time rather than
    /// restarting the interval.
    pub(super) fn suspend_timeout(&self) {
        let mut state = self.suspend_state.lock();
        let opened = state.since.is_none();
        if opened {
            state.since = Some(Instant::<Monotonic>::now());
        }
        drop(state);
        if opened {
            trace::queue_timeout_state(self.group_id(), self.cs_id, true);
        }
    }

    /// Marks the queue as resumed onto its CSG slot.
    ///
    /// Adds the time since the matching `Self::suspend_timeout` to
    /// `SuspendState::accumulated`. No-op if the queue is not
    /// currently suspended.
    pub(super) fn resume_timeout(&self) {
        let mut state = self.suspend_state.lock();
        let closed = if let Some(start) = state.since.take() {
            let elapsed = Instant::<Monotonic>::now() - start;
            state.accumulated += elapsed;
            true
        } else {
            false
        };
        drop(state);
        if closed {
            trace::queue_timeout_state(self.group_id(), self.cs_id, false);
        }
    }

    /// Stops crediting off-slot time against the queue's job deadlines.
    /// `Self::restart_suspend_credit` undoes it.
    pub(super) fn stop_suspend_credit(&self) {
        let mut state = self.suspend_state.lock();
        if let Some(start) = state.since.take() {
            state.accumulated += Instant::<Monotonic>::now() - start;
            state.credit_stopped = true;
        }
    }

    /// Restarts the off-slot interval `Self::stop_suspend_credit` ended.
    pub(super) fn restart_suspend_credit(&self) {
        let mut state = self.suspend_state.lock();
        if core::mem::take(&mut state.credit_stopped) {
            state.since = Some(Instant::<Monotonic>::now());
        }
    }
}

pub(super) struct TyrQueueOps {
    data: Arc<QueueData>,
}

impl TyrQueueOps {
    /// Cancels a job of a group that can no longer run.
    fn cancel_job(
        &self,
        job: &QueueJob,
        fence: DriverDmaFence<QueueFenceData, Published>,
    ) -> SubmitResult<QueueFenceData> {
        TyrDrmDeviceData::schedule_tick(&job.group.tdev);
        match self.data.signal_unpushed_fence(fence, ECANCELED) {
            Ok(()) => SubmitResult::Submitted,
            Err(fence) => SubmitResult::NoResources(fence),
        }
    }

    /// Fails the queue of `job` after a ring claim error.
    fn fail_queue(
        &self,
        job: &QueueJob,
        fence: DriverDmaFence<QueueFenceData, Published>,
        err: RingBufferError,
    ) -> SubmitResult<QueueFenceData> {
        let group = &job.group;
        group.with_locked_inner(|inner| inner.set_queue_fatal(job.queue_index));
        trace::queue_fatal_state(self.data.group_id(), self.data.cs_id, true);
        group.detach_and_terminate();
        match err {
            RingBufferError::Inconsistent { insert, extract } => pr_warn!(
                "queue {} has inconsistent ring pointers: insert={:#x}, extract={:#x}, pid={}, comm={}\n",
                job.queue_index.get(),
                insert,
                extract,
                group.task_pid(),
                group.task_comm()
            ),
            RingBufferError::Full | RingBufferError::Other => pr_warn!(
                "queue {} ring claim failed: pid={}, comm={}\n",
                job.queue_index.get(),
                group.task_pid(),
                group.task_comm()
            ),
        }
        self.cancel_job(job, fence)
    }

    /// Rechecks the ring space for `job` under the slot-manager mutex, so no
    /// `Queue::wake_ring_full` call is missed. On a full ring, requests an
    /// `EXTRACT_EVENT` while the group is active.
    fn request_ring_space(&self, job: &QueueJob) -> Result<(), RingBufferError> {
        let tdev = &job.group.tdev;
        let awake = tdev.pm_get_if_active();
        let _slots = tdev.csg_slot_manager.lock();

        let space = self.data.can_append(job.stream.len());
        let full = matches!(space, Err(RingBufferError::Full));
        self.data.ring_full.store(full, Relaxed);
        if !full {
            return space;
        }

        let csg_id = job
            .group
            .with_locked_inner(|inner| inner.csg_id.filter(|_| inner.state == State::Active));
        let (Some(_), Some(csg_id)) = (&awake, csg_id) else {
            return space;
        };
        arm_extract_event(&tdev.fw, csg_id, job.queue_index)?;
        space
    }

    /// Defers `job` until its ring has room. With no older job in flight, the
    /// wait times out the group after `JOB_TIMEOUT_MS`, not counting the time
    /// the queue spends off its CSG slot.
    fn wait_ring_space(
        &self,
        job: &JobRef<'_, QueueJob>,
        fence: DriverDmaFence<QueueFenceData, Published>,
    ) -> SubmitResult<QueueFenceData> {
        // The job in flight bounds the wait with its own timeout.
        if self.data.has_live_fence() {
            return SubmitResult::NoResources(fence);
        }

        let (elapsed, off_slot) = self.data.ring_wait_elapsed(job.counter);
        let timeout = msecs_to_jiffies(JOB_TIMEOUT_MS);
        if elapsed >= timeout {
            let group = &job.job.group;
            pr_warn!(
                "job timeout: pid={}, comm={}, seqno={}\n",
                group.task_pid(),
                group.task_comm(),
                job.counter
            );
            group.with_locked_inner(|inner| inner.mark_timedout());
            group.detach_and_terminate();
            return match self.data.signal_unpushed_fence(fence, ETIMEDOUT) {
                Ok(()) => SubmitResult::Submitted,
                Err(fence) => SubmitResult::NoResources(fence),
            };
        }

        // The rebind retries the submit.
        if off_slot {
            return SubmitResult::NoResources(fence);
        }
        SubmitResult::NoResourcesFor(fence, timeout - elapsed)
    }
}

/// Requests an `EXTRACT_EVENT` from CS `cs_id` of CSG slot `csg_id`, unless
/// one is pending.
fn arm_extract_event(fw: &Firmware, csg_id: usize, cs_id: QueueIdx) -> Result {
    let requested = fw.with_csg_mut(csg_id, |csg| {
        csg.cs_mut(cs_id.get())
            .ok_or(EINVAL)?
            .request_extract_event()
    })?;
    if requested {
        fw.with_csg_mut_ring_doorbell(csg_id, |csg| {
            csg.toggle_input_db_req(CsDbMask::from_raw(cs_id.bit()))
        })?;
    }
    Ok(())
}

impl QueueOps for TyrQueueOps {
    type Job = QueueJob;
    type FenceData = QueueFenceData;

    fn lock_classes() -> JobQueueLockClasses {
        JobQueueLockClasses {
            inbox: &TYR_QUEUE_INBOX_LOCK_CLASS,
            state: &TYR_QUEUE_STATE_LOCK_CLASS,
            work: &TYR_QUEUE_WORK_LOCK_CLASS,
            cleanup_work: &TYR_QUEUE_CLEANUP_WORK_LOCK_CLASS,
            stage_work: &TYR_QUEUE_STAGE_WORK_LOCK_CLASS,
            stage_timer: &TYR_QUEUE_STAGE_TIMER_LOCK_CLASS,
            driver_fence: &TYR_QUEUE_DRIVER_FENCE_LOCK_CLASS,
        }
    }

    fn submit(
        &self,
        job: &JobRef<'_, Self::Job>,
        fence: DriverDmaFence<Self::FenceData, Published>,
        _wq: &DmaFenceWorkqueue,
    ) -> Result<SubmitResult<Self::FenceData>> {
        trace::job_deps_satisfied(self.data.group_id(), self.data.cs_id, job.counter, 0);

        if !job.job.group.can_run() {
            return Ok(self.cancel_job(job.job, fence));
        }

        if job.job.stream.is_empty() {
            let Some(done_seqno) = job.job.done_seqno() else {
                fence.signal(Ok(()));
                return Ok(SubmitResult::Submitted);
            };
            return match self
                .data
                .push_submit_fence(job.job, done_seqno, 0..0, fence)
            {
                Ok(_) => Ok(SubmitResult::Submitted),
                Err(fence) => Ok(SubmitResult::NoResources(fence)),
            };
        }

        let mut space = self.data.can_append(job.job.stream.len());
        if matches!(space, Err(RingBufferError::Full)) {
            space = self.request_ring_space(job.job);
        }
        if let Err(err) = space {
            if matches!(err, RingBufferError::Full) {
                return Ok(self.wait_ring_space(job, fence));
            }
            return Ok(self.fail_queue(job.job, fence, err));
        }

        let ringbuf_range = match self.data.claim_ringbuf_range(&job.job.stream) {
            Ok(range) => range,
            Err(err) => return Ok(self.fail_queue(job.job, fence, err)),
        };

        let Some(done_seqno) = job.job.done_seqno() else {
            pr_warn_once!("queue job has no done seqno\n");
            if let Err(fence) = self.data.signal_unpushed_fence(fence, EINVAL) {
                return Ok(SubmitResult::NoResources(fence));
            }
            return Ok(SubmitResult::Submitted);
        };

        let pushed = self
            .data
            .push_submit_fence(job.job, done_seqno, ringbuf_range.clone(), fence);
        let profiling_slot = match pushed {
            Ok(slot) => slot,
            Err(fence) => return Ok(SubmitResult::NoResources(fence)),
        };

        if let Some(slot) = profiling_slot {
            self.data
                .relocate_profiling(job.job, ringbuf_range.end, slot);
        }

        if let Err(err) = self.data.commit_ringbuf_range(ringbuf_range.end) {
            pr_warn_once!("queue ring commit failed: {}\n", err.to_errno());
            self.data.fail_submit_fence(done_seqno, err);
            return Ok(SubmitResult::Submitted);
        }

        trace::job_submit(
            done_seqno,
            self.data.group_id(),
            self.data.group_uid(),
            self.data.cs_id,
            job.job.stream.len() as u32,
        );

        // `CsgSlotOps::activate` and `CsgSlotOps::evict` update `csg_id` and
        // the per-queue `doorbell_id` together under this lock, so a bound
        // group observed here keeps its doorbell for the whole kick. Ringing
        // outside the lock would race an eviction and fail the kick for
        // committed ringbuf bytes.
        //
        // Ring only while the device is runtime-active. When it is not, a
        // suspend is evicting the group and the rebind re-rings the
        // committed bytes.
        let group = &job.job.group;
        let awake = group.tdev.pm_get_if_active();
        let device_active = awake.is_some();
        let queue_index = job.job.queue_index;
        let resident = group.tdev.with_locked_scheduler(|sched| {
            let (active, kick_err, blocked, resume_tick) = group.with_locked_inner(|inner| {
                if inner.csg_id.is_none() || inner.state != State::Active {
                    return (false, Ok(()), false, false);
                }
                let group_idle = inner.is_idle();
                let blocked = inner.blocked_queues() & queue_index.bit() != 0;
                let queue_idle = inner.set_queue_idle(queue_index, false);
                let resume_tick = group_idle && queue_idle && !blocked;
                if awake.is_none() {
                    return (true, Ok(()), blocked, resume_tick);
                }
                let kick_res = self.data.kick();
                (true, kick_res, blocked, resume_tick)
            });
            if !active {
                return Ok(None);
            }
            kick_err?;
            if let Some(doorbell) = self.data.doorbell_id() {
                trace::queue_doorbell(self.data.group_id(), self.data.cs_id, doorbell as u32);
            }
            if device_active {
                self.data.resume_timeout();
            }
            if !blocked {
                // This path does not always schedule a tick, so record the busy
                // edge here.
                group.tdev.devfreq_data.devfreq_state.lock().mark_busy();
                if sched.pm_ref.is_none() {
                    sched.pm_ref = group.tdev.sched_pm_get();
                    trace::pm_usage(trace::PmUsageEvent::Acquire, sched.pm_ref.is_some());
                }
            }
            let tick = if resume_tick {
                sched.resident_submit_tick()
            } else {
                SubmitTick::None
            };
            Ok(Some(tick))
        });
        drop(awake);

        let resident = match resident {
            Ok(resident) => resident,
            Err(err) => {
                pr_warn_once!("queue doorbell kick failed: {}\n", err.to_errno());
                self.data.fail_submit_fence(done_seqno, err);
                return Ok(SubmitResult::Submitted);
            }
        };

        if let Some(tick) = resident {
            tick.dispatch(&group.tdev);
        } else {
            // A concurrent eviction requeues by live ring state, so the
            // bytes committed above are still kicked.
            let tick = match group.tdev.with_locked_scheduler(|sched| {
                let blocked = group.with_locked_inner(|inner| {
                    inner.set_queue_idle(queue_index, false);
                    inner.blocked_queues() & queue_index.bit() != 0
                });
                // The bind after the wait resolves kicks this queue.
                if blocked {
                    TyrDrmDeviceData::schedule_sync_upd(&group.tdev);
                    return Ok(SubmitTick::None);
                }
                sched.mark_group_runnable(group);
                Ok(sched.submit_tick(&group.tdev, group.priority))
            }) {
                Ok(tick) => tick,
                Err(err) => {
                    pr_warn_once!("queue group scheduling failed: {}\n", err.to_errno());
                    self.data.fail_submit_fence(done_seqno, err);
                    return Ok(SubmitResult::Submitted);
                }
            };
            tick.dispatch(&group.tdev);
        }

        Ok(SubmitResult::Submitted)
    }
}

/// Bounds an in-flight job by `JOB_TIMEOUT_MS` from when it becomes the
/// stage head, not counting time its queue spent suspended off a CSG slot.
/// A queue blocked on a sync wait gets no such credit when no queue in its
/// group is active.
struct QueueCompletionStage {
    data: Arc<QueueData>,
    timeout: Jiffies,
}

impl StageOps<TyrQueueOps> for QueueCompletionStage {
    fn process(&self, ctx: &StageContext<'_, TyrQueueOps>) -> StageAdvance {
        if ctx.submit_fence.is_signaled() {
            return StageAdvance::Advance;
        }

        match ctx.job.group.read_syncobj(ctx.job.queue_index.get()) {
            Ok(syncobj) => {
                self.data
                    .complete_submit_fences(&ctx.job.group, syncobj.seqno, syncobj.status)
            }
            Err(err) => {
                if let Some(done_seqno) = ctx.job.done_seqno() {
                    self.data.signal_submit_fence(done_seqno, Err(err));
                }
                return StageAdvance::TimedOut(err);
            }
        }

        if ctx.submit_fence.is_signaled() {
            return StageAdvance::Advance;
        }

        // Compute the suspend allowance under one lock acquire so the
        // in-flight interval and the accumulator are read atomically.
        let (accumulated, in_flight_since) = self.data.suspend_snapshot();
        let now = Instant::<Monotonic>::now();
        let mut suspended = accumulated;
        if let Some(start) = in_flight_since {
            suspended += now - start;
        }
        let head = self.data.head_start(ctx.counter, now, suspended);
        let allowance = suspended - head.suspended;
        let allowance_jiffies = msecs_to_jiffies(allowance.as_millis().max(0) as u32);

        let elapsed_ms = (now - head.since).as_millis().max(0) as u32;
        let elapsed = msecs_to_jiffies(elapsed_ms);
        let adjusted_elapsed = elapsed.saturating_sub(allowance_jiffies);
        let allowance_ms = allowance.as_millis().max(0) as u32;
        let faulted = adjusted_elapsed >= self.timeout;
        trace::deadline_check(
            self.data.group_id(),
            self.data.cs_id,
            elapsed_ms,
            allowance_ms,
            faulted,
        );

        if adjusted_elapsed >= self.timeout {
            pr_warn!(
                "job timeout: pid={}, comm={}, seqno={}\n",
                ctx.job.group.task_pid(),
                ctx.job.group.task_comm(),
                ctx.counter
            );
            trace::group_timedout(self.data.group_id());
            ctx.job
                .group
                .with_locked_inner(|inner| inner.mark_timedout());
            ctx.job.group.detach_and_terminate();
            return StageAdvance::TimedOut(ETIMEDOUT);
        }

        // The remaining budget stays the same while the queue is off its CSG
        // slot, and `Scheduler::sync_csg_slot_state` wakes the pipeline once it
        // is back.
        if in_flight_since.is_some() {
            return StageAdvance::Wait;
        }

        // Wake at the remaining deadline. The submit fence's
        // progress callback (registered by the framework's
        // `process_exec`) will wake the pipeline earlier when
        // `Scheduler::process_fw_events` signals the fence in response
        // to a sync-update IRQ; this `WaitFor` is just the
        // worst-case bound for actually faulting the job.
        StageAdvance::WaitFor(self.timeout - adjusted_elapsed)
    }

    fn teardown(&self, job: &QueueJob, _counter: u64) {
        if let Some(done_seqno) = job.done_seqno() {
            self.data.signal_submit_fence(done_seqno, Err(ECANCELED));
        }
    }
}

pub(super) type PreparedQueueJob = PreparedJob<TyrQueueOps>;

/// A minimal hardware queue object owned by a scheduling group.
pub(crate) struct Queue {
    data: Arc<QueueData>,
    job_queue: JobQueue<TyrQueueOps>,
}

impl Queue {
    pub(crate) fn new(
        tdev: &TyrDrmDevice,
        queue_args: &QueueCreate,
        vm: Arc<Vm>,
        cs_id: u32,
    ) -> Result<Self> {
        let flags = VmMapFlags::from(VmFlag::Noexec) | VmMapFlags::from(VmFlag::Uncached);
        let ringbuf = gem::new_kernel_object(
            tdev,
            &vm,
            queue_args.ringbuf_size() as usize,
            flags,
            tdev.coherent,
            GFP_KERNEL_ACCOUNT,
        )?;
        let iface_mem = tdev.fw.alloc_queue_mem(tdev, GFP_KERNEL_ACCOUNT)?;
        let interfaces = Interfaces::new(iface_mem)?;

        let max_jobs = queue_args.ringbuf_size() as usize / WRAPPER_RINGBUF_BYTES;
        let pending_fence_vec = KVec::with_capacity(max_jobs, GFP_KERNEL)?;

        // One profiling slot per pending submit fence, so a slot is not reused
        // before its sample is read.
        let profiling_slot_count = u32::try_from(pending_fence_vec.capacity())?;
        let profiling_slots = gem::new_kernel_object(
            tdev,
            &vm,
            profiling_slot_count as usize * size_of::<super::job::JobProfilingData>(),
            flags,
            tdev.coherent,
            GFP_KERNEL_ACCOUNT,
        )?;

        let data = Arc::pin_init(
            pin_init!(QueueData {
                priority: queue_args.priority(),
                cs_id,
                group_id: AtomicU64::new(0),
                group_uid: AtomicU64::new(0),
                ringbuf,
                interfaces,
                doorbell_id: Atomic::new(UNASSIGNED_DOORBELL_ID),
                ring_full: Atomic::new(false),
                next_seqno: Atomic::new(0),
                profiling_slots,
                profiling_slot_count,
                iomem: tdev.iomem.clone(),
                pending_submit_fences <- new_spinlock!(PendingFences {
                    vec: pending_fence_vec,
                    head: 0,
                    next_profiling_slot: 0,
                    fault: None,
                }),
                last_job_fence <- new_mutex!(None),
                syncwait <- new_mutex!(SyncWait::default()),
                suspend_state <- new_mutex!(SuspendState {
                    since: Some(Instant::<Monotonic>::now()),
                    accumulated: Delta::ZERO,
                    credit_stopped: false,
                }),
                head_clock <- new_spinlock!(None),
                ring_clock <- new_spinlock!(None),
            }),
            GFP_KERNEL,
        )?;

        let pipeline = PipelineBuilder::new()
            .add_stage(QueueCompletionStage {
                data: data.clone(),
                timeout: msecs_to_jiffies(JOB_TIMEOUT_MS),
            })?
            .set_serial_execution();
        let job_queue = JobQueue::new(
            TyrQueueOps { data: data.clone() },
            tdev.wq.clone(),
            tdev.wq.clone(),
            pipeline,
        )?;

        Ok(Self { data, job_queue })
    }

    pub(super) fn prepare_job(
        &self,
        job: QueueJob,
        deps: &[ARef<PublicDmaFence>],
        extra_dep_capacity: usize,
    ) -> Result<PreparedQueueJob> {
        self.job_queue
            .prepare(job, deps, extra_dep_capacity, QueueFenceData)
    }

    pub(super) fn commit_job(&self, prepared: PreparedQueueJob) -> ARef<PublicDmaFence> {
        let fence = self.job_queue.commit(prepared);
        *self.data.last_job_fence.lock() = Some(fence.clone());
        fence
    }

    /// Returns the fence of the last committed job.
    pub(super) fn last_job_fence(&self) -> Option<ARef<PublicDmaFence>> {
        self.data.last_job_fence.lock().clone()
    }

    /// Stops the pipeline from handing any further job to the
    /// firmware and from failing one. Jobs keep resolving their
    /// dependencies and pile up in front of the exec stage, and the
    /// per-job deadline stops being evaluated until the unpark.
    pub(crate) fn park(&self) {
        self.job_queue.park();
    }

    /// Releases a park and rechecks the pipeline, so jobs that piled
    /// up behind it are submitted without waiting for another event.
    pub(crate) fn unpark(&self) {
        self.job_queue.unpark();
    }

    /// Rechecks the pipeline, so the completion stage arms its timer again
    /// after `QueueData::resume_timeout`.
    pub(crate) fn wake(&self) {
        self.job_queue.wake();
    }

    /// Schedules a retry of a submit that found the ring full. The caller
    /// must hold the slot-manager mutex.
    pub(crate) fn wake_ring_full(&self) {
        if self.data.ring_full.xchg(false, Relaxed) {
            self.job_queue.wake();
        }
    }

    /// Returns whether a submit waits for ring space. The caller must hold
    /// the slot-manager mutex.
    pub(crate) fn ring_full(&self) -> bool {
        self.data.ring_full.load(Relaxed)
    }

    /// Signals every pending submit fence with `err`.
    ///
    /// The caller must have made the group unrunnable first, so the jobs
    /// left in the pipeline fail at submit.
    pub(crate) fn cancel(&self, err: Error) {
        self.job_queue.park();
        self.data.signal_submit_fences_up_to(u64::MAX, Err(err));
        self.job_queue.unpark();
    }

    /// Retires every job left in the pipeline and refuses later commits.
    ///
    /// Waits for the last committed job first, so a job committed before the
    /// drain is not canceled before its dependencies signal. Waits on
    /// fences, so it must not be called from a dma-fence signalling section.
    pub(crate) fn drain(&self) {
        let last = self.data.last_job_fence.lock().clone();
        if let Some(fence) = last {
            wait_for_fence(&fence);
        }
        self.job_queue.cancel_all();
    }
}

/// Waits for `fence` to signal, in `JOB_TIMEOUT_MS` steps so the wait does
/// not trip the hung-task detector.
pub(crate) fn wait_for_fence(fence: &PublicDmaFence) {
    let step = msecs_to_jiffies(JOB_TIMEOUT_MS);
    while let Ok(FenceWaitResult::TimedOut) = fence.wait_timeout(step) {
        pr_warn_once!("still waiting for job dependencies during teardown\n");
    }
}

impl Deref for Queue {
    type Target = QueueData;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

#[allow(dead_code)]
#[repr(C)]
pub(super) struct RingBufferInput {
    insert: u64,
    extract_init: u64,
}

#[allow(dead_code)]
#[repr(C)]
pub(super) struct RingBufferOutput {
    extract: u64,
    active: u32,
}

/// Failure to claim ring buffer space for a job.
pub(super) enum RingBufferError {
    /// The ring has no room for the job yet.
    Full,
    /// `EXTRACT` is past `INSERT` or more than the ring capacity behind it.
    Inconsistent { insert: u64, extract: u64 },
    /// Any other failure.
    Other,
}

impl From<Error> for RingBufferError {
    fn from(_: Error) -> Self {
        Self::Other
    }
}

pub(crate) struct Interfaces {
    mem: Arc<gem::MappedBo>,
    #[allow(dead_code)]
    pub(super) input_va: Range<u64>,
    #[allow(dead_code)]
    pub(super) output_va: Range<u64>,
    input_offset: usize,
    output_offset: usize,
}

impl Interfaces {
    fn new(mem: Arc<gem::MappedBo>) -> Result<Self> {
        let input_va = mem.kernel_va().ok_or(EINVAL)?;
        let output_start = input_va.start + SZ_4K as u64;
        let output_va = output_start..(output_start + SZ_4K as u64);

        Ok(Self {
            mem,
            input_va,
            output_va,
            input_offset: 0,
            output_offset: SZ_4K,
        })
    }

    pub(super) fn mem_size(&self) -> usize {
        self.mem.size()
    }

    #[allow(dead_code)]
    pub(super) fn read_input(&self) -> Result<RingBufferInput> {
        let vmap = self.mem.vmap();
        // SAFETY: `input_offset` selects the queue input structure inside the
        // writable CPU mapping owned by `mem`.
        let input = unsafe {
            (vmap.addr() as *mut u8)
                .add(self.input_offset)
                .cast::<RingBufferInput>()
                .read_volatile()
        };

        Ok(input)
    }

    pub(super) fn write_insert(&self, insert: u64) -> Result {
        let vmap = self.mem.vmap();
        let input =
            vmap.addr().checked_add(self.input_offset).ok_or(EINVAL)? as *mut RingBufferInput;

        // SAFETY: `input` points at the queue input structure inside the
        // writable CPU mapping owned by `mem`. `addr_of_mut!` projects to the
        // `insert` field without forming a reference to the mapped page.
        unsafe { core::ptr::addr_of_mut!((*input).insert).write_volatile(insert) };

        Ok(())
    }

    pub(super) fn write_extract_init(&self, extract_init: u64) -> Result {
        let vmap = self.mem.vmap();
        let input =
            vmap.addr().checked_add(self.input_offset).ok_or(EINVAL)? as *mut RingBufferInput;

        // SAFETY: `input` points at the queue input structure inside the
        // writable CPU mapping owned by `mem`. `addr_of_mut!` projects to the
        // `extract_init` field without forming a reference to the mapped page.
        unsafe { core::ptr::addr_of_mut!((*input).extract_init).write_volatile(extract_init) };

        Ok(())
    }

    #[allow(dead_code)]
    pub(super) fn read_output(&self) -> Result<RingBufferOutput> {
        let vmap = self.mem.vmap();
        // SAFETY: `output_offset` selects the queue output structure inside the
        // writable CPU mapping owned by `mem`.
        let output = unsafe {
            (vmap.addr() as *mut u8)
                .add(self.output_offset)
                .cast::<RingBufferOutput>()
                .read_volatile()
        };

        Ok(output)
    }
}
