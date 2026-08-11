// SPDX-License-Identifier: GPL-2.0 or MIT

//! MMU fault reporting.
//!
//! This module decodes per-address-space MMU fault status and address registers
//! into human-readable error reports. Keeping the decoding here lets the MMU IRQ
//! path report faults without forcing the top-level MMU or driver code to know
//! the raw register layout.

use kernel::{
    io::{
        register::Array,
        Io, //
    },
    prelude::*,
    str::CStr,
    time::Delta, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice, //
    },
    heap,
    regs::{
        mmu_control::mmu_as_control,
        MAX_AS, //
    },
    sched::Scheduler,
    trace,
    vm::VaClass, //
};

const EXCEPTION_MAP: &[(u32, &CStr)] = &[
    (0x00, c"OK"),
    (0x04, c"TERMINATED"),
    (0x05, c"KABOOM"),
    (0x06, c"EUREKA"),
    (0x08, c"ACTIVE"),
    (0x0f, c"CS_RES_TERM"),
    (0x3f, c"MAX_NON_FAULT"),
    (0x40, c"CS_CONFIG_FAULT"),
    (0x41, c"CS_UNRECOVERABLE"),
    (0x44, c"CS_ENDPOINT_FAULT"),
    (0x48, c"CS_BUS_FAULT"),
    (0x49, c"CS_INSTR_INVALID"),
    (0x4a, c"CS_CALL_STACK_OVERFLOW"),
    (0x4b, c"CS_INHERIT_FAULT"),
    (0x50, c"INSTR_INVALID_PC"),
    (0x51, c"INSTR_INVALID_ENC"),
    (0x55, c"INSTR_BARRIER_FAULT"),
    (0x58, c"DATA_INVALID_FAULT"),
    (0x59, c"TILE_RANGE_FAULT"),
    (0x5a, c"ADDR_RANGE_FAULT"),
    (0x5b, c"IMPRECISE_FAULT"),
    (0x60, c"OOM"),
    (0x68, c"CSF_FW_INTERNAL_ERROR"),
    (0x69, c"CSF_RES_EVICTION_TIMEOUT"),
    (0x80, c"GPU_BUS_FAULT"),
    (0x88, c"GPU_SHAREABILITY_FAULT"),
    (0x89, c"SYS_SHAREABILITY_FAULT"),
    (0x8a, c"GPU_CACHEABILITY_FAULT"),
    (0xc0, c"TRANSLATION_FAULT_0"),
    (0xc1, c"TRANSLATION_FAULT_1"),
    (0xc2, c"TRANSLATION_FAULT_2"),
    (0xc3, c"TRANSLATION_FAULT_3"),
    (0xc4, c"TRANSLATION_FAULT_4"),
    (0xc8, c"PERM_FAULT_0"),
    (0xc9, c"PERM_FAULT_1"),
    (0xca, c"PERM_FAULT_2"),
    (0xcb, c"PERM_FAULT_3"),
    (0xd9, c"ACCESS_FLAG_1"),
    (0xda, c"ACCESS_FLAG_2"),
    (0xdb, c"ACCESS_FLAG_3"),
    (0xe0, c"ADDR_SIZE_FAULT_IN"),
    (0xe4, c"ADDR_SIZE_FAULT_OUT0"),
    (0xe5, c"ADDR_SIZE_FAULT_OUT1"),
    (0xe6, c"ADDR_SIZE_FAULT_OUT2"),
    (0xe7, c"ADDR_SIZE_FAULT_OUT3"),
    (0xe8, c"MEM_ATTR_FAULT_0"),
    (0xe9, c"MEM_ATTR_FAULT_1"),
    (0xea, c"MEM_ATTR_FAULT_2"),
    (0xeb, c"MEM_ATTR_FAULT_3"),
];

pub(crate) fn get_exception_name(code: u32) -> &'static CStr {
    for &(exception_code, name) in EXCEPTION_MAP {
        if exception_code == code {
            return name;
        }
    }

    c"UNKNOWN"
}

fn access_type_name(fault_status: u32) -> &'static str {
    match (fault_status >> 8) & 0x3 {
        0 => "ATOMIC",
        1 => "EXECUTE",
        2 => "READ",
        3 => "WRITE",
        _ => "UNKNOWN",
    }
}

/// Per-AS fault snapshot captured before and during the `as_manager` lock
/// so post-lock diagnostics run without re-acquiring `as_manager`.
#[derive(Copy, Clone)]
pub(super) struct DecodedFault {
    pub(super) addr: u64,
    pub(super) group_id: u64,
    pub(super) group_uid: u64,
    pub(super) fault_status_raw: u32,
    pub(super) csg_id: u32,
}

impl DecodedFault {
    pub(super) const EMPTY: Self = Self {
        addr: 0,
        group_id: u64::MAX,
        group_uid: u64::MAX,
        fault_status_raw: 0,
        csg_id: u32::MAX,
    };
}

/// Snapshot of the kernel-visible ringbuffer state for both command
/// streams of the group bound to a faulting AS slot, returned by
/// [`read_cs_ringbuf_ptrs`].
struct CsRingbufSnapshot {
    cs0_insert: u64,
    cs0_extract: u64,
    cs1_insert: u64,
    cs1_extract: u64,
    /// Eight u64 ringbuffer words around `cs0_extract`, all zero when
    /// no kernel mapping for the cs0 ringbuf was available. See
    /// [`crate::sched::queue::Queue::ringbuf_window_around_extract`].
    ringbuf_words: [u64; 8],
}

impl CsRingbufSnapshot {
    const EMPTY: Self = Self {
        cs0_insert: 0,
        cs0_extract: 0,
        cs1_insert: 0,
        cs1_extract: 0,
        ringbuf_words: [0u64; 8],
    };
}

/// Returns the ringbuffer cursors and an EXTRACT-centered ringbuf
/// snapshot for the group with `group_uid` currently bound to `csg_id`,
/// or all zeros when the slot is unbound, recycled, or unreadable.
fn read_cs_ringbuf_ptrs(tdev: &TyrDrmDevice, csg_id: usize, group_uid: u64) -> CsRingbufSnapshot {
    let csg_slot_manager = tdev.csg_slot_manager.lock();
    let Some(slot_data) = csg_slot_manager.slot_data(csg_id) else {
        return CsRingbufSnapshot::EMPTY;
    };
    if slot_data.group().uid() != group_uid {
        return CsRingbufSnapshot::EMPTY;
    }
    let queues = &slot_data.group().queues;
    let cs0 = queues.first();
    let (cs0_insert, cs0_extract) = cs0.and_then(|q| q.ringbuf_ptrs().ok()).unwrap_or((0, 0));
    let (cs1_insert, cs1_extract) = queues
        .get(1)
        .and_then(|q| q.ringbuf_ptrs().ok())
        .unwrap_or((0, 0));
    let ringbuf_words = cs0
        .map(|q| q.ringbuf_window_around_extract(cs0_extract))
        .unwrap_or([0u64; 8]);
    CsRingbufSnapshot {
        cs0_insert,
        cs0_extract,
        cs1_insert,
        cs1_extract,
        ringbuf_words,
    }
}

/// Reports where `addr` sits in the mapping tree of the VM used by the
/// group bound to the faulting AS slot. Returns whether a mapping covers
/// it, reporting an unknown mapping state as false.
fn report_fault_va(tdev: &TyrDrmDevice, csg_id: u32, group_uid: u64, addr: u64) -> bool {
    if csg_id == u32::MAX {
        pr_info!("fault VA 0x{:016X}: no group bound, VM unknown\n", addr);
        return false;
    }

    let Some(vm) = Scheduler::vm_for_csg(tdev, csg_id as usize, group_uid) else {
        pr_info!("fault VA 0x{:016X}: group gone, VM unknown\n", addr);
        return false;
    };

    match vm.try_classify_va(addr) {
        Err(()) => {
            pr_info!("fault VA 0x{:016X}: gpuvm busy, not classified\n", addr);
            false
        }
        Ok(VaClass::Mapped { map, bo_offset }) => {
            pr_info!(
                "fault VA 0x{:016X} is mapped: mapping 0x{:016X} size 0x{:X}, \
                BO base 0x{:016X} size 0x{:X} offset 0x{:X}\n",
                addr,
                map.va,
                map.size,
                map.bo_va_base,
                map.bo_size,
                bo_offset,
            );
            true
        }
        Ok(VaClass::Unmapped { below, above }) => {
            pr_info!("fault VA 0x{:016X} is not mapped\n", addr);
            match below {
                Some(m) => pr_info!("  nearest below: 0x{:016X} size 0x{:X}\n", m.va, m.size),
                None => pr_info!("  nearest below: none\n"),
            }
            match above {
                Some(m) => pr_info!("  nearest above: 0x{:016X} size 0x{:X}\n", m.va, m.size),
                None => pr_info!("  nearest above: none\n"),
            }
            false
        }
    }
}

/// High bits a fault address is retried without, one at a time. A chunk
/// address comes from the kernel window at the top of the VA space and
/// carries neither bit, so a ledger hit is strong evidence. User
/// mappings can carry both, so a mapping hit is not.
const CANDIDATE_BITS: [u32; 2] = [36, 37];

/// Name for the object a retry resolved to, for the fault report line.
fn probe_result_name(result: trace::FaultBitProbeResult) -> &'static str {
    match result {
        trace::FaultBitProbeResult::Miss => "nothing",
        trace::FaultBitProbeResult::LiveChunk => "LIVE heap chunk",
        trace::FaultBitProbeResult::FreedChunk => "freed heap chunk",
        trace::FaultBitProbeResult::Mapped => "mapping",
    }
}

/// Retries the chunk ledger and the mapping tree with each of
/// `CANDIDATE_BITS` cleared from `addr`, reporting the first bit that
/// resolves. An address that carries a candidate bit but matches nothing
/// gets an explicit miss record; one that carries neither gets no record
/// at all.
///
/// Costs one ledger scan and one mapping lookup per candidate bit.
///
/// Downstream-only debug aid; not for upstream.
fn probe_injected_bits(
    tdev: &TyrDrmDevice,
    csg_id: u32,
    group_uid: u64,
    pool: &heap::Pool,
    addr: u64,
) {
    if !CANDIDATE_BITS
        .into_iter()
        .any(|bit| addr & (1u64 << bit) != 0)
    {
        return;
    }

    let vm = Scheduler::vm_for_csg(tdev, csg_id as usize, group_uid);

    for bit in CANDIDATE_BITS {
        let mask = 1u64 << bit;
        if addr & mask == 0 {
            continue;
        }

        let masked = addr & !mask;
        let hit = match pool.lookup_chunk_va(masked) {
            Some(record) if record.free.is_some() => {
                Some((record.va, trace::FaultBitProbeResult::FreedChunk))
            }
            Some(record) => Some((record.va, trace::FaultBitProbeResult::LiveChunk)),
            None => vm
                .as_ref()
                .and_then(|vm| vm.try_classify_va(masked).ok())
                .and_then(|class| match class {
                    VaClass::Mapped { map, .. } => {
                        Some((map.va, trace::FaultBitProbeResult::Mapped))
                    }
                    VaClass::Unmapped { .. } => None,
                }),
        };

        let Some((base, result)) = hit else {
            continue;
        };

        pr_err!(
            "fault VA 0x{:016X}: clearing bit {} gives 0x{:016X}, in {} 0x{:016X} offset 0x{:X}\n",
            addr,
            bit,
            masked,
            probe_result_name(result),
            base,
            masked - base,
        );
        trace::fault_va_bit_probe(addr, mask, masked, base, masked - base, result);
        return;
    }

    pr_err!("fault VA 0x{:016X}: no injected bit resolves it\n", addr);
    trace::fault_va_bit_probe(addr, 0, 0, 0, 0, trace::FaultBitProbeResult::Miss);
}

/// Reports the tiler-heap chunk the faulting address belonged to, if
/// the pool of the group bound to the faulting AS slot still has a
/// record of one, followed by the current state of that pool's heaps.
/// An address that `mapped` reports outside every mapping and that no
/// chunk record covers is handed to `probe_injected_bits`.
fn report_heap_for_fault(
    tdev: &TyrDrmDevice,
    csg_id: u32,
    group_uid: u64,
    addr: u64,
    mapped: bool,
) {
    if csg_id == u32::MAX {
        return;
    }

    let Some(pool) = Scheduler::heap_pool_for_csg(tdev, csg_id as usize, group_uid) else {
        pr_info!(
            "fault VA 0x{:016X}: no heap pool, or its lock is contended\n",
            addr
        );
        return;
    };

    match pool.lookup_chunk_va(addr) {
        None => {
            pr_err!("fault VA 0x{:016X}: in no recorded heap chunk\n", addr);
            if !mapped {
                probe_injected_bits(tdev, csg_id, group_uid, &pool, addr);
            }
        }
        Some(record) => {
            let (state, age) = match record.free {
                Some(free) => ("freed", free.elapsed()),
                None => (
                    "LIVE, allocated",
                    record.alloc.map_or(Delta::ZERO, |a| a.elapsed()),
                ),
            };
            pr_err!(
                "fault VA 0x{:016X} in heap chunk 0x{:016X} size 0x{:X}, {} {}us ago\n",
                addr,
                record.va,
                record.size,
                state,
                age.as_micros_ceil(),
            );
        }
    }

    pool.dump_for_log();
}

pub(super) fn decode_faults(
    tdev: &TyrDrmDevice,
    status: u32,
    io: &IoMem<'_>,
    out: &mut [DecodedFault; MAX_AS],
) -> Result {
    let faulted = status | (status >> 16);

    for (as_index, slot) in out.iter_mut().enumerate() {
        if faulted & (1u32 << as_index) == 0 {
            continue;
        }

        let fault_status_reg = mmu_as_control::FAULTSTATUS::try_at(as_index).ok_or(EINVAL)?;
        let fault_addr_lo_reg = mmu_as_control::FAULTADDRESS_LO::try_at(as_index).ok_or(EINVAL)?;
        let fault_addr_hi_reg = mmu_as_control::FAULTADDRESS_HI::try_at(as_index).ok_or(EINVAL)?;

        let fault_status_raw = io.read(fault_status_reg).into_raw();
        let addr_lo = io.read(fault_addr_lo_reg).into_raw();
        let addr_hi = io.read(fault_addr_hi_reg).into_raw();
        let addr = u64::from(addr_lo) | (u64::from(addr_hi) << 32);

        slot.addr = addr;
        slot.fault_status_raw = fault_status_raw;

        let exception_type = fault_status_raw & 0xff;
        let access_type = (fault_status_raw >> 8) & 0x3;
        let source_id = fault_status_raw >> 16;

        let decoded_status = if fault_status_raw & (1 << 10) != 0 {
            "DECODER FAULT"
        } else {
            "SLAVE FAULT"
        };

        dev_err!(
            tdev.as_ref(),
            "Unhandled Page fault in AS{} at VA 0x{:016X}\n\
                raw fault status: 0x{:X}\n\
                decoded fault status: {}\n\
                exception type 0x{:X}: {}\n\
                access type 0x{:X}: {}\n\
                source id 0x{:X}\n",
            as_index,
            addr,
            fault_status_raw,
            decoded_status,
            exception_type,
            get_exception_name(exception_type),
            access_type,
            access_type_name(fault_status_raw),
            source_id,
        );
    }

    Ok(())
}

/// Runs post-lock fault tracepoints and diagnostics for every slot set in
/// `fault_bits`.
///
/// Called by `MmuIrq::handle` after releasing `as_manager` so diagnostic
/// snapshots never take locks ahead of `unhandled_fault` and `disable_vm`.
#[inline(never)]
pub(super) fn report_decoded_faults(
    tdev: &TyrDrmDevice,
    fault_bits: u32,
    faults: &[DecodedFault; MAX_AS],
) {
    let trace_fault = trace::mmu_fault_enabled();
    let dump_heap = trace::heap_event_enabled();

    for (as_index, fault) in faults.iter().enumerate() {
        if fault_bits & (1u32 << as_index) == 0 {
            continue;
        }

        if trace_fault {
            let exception_type = fault.fault_status_raw & 0xff;
            let access_type = (fault.fault_status_raw >> 8) & 0x3;
            let source_id = fault.fault_status_raw >> 16;
            let snapshot = if fault.csg_id == u32::MAX {
                CsRingbufSnapshot::EMPTY
            } else {
                read_cs_ringbuf_ptrs(tdev, fault.csg_id as usize, fault.group_uid)
            };

            trace::mmu_fault(
                as_index as u32,
                fault.addr,
                fault.fault_status_raw,
                exception_type,
                access_type,
                source_id,
                fault.group_id,
                fault.group_uid,
                fault.csg_id,
                snapshot.cs0_insert,
                snapshot.cs0_extract,
                snapshot.cs1_insert,
                snapshot.cs1_extract,
                snapshot.ringbuf_words,
            );
        }

        if dump_heap && fault.csg_id != u32::MAX {
            Scheduler::dump_heap_for_csg(
                tdev,
                fault.csg_id as usize,
                fault.group_uid,
                trace::HeapDumpTrigger::MmuFault,
            );
        }

        let mapped = report_fault_va(tdev, fault.csg_id, fault.group_uid, fault.addr);
        report_heap_for_fault(tdev, fault.csg_id, fault.group_uid, fault.addr, mapped);
    }
}
