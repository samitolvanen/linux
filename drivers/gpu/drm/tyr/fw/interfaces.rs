// SPDX-License-Identifier: GPL-2.0 or MIT

//! Shared CSF firmware interface definitions and low-level access helpers.
//!
//! For abbreviation definitions (CEU, CS, CSF, CSG, CSHW, GLB, JASID, MCU, MMU), see the top-level
//! module documentation in [`crate::regs`].
//!
//! # Interface Overview
//!
//! Tyr interacts with the CSF firmware running on the MCU through shared memory
//! interfaces. The CSF manages job submission via a hierarchy of:
//! - **GLB**: Global interface - controls operations common to all CSs
//! - **CSG**: Command Stream Groups - groups of related command streams
//! - **CS**: Command Streams - individual sequences of GPU commands
//!
//! ```
//! ┌──────────────────────────────────────────┐
//! │ GPU                                      │
//! │ ┌─────┐ ┌──────────────────────────────┐ │
//! │ │ MMU │ │  CSF                         │ │
//! │ └─────┘ │ ┌────────────┐ ┌─────┐       │ │
//! │         │ │ CSHW (CEU) │ │ MCU │       │ │
//! │         │ └────────────┘ └─────┘       │ │
//! └─────────┼──────────────────────────────┼─┘
//!           │ ┌──────────────────────────┐ │
//!           │ │ Shared Memory            │ │
//!           │ │ ┌────────┐ ┌────┐ ┌────┐ │ │
//!           │ │ │  CSG0  │ │GLB │ │ FW │ │ │
//!           │ │ │ ┌────┐ │ └────┘ └────┘ │ │
//!           │ │ │ │CS0 │ │               │ │
//!           │ │ │ └────┘ │               │ │
//!           │ │ └────────┘               │ │
//!           │ └──────────────────────────┘ │
//!           └──────────────┬───────────────┘
//!                          │
//!                      ┌───┴───┐
//!                      │  Tyr  │
//!                      └───────┘
//! ```
//!

use crate::fw::region::{
    CsControl,
    CsInput,
    CsOutput,
    CsgControl,
    CsgInput,
    CsgOutput,
    FwRegion,
    GlbControl,
    GlbInput,
    GlbOutput, //
};

// Nominally tagged base types for the nine CSF firmware interface blocks.
pub(in crate::fw) type GlbControlBlock = FwRegion<GlbControl, { glb::GLB_CONTROL_BLOCK_SIZE }>;
pub(in crate::fw) type GlbInputBlock = FwRegion<GlbInput, { glb::GLB_INPUT_BLOCK_SIZE }, 8>;
pub(in crate::fw) type GlbOutputBlock = FwRegion<GlbOutput, { glb::GLB_OUTPUT_BLOCK_SIZE }>;
pub(in crate::fw) type CsgControlBlock = FwRegion<CsgControl, { csg::CSG_CONTROL_BLOCK_SIZE }>;
pub(in crate::fw) type CsgInputBlock = FwRegion<CsgInput, { csg::CSG_INPUT_BLOCK_SIZE }, 8>;
pub(in crate::fw) type CsgOutputBlock = FwRegion<CsgOutput, { csg::CSG_OUTPUT_BLOCK_SIZE }>;
pub(in crate::fw) type CsControlBlock = FwRegion<CsControl, { cs::CS_CONTROL_BLOCK_SIZE }>;
pub(in crate::fw) type CsInputBlock = FwRegion<CsInput, { cs::CS_KERNEL_INPUT_BLOCK_SIZE }, 8>;
pub(in crate::fw) type CsOutputBlock = FwRegion<CsOutput, { cs::CS_KERNEL_OUTPUT_BLOCK_SIZE }, 8>;

// Re-exports visible to the firmware module only. Most CSF interface
// bitfields and helpers stay confined to `crate::fw::*`.
pub(in crate::fw) use self::{
    cs::{
        control::{
            STREAM_FEATURES,
            STREAM_INPUT_VA,
            STREAM_OUTPUT_VA, //
        },
        input::{
            CS_ACK_IRQ_MASK,
            CS_BASE,
            CS_CONFIG,
            CS_REQ,
            CS_SIZE,
            CS_TILER_HEAP_END,
            CS_TILER_HEAP_START,
            CS_USER_INPUT,
            CS_USER_OUTPUT, //
        },
        output::{
            CS_ACK,
            CS_HEAP_ADDRESS,
            CS_HEAP_FRAG_END,
            CS_HEAP_VT_END,
            CS_HEAP_VT_START,
            CS_STATUS_BLOCKED_REASON,
            CS_STATUS_REQ_RESOURCE,
            CS_STATUS_SCOREBOARDS,
            CS_STATUS_WAIT,
            CS_STATUS_WAIT_SYNC_POINTER,
            CS_STATUS_WAIT_SYNC_VALUE,
            CS_STATUS_WAIT_SYNC_VALUE_HI, //
        },
        CS_CONTROL_BLOCK_SIZE, //
    },
    csg::{
        control::{
            GROUP_FEATURES,
            GROUP_INPUT_VA,
            GROUP_OUTPUT_VA,
            GROUP_PROTM_SUSPEND_SIZE,
            GROUP_STREAM_NUM,
            GROUP_STREAM_STRIDE,
            GROUP_SUSPEND_SIZE, //
        },
        input::{
            CSG_ACK_IRQ_MASK,
            CSG_ALLOW_COMPUTE,
            CSG_ALLOW_FRAGMENT,
            CSG_ALLOW_OTHER,
            CSG_DB_REQ,
            CSG_EP_REQ2,
            CSG_IRQ_ACK,
            CSG_PROTM_SUSPEND_BUF,
            CSG_SUSPEND_BUF, //
        },
        output::{
            CSG_ACK,
            CSG_DB_ACK,
            CSG_IRQ_REQ,
            CSG_RESOURCE_DEP,
            CSG_STATUS_EP_CURRENT,
            CSG_STATUS_EP_REQ,
            CSG_STATUS_STATE, //
        },
        CSG_CONTROL_BLOCK_SIZE, //
    },
    glb::{
        control::{
            GLB_GROUP_NUM,
            GLB_GROUP_STRIDE,
            GLB_INPUT_VA,
            GLB_OUTPUT_VA,
            GLB_VERSION, //
        },
        input::{
            GLB_ACK_IRQ_MASK,
            GLB_ALLOC_EN,
            GLB_DB_REQ,
            GLB_IDLE_TIMER,
            GLB_PROGRESS_TIMER,
            GLB_PWROFF_TIMER,
            GLB_REQ, //
        },
        output::{
            GLB_ACK,
            GLB_DB_ACK, //
        },
        GlbState,
        TimestampSource, //
    },
    iface::FwInterface, //
};

// Re-exports visible crate-wide. The scheduler's per-tick CSG_INPUT
// programming (`Scheduler::program_csg_activate`) and the CSG_REQ
// apply step (`Scheduler::apply_csg_updates`) construct typed bitfield
// values for these registers without otherwise depending on the rest of
// the `crate::fw` module.
pub(crate) use self::cs::CsState;
pub(crate) use self::csg::{
    input::{
        CSG_CONFIG,
        CSG_EP_REQ,
        CSG_REQ, //
    },
    CsgExecutionState, //
};

pub(crate) use self::cs::output::{
    CsBlockedReason,
    CsWaitCondition,
    CS_FATAL,
    CS_FATAL_INFO,
    CS_FAULT,
    CS_FAULT_INFO, //
};
pub(crate) use self::cs::CsFatalExceptionType;

/// Generic firmware interface infrastructure.
///
/// Provides a bounded VMap-backed IO wrapper for accessing CSF shared memory regions.
mod iface {
    use core::{
        marker::PhantomData,
        ops::Range, //
    };

    use kernel::{
        device::Device,
        drm::gem::shmem::VMapOwned,
        io::{
            Io,
            IoBackend,
            IoBase,
            IoCapable,
            IoLoc,
            SysMem,
            SysMemBackend, //
        },
        mem::{
            AsRepr,
            AsReprMut, //
        },
        prelude::*,
        ptr::{
            Alignable,
            KnownSize, //
        },
        sync::Arc, //
    };

    use crate::{
        fw::region::{
            FwRegion,
            HostWritable, //
        },
        gem::BoData, //
    };

    /// Firmware interface wrapper for accessing CSF shared memory regions.
    ///
    /// Provides bounds-checked access to firmware interface blocks mapped into
    /// driver memory via a VMap.
    ///
    /// The final `Arc<VMapOwned>` must not be dropped inside a dma-fence
    /// signalling section, because `VMapOwned::drop` takes `dma_resv_lock`.
    /// The shared section and the stored interfaces hold their references
    /// until the global interface is torn down, so the last one drops there,
    /// never in a signalling section.
    ///
    /// # Invariants
    ///
    /// `offset .. offset + T::MIN_SIZE` lies within `vmap`, `vmap`'s base
    /// address plus `offset` is aligned to `T::MIN_ALIGN`, and `T::MIN_SIZE`
    /// is a multiple of 4.
    pub(in crate::fw) struct FwInterface<T: ?Sized> {
        /// Virtual mapping of the shared memory buffer.
        vmap: Arc<VMapOwned<BoData>>,
        /// Offset within the shared memory buffer where this interface starts.
        offset: usize,
        /// Base type this interface is accessed through.
        target: PhantomData<T>,
    }

    // A derive would bound `T: Clone`, which the unsized base types cannot satisfy.
    impl<T: ?Sized> Clone for FwInterface<T> {
        fn clone(&self) -> Self {
            Self {
                vmap: self.vmap.clone(),
                offset: self.offset,
                target: PhantomData,
            }
        }
    }

    impl<Tag, const SIZE: usize, const ALIGN: usize> FwInterface<FwRegion<Tag, SIZE, ALIGN>> {
        /// Creates a new firmware interface wrapper at the specified MCU virtual address.
        ///
        /// Validates that the whole interface block is within the section's address range.
        pub(in crate::fw) fn new(
            dev: &Device,
            vmap: &Arc<VMapOwned<BoData>>,
            va_range: &Range<u64>,
            shared_iface_addr: u64,
        ) -> Result<Self> {
            const_assert!(SIZE % 4 == 0);
            let min_align = FwRegion::<Tag, SIZE, ALIGN>::MIN_ALIGN;

            let shared_mem_start = va_range.start;
            let shared_mem_end = va_range.end;

            let iface_end = shared_iface_addr.checked_add(SIZE as u64).ok_or(EINVAL)?;

            if shared_iface_addr < shared_mem_start || iface_end > shared_mem_end {
                dev_err!(
                    dev,
                    "FwInterface::new: interface [0x{:x}..0x{:x}) out of bounds [0x{:x}..0x{:x})\n",
                    shared_iface_addr,
                    iface_end,
                    shared_mem_start,
                    shared_mem_end
                );
                return Err(EINVAL);
            }

            let offset = (shared_iface_addr - shared_mem_start) as usize;

            // The check above covers the MCU address range. `as_view()` projects into the CPU
            // mapping, which needs its own bounds and alignment guarantee.
            if offset.checked_add(SIZE).ok_or(EINVAL)? > vmap.size() {
                return Err(EINVAL);
            }

            let addr = vmap
                .as_view()
                .as_ptr()
                .cast::<u8>()
                .wrapping_add(offset)
                .addr();
            if addr.align_down(min_align) != addr {
                dev_err!(
                    dev,
                    "FwInterface::new: interface at 0x{:x} is not {}-byte aligned\n",
                    shared_iface_addr,
                    min_align.as_usize()
                );
                return Err(EINVAL);
            }

            // INVARIANT: The block was checked against the size of `vmap` and its base address
            // against `MIN_ALIGN`, and `SIZE` is a multiple of 4.
            Ok(Self {
                vmap: vmap.clone(),
                offset,
                target: PhantomData,
            })
        }

        #[inline]
        fn as_view(&self) -> SysMem<'_, FwRegion<Tag, SIZE, ALIGN>> {
            let view = self.vmap.as_view();
            let base = view.as_ptr().cast::<u8>();
            let ptr =
                FwRegion::<Tag, SIZE, ALIGN>::ptr_from_parts(base.wrapping_add(self.offset), SIZE);

            // SAFETY: `PhantomData<Tag>` is a 1-aligned ZST at offset 0 of a `repr(C, align(4))`
            // struct whose trailing DST field is `[u8]`, so `ptr_from_parts()` preserves the
            // address, provenance, and element count `SIZE`. By the type invariants that range
            // lies within `view` and its base meets `MIN_ALIGN`. The mapping still has the base
            // address and size they were checked against, since `VMap` exposes no way to change
            // either and the size of a GEM object is fixed.
            unsafe { SysMemBackend::project_view(view, ptr) }
        }

        /// Reads a register belonging to this firmware interface block.
        #[inline(always)]
        pub(in crate::fw) fn read<R, L>(&self, location: L) -> R
        where
            R: AsReprMut,
            L: IoLoc<FwRegion<Tag, SIZE, ALIGN>, R>,
            SysMemBackend: IoCapable<R::Repr>,
        {
            self.as_view().read(location)
        }
    }

    impl<Tag: HostWritable, const SIZE: usize, const ALIGN: usize>
        FwInterface<FwRegion<Tag, SIZE, ALIGN>>
    {
        /// Writes a register belonging to this host-owned firmware interface block.
        #[inline(always)]
        pub(in crate::fw) fn write<R, L>(&self, location: L, value: R)
        where
            R: AsRepr,
            L: IoLoc<FwRegion<Tag, SIZE, ALIGN>, R>,
            SysMemBackend: IoCapable<R::Repr>,
        {
            self.as_view().write(location, value);
        }
    }
}

/// GLB (Global) interface definitions.
///
/// This module contains the register definitions and types for the global CSF interface,
/// including control, input, and output blocks.
mod glb {
    use core::convert::TryFrom;

    use kernel::{
        error::{
            code::EINVAL,
            Error, //
        },
        num::Bounded, //
    };

    /// Size of the GLB_CONTROL_BLOCK base registers (not including GROUP_CONTROL blocks).
    ///
    /// This covers only the GLB_CONTROL base registers: 0x00-0x1C.
    /// GROUP_CONTROL (CSG) blocks are accessed separately via runtime calculations.
    pub(in crate::fw) const GLB_CONTROL_BLOCK_SIZE: usize = 0x20;

    /// Size of the GLB_INPUT_BLOCK register block excluding reserved space at the end.
    pub(in crate::fw) const GLB_INPUT_BLOCK_SIZE: usize = 0x84;

    /// Size of the GLB_OUTPUT_BLOCK register block excluding reserved space at the end.
    pub(in crate::fw) const GLB_OUTPUT_BLOCK_SIZE: usize = 0x1C;

    /// Timestamp source selection for timers.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(in crate::fw) enum TimestampSource {
        /// The system timestamp is used.
        /// This is the value exposed in the TIMESTAMP register
        /// ([`TIMESTAMP_LO`](crate::regs::gpu_control::TIMESTAMP_LO) and
        /// [`TIMESTAMP_HI`](crate::regs::gpu_control::TIMESTAMP_HI)).
        SystemTimestamp = 0,
        /// The GPU cycle counter is used.
        /// This is the value exposed in the CYCLE_COUNT register
        /// ([`CYCLE_COUNT_LO`](crate::regs::gpu_control::CYCLE_COUNT_LO) and
        /// [`CYCLE_COUNT_HI`](crate::regs::gpu_control::CYCLE_COUNT_HI)).
        GpuCounter = 1,
    }

    impl From<Bounded<u32, 1>> for TimestampSource {
        fn from(val: Bounded<u32, 1>) -> Self {
            match val.get() {
                0 => TimestampSource::SystemTimestamp,
                _ => TimestampSource::GpuCounter,
            }
        }
    }

    impl From<TimestampSource> for Bounded<u32, 1> {
        fn from(src: TimestampSource) -> Self {
            match src {
                TimestampSource::SystemTimestamp => Self::new::<0>(),
                TimestampSource::GpuCounter => Self::new::<1>(),
            }
        }
    }

    /// Global halt status values.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u32)]
    pub(super) enum HaltStatus {
        /// No problem reported.
        Ok = 0x00000000,
        /// A fatal error has occurred, but unable to determine cause.
        Panic = 0x0000004E,
        /// A watchdog timer has expired.
        Wd = 0x0000004F,
    }

    impl TryFrom<Bounded<u32, 32>> for HaltStatus {
        type Error = Error;

        fn try_from(val: Bounded<u32, 32>) -> Result<Self, Self::Error> {
            match val.get() {
                0x00000000 => Ok(HaltStatus::Ok),
                0x0000004E => Ok(HaltStatus::Panic),
                0x0000004F => Ok(HaltStatus::Wd),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<HaltStatus> for Bounded<u32, 32> {
        fn from(status: HaltStatus) -> Self {
            (status as u32).into()
        }
    }

    /// MCU state values for the `GLB_REQ` and `GLB_ACK` state field.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u32)]
    pub(in crate::fw) enum GlbState {
        Active = 0,
        Halt = 1,
        Sleep = 2,
        Suspend = 3,
    }

    impl TryFrom<Bounded<u32, 3>> for GlbState {
        type Error = Error;

        fn try_from(val: Bounded<u32, 3>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(GlbState::Active),
                1 => Ok(GlbState::Halt),
                2 => Ok(GlbState::Sleep),
                3 => Ok(GlbState::Suspend),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<GlbState> for Bounded<u32, 3> {
        fn from(state: GlbState) -> Self {
            match state {
                GlbState::Active => Self::new::<0>(),
                GlbState::Halt => Self::new::<1>(),
                GlbState::Sleep => Self::new::<2>(),
                GlbState::Suspend => Self::new::<3>(),
            }
        }
    }

    /// GLB_CONTROL_BLOCK - Global interface control and capabilities.
    ///
    /// These macros represent virtualized registers for the global interface control block.
    /// They allow Tyr to query global CSF interface capabilities and to
    /// retrieve the MCU's virtual addresses for the global input/output blocks.
    pub(super) mod control {
        use kernel::register;

        use super::super::GlbControlBlock;

        register! {
            base: GlbControlBlock;

            /// Global interface version.
            pub GLB_VERSION(u32) @ 0x00 {
                /// Patch number.
                15:0 patch;
                /// Minor version number.
                23:16 minor;
                /// Major version number.
                31:24 major;
            }

            /// Capabilities of the global CSF interface.
            pub GLB_FEATURES(u32) @ 0x04 {
                // Suspend compute jobs supported.
                0:0 compute_suspend => bool;
                /// Suspend fragment jobs supported.
                1:1 fragment_suspend => bool;
                /// Suspend tiler jobs supported.
                2:2 tiler_suspend => bool;
                /// Support for multiple PROGRESS_WAIT.
                3:3 progress_multi_wait => bool;
            }

            /// MCU virtual address of the global input block.
            pub GLB_INPUT_VA(u32) @ 0x08 {
                31:0 value;
            }

            /// MCU virtual address of the global output block.
            pub GLB_OUTPUT_VA(u32) @ 0x0C {
                31:0 value;
            }

            /// This register contains the count of CSG interfaces supported.
            pub GLB_GROUP_NUM(u32) @ 0x10 {
                31:0 value;
            }

            /// Stride, in bytes, between each CSG interface capabilities structure.
            pub GLB_GROUP_STRIDE(u32) @ 0x14 {
                31:0 value;
            }

            /// Size, in bytes, of the GPU performance counters.
            pub GLB_PRFCNT_SIZE(u32) @ 0x18 {
                /// Size of GPU hardware performance counter data.
                15:0 hardware_size;
                /// Size of GPU firmware performance counter data.
                31:16 firmware_size;
            }

            /// Features of instrumentation buffer used by the TRACE_POINT instruction.
            pub GLB_INSTR_FEATURES(u32) @ 0x1C {
                /// How often the buffer offset is updated.
                3:0 offset_update_rate;
                /// Maximum size of each stored event
                7:4 event_size_max;
            }
        }
    }

    /// GLB_INPUT_BLOCK - Global register interface, input area.
    ///
    /// These macros represent virtualized registers for the global input block.
    /// Only Tyr updates these registers; CSF has read-only access.
    pub(super) mod input {
        use kernel::register;

        use super::{
            super::GlbInputBlock,
            GlbState,
            TimestampSource, //
        };

        register! {
            base: GlbInputBlock;

            /// Global request register.
            ///
            /// Tyr makes requests to the CSF by changing the value of bits in
            /// this register.
            pub GLB_REQ(u32) @ 0x00 {
                /// Halt the MCU.
                0:0 halt => bool;
                /// Update the progress timer timeout.
                1:1 cfg_progress_timer => bool;
                /// Update the shader core allocation mask.
                2:2 cfg_alloc_en => bool;
                /// Update the shader core power down timeout.
                3:3 cfg_pwroff_timer => bool;
                /// Switch the GPU into protected mode.
                4:4 protm_enter => bool;
                /// Control performance counters.
                5:5 prfcnt_enable => bool;
                /// Sample performance counters.
                6:6 prfcnt_sample => bool;
                /// Enable cycle counter and timestamp.
                7:7 counter_enable => bool;
                /// Check if firmware is alive.
                8:8 ping => bool;
                /// Update firmware configuration settings.
                9:9 firmware_config_update => bool;
                /// Enable idle state reporting.
                10:10 idle_enable => bool;
                /// Requested MCU state (CSF interface 4.1 and later).
                14:12 state ?=> GlbState;
                /// Inactive compute iterator event.
                20:20 inactive_compute => bool;
                /// Inactive fragment iterator event.
                21:21 inactive_fragment => bool;
                /// Inactive tiler iterator event.
                22:22 inactive_tiler => bool;
                /// GPU exit protected mode event.
                23:23 protm_exit => bool;
                /// Performance counter buffer hit 50% threshold.
                24:24 prfcnt_threshold => bool;
                /// Performance counter buffer overflow.
                25:25 prfcnt_overflow => bool;
                /// Idle state reached.
                26:26 idle_event => bool;
            }

            /// Global acknowledge IRQ mask.
            ///
            /// Tyr uses this bit mask to indicate which CSF acknowledgements
            /// it wishes to be notified about. The bit mask corresponds to
            /// the request register which also corresponds to the CSF's ack
            /// register in the Output block.
            pub GLB_ACK_IRQ_MASK(u32) @ 0x04 {
                /// Halt the MCU.
                0:0 halt => bool;
                /// Update the progress timer timeout.
                1:1 cfg_progress_timer => bool;
                /// Update the shader core allocation mask.
                2:2 cfg_alloc_en => bool;
                /// Update the shader core power down timeout.
                3:3 cfg_pwroff_timer => bool;
                /// Switch the GPU into protected mode.
                4:4 protm_enter => bool;
                /// Control performance counters.
                5:5 prfcnt_enable => bool;
                /// Sample performance counters.
                6:6 prfcnt_sample => bool;
                /// Enable cycle counter and timestamp.
                7:7 counter_enable => bool;
                /// Check if firmware is alive.
                8:8 ping => bool;
                /// Update firmware configuration.
                9:9 firmware_config_update => bool;
                /// Enable idle state reporting.
                10:10 idle_enable => bool;
                /// MCU state change (CSF interface 4.1 and later).
                14:12 state;
                /// Inactive compute iterator event.
                20:20 inactive_compute => bool;
                /// Inactive fragment iterator event.
                21:21 inactive_fragment => bool;
                /// Inactive tiler iterator event.
                22:22 inactive_tiler => bool;
                /// GPU exit protected mode event.
                23:23 protm_exit => bool;
                /// Performance counter buffer threshold reached.
                24:24 prfcnt_threshold => bool;
                /// Performance counter buffer overflow.
                25:25 prfcnt_overflow => bool;
                /// Idle state reached.
                26:26 idle_event => bool;
            }

            /// Global doorbell request.
            ///
            /// Each bit in this register is a request flag for the doorbell to
            /// the corresponding CSG.
            pub GLB_DB_REQ(u32) @ 0x08 {
                31:0 mask;
            }

            /// Global progress timeout.
            ///
            /// Tyr uses this register to configure the maximum time limit without
            /// forward progress before an interrupt or event is generated.
            /// Timeout is given in clock cycles; a value of 0 disables the timeout.
            pub GLB_PROGRESS_TIMER(u32) @ 0x10 {
                31:0 timeout;
            }

            /// Global shader core power down timer.
            ///
            /// Configures the timeout for automatic shader core and tiler power domain
            /// powerdown. A nonzero value enables the timeout; 0 disables it.
            pub GLB_PWROFF_TIMER(u32) @ 0x14 {
                30:0 timeout;
                31:31 timer_source => TimestampSource;
            }

            /// Global shader core allocation enable mask.
            ///
            /// Each bit in this register controls which shader cores are
            /// available for endpoint allocation.
            pub GLB_ALLOC_EN(u64) @ 0x18 {
                63:0 mask;
            }

            /// Configure COHERENCY_ENABLE register value to use in protected
            /// mode execution.
            pub GLB_PROTM_COHERENCY(u32) @ 0x20 {
                31:0 value;
            }

            /// Performance counter address space.
            pub GLB_PRFCNT_JASID(u32) @ 0x24 {
                3:0 jasid;
            }

            /// Performance counter buffer address.
            pub GLB_PRFCNT_BASE(u64) @ 0x28 {
                63:0 pointer;
            }

            /// Performance counter buffer extract index.
            pub GLB_PRFCNT_EXTRACT(u32) @ 0x30 {
                31:0 index;
            }

            /// Performance counter configuration.
            pub GLB_PRFCNT_CONFIG(u32) @ 0x40 {
                7:0 size;
                9:8 set_select;
            }

            /// CSG performance counting enable.
            pub GLB_PRFCNT_CSG_SELECT(u32) @ 0x44 {
                31:0 enable;
            }

            /// Performance counter enable for firmware.
            pub GLB_PRFCNT_FW_EN(u32) @ 0x48 {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Performance counter enable for CSG.
            pub GLB_PRFCNT_CSG_EN(u32) @ 0x4C {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Performance counter enable for CSF.
            pub GLB_PRFCNT_CSF_EN(u32) @ 0x50 {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Performance counter enable for shader cores.
            pub GLB_PRFCNT_SHADER_EN(u32) @ 0x54 {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Performance counter enable for tiler.
            pub GLB_PRFCNT_TILER_EN(u32) @ 0x58 {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Performance counter enable for MMU/L2 cache.
            pub GLB_PRFCNT_MMU_L2_EN(u32) @ 0x5C {
                /// Enable flags for groups of 4 counters.
                31:0 enable;
            }

            /// Global idle event timer.
            ///
            /// Configures the timeout for reporting that the GPU has become idle.
            /// If the value is 0, then idleness is reported immediately.
            pub GLB_IDLE_TIMER(u32) @ 0x80 {
                30:0 timeout;
                31:31 timer_source => TimestampSource;
            }
        }
    }

    /// GLB_OUTPUT_BLOCK - Global register interface, output area.
    ///
    /// These macros represent virtualized registers for the global output block.
    /// Only the CSF updates registers in this area; Tyr has read-only access.
    pub(super) mod output {
        use kernel::register;

        use super::{
            super::GlbOutputBlock,
            GlbState,
            HaltStatus, //
        };

        register! {
            base: GlbOutputBlock;

            /// Global acknowledge register.
            ///
            /// The CSF acknowledges requests from Tyr by changing the value of
            /// bits in this register.
            pub GLB_ACK(u32) @ 0x00 {
                /// Update the progress timer timeout.
                1:1 cfg_progress_timer => bool;
                /// Update the shader core allocation mask.
                2:2 cfg_alloc_en => bool;
                /// Update the shader core power down timeout.
                3:3 cfg_pwroff_timer => bool;
                /// Switch the GPU into protected mode.
                4:4 protm_enter => bool;
                /// Control performance counters.
                5:5 prfcnt_enable => bool;
                /// Sample performance counters.
                6:6 prfcnt_sample => bool;
                /// Enable cycle counter and timestamp.
                7:7 counter_enable => bool;
                /// Check if firmware is alive.
                8:8 ping => bool;
                /// Update firmware configuration settings.
                9:9 firmware_config_update => bool;
                /// Enable idle state reporting.
                10:10 idle_enable => bool;
                /// Current MCU state (CSF interface 4.1 and later).
                14:12 state ?=> GlbState;
                /// Inactive compute iterator event.
                20:20 inactive_compute => bool;
                /// Inactive fragment iterator event.
                21:21 inactive_fragment => bool;
                /// Inactive tiler iterator event.
                22:22 inactive_tiler => bool;
                /// The GPU has exited protected mode.
                23:23 protm_exit => bool;
                /// Performance counter buffer hit 50% threshold.
                24:24 prfcnt_threshold => bool;
                /// Performance counter buffer overflow.
                25:25 prfcnt_overflow => bool;
                /// Idle state reached.
                26:26 idle_event => bool;
            }

            /// Global doorbell acknowledge.
            ///
            /// Each bit in this register is an acknowledgement flag from the
            /// doorbell to the corresponding CSG.
            pub GLB_DB_ACK(u32) @ 0x08 {
                31:0 mask;
            }

            /// Global halt status.
            ///
            /// If the MCU has entered the HALT state due to a serious error, then the
            /// firmware can write a value to this field to supply more information about
            /// the source of the error.
            pub GLB_HALT_STATUS(u32) @ 0x10 {
                31:0 value ?=> HaltStatus;
            }

            /// Performance counter status.
            ///
            /// This register contains information about the last performance-counter
            /// sample operation.
            pub GLB_PRFCNT_STATUS(u32) @ 0x14 {
                /// Performance counter operation failed.
                0:0 failed => bool;
                /// Performance counter operation affected by POWER_ON.
                1:1 power_on_transition => bool;
                /// Performance counter operation affected by POWER_OFF.
                2:2 power_off_transition => bool;
                /// Performance counter operation affected by protected mode.
                3:3 protected_session => bool;
            }

            /// Performance counter buffer insert index.
            pub GLB_PRFCNT_INSERT(u32) @ 0x18 {
                31:0 index;
            }
        }
    }
}

/// CSG (Command Stream Group) interface definitions for GROUP_CONTROL_BLOCK.
///
/// This module contains the register definitions and types for CSG interfaces,
/// including control, input, and output blocks.
mod csg {
    use core::convert::TryFrom;

    use kernel::{
        error::{
            code::EINVAL,
            Error, //
        },
        num::Bounded, //
    };

    /// Size of a single CSG control block header (GROUP_FEATURES through GROUP_STREAM_STRIDE).
    ///
    /// This covers the per-CSG control registers at offsets 0x00-0x18
    /// STREAM_CONTROL (CS) blocks are accessed separately via runtime calculations.
    pub(in crate::fw) const CSG_CONTROL_BLOCK_SIZE: usize = 0x1C;

    /// Size of the CSG_INPUT_BLOCK register block (up to and including CSG_CONFIG at 0x50 + 4 bytes).
    pub(in crate::fw) const CSG_INPUT_BLOCK_SIZE: usize = 0x54;

    /// Size of the CSG_OUTPUT_BLOCK register block (up to and including CSG_RESOURCE_DEP at 0x1C + 4 bytes).
    pub(in crate::fw) const CSG_OUTPUT_BLOCK_SIZE: usize = 0x20;

    /// CSG execution state.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsgExecutionState {
        /// Terminate execution without saving any state.
        Terminate = 0,
        /// Start execution of the command stream group without restoring any state.
        Start = 1,
        /// Suspend the command stream. The state of the command stream is saved in the suspend
        /// buffer, and then the status update registers are updated.
        Suspend = 2,
        /// Restore command stream group state from the suspend buffer and continue execution of
        /// the command stream group.
        Resume = 3,
    }

    impl TryFrom<Bounded<u32, 3>> for CsgExecutionState {
        type Error = Error;

        fn try_from(val: Bounded<u32, 3>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(CsgExecutionState::Terminate),
                1 => Ok(CsgExecutionState::Start),
                2 => Ok(CsgExecutionState::Suspend),
                3 => Ok(CsgExecutionState::Resume),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsgExecutionState> for Bounded<u32, 3> {
        fn from(state: CsgExecutionState) -> Self {
            match state {
                CsgExecutionState::Terminate => Self::new::<0>(),
                CsgExecutionState::Start => Self::new::<1>(),
                CsgExecutionState::Suspend => Self::new::<2>(),
                CsgExecutionState::Resume => Self::new::<3>(),
            }
        }
    }

    /// CSG state interrupt mask.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(super) enum CsgStateIrqMask {
        /// Host interrupt disabled.
        Disabled = 0,
        /// Host interrupt enabled.
        /// This interrupt mask enables interrupts for all 3 bits of the STATUS field,
        /// and therefore triggers on any value change.
        Enabled = 7,
    }

    impl TryFrom<Bounded<u32, 3>> for CsgStateIrqMask {
        type Error = Error;

        fn try_from(val: Bounded<u32, 3>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(CsgStateIrqMask::Disabled),
                7 => Ok(CsgStateIrqMask::Enabled),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsgStateIrqMask> for Bounded<u32, 3> {
        fn from(mask: CsgStateIrqMask) -> Self {
            match mask {
                CsgStateIrqMask::Disabled => Self::new::<0>(),
                CsgStateIrqMask::Enabled => Self::new::<7>(),
            }
        }
    }

    /// GROUP_CONTROL_BLOCK - CSG interface control and capabilities.
    ///
    /// This defines the register layout for a single CSG interface control block.
    /// Each CSG's control block is accessed by calculating its runtime offset.
    pub(super) mod control {
        use kernel::register;

        use super::super::CsgControlBlock;

        register! {
            base: CsgControlBlock;

            /// CSG interface features.
            ///
            /// This register contains information about the capabilities of the CSG.
            pub GROUP_FEATURES(u32) @ 0x00 {
                /// Suspend buffer type.
                ///
                /// Suspend data can be interchanged between two CSGs with the same suspend type.
                /// Suspend type values have no specific meaning and are otherwise opaque to Tyr.
                7:0 suspend_type;
                /// Detailed resource tracking supported. Default is 0 (false).
                8:8 detailed_tracking => bool;
            }

            /// MCU virtual address of CSG_INPUT_BLOCK.
            pub GROUP_INPUT_VA(u32) @ 0x04 {
                31:0 value;
            }

            /// MCU virtual address of CSG_OUTPUT_BLOCK.
            pub GROUP_OUTPUT_VA(u32) @ 0x08 {
                31:0 value;
            }

            /// Size, in bytes, required to write suspend data for a CSG buffer in unprotected mode.
            pub GROUP_SUSPEND_SIZE(u32) @ 0x0C {
                31:0 value;
            }

            /// Size, in bytes, required to write suspend data for a CSG buffer in protected mode.
            pub GROUP_PROTM_SUSPEND_SIZE(u32) @ 0x10 {
                31:0 value;
            }

            /// Number of CS interfaces supported by this CSG.
            pub GROUP_STREAM_NUM(u32) @ 0x14 {
                31:0 value;
            }

            /// Stride, in bytes, between CS interface capabilities structures.
            pub GROUP_STREAM_STRIDE(u32) @ 0x18 {
                31:0 value;
            }
        }
    }

    /// CSG_INPUT_BLOCK - CSG control, input area.
    ///
    /// Only Tyr updates registers in this area. This area is used for control
    /// of a particular CSG.
    pub(super) mod input {
        use kernel::register;

        use super::{
            super::CsgInputBlock,
            CsgExecutionState,
            CsgStateIrqMask, //
        };

        register! {
            base: CsgInputBlock;

            /// CSG request.
            ///
            /// Controls various features of the CSG through
            /// request/acknowledge communication with CSG_ACK.
            pub CSG_REQ(u32) @ 0x00 {
                /// Request change of Execution state.
                2:0 state ?=> CsgExecutionState;
                /// Request endpoint configuration update.
                4:4 ep_cfg => bool;
                /// Request status update.
                5:5 status_update => bool;
                /// Notification of sync status change.
                28:28 sync_update => bool;
                /// Notification of idle status.
                29:29 idle => bool;
                /// Notification of forward progress timeout.
                31:31 progress_timer_event => bool;
            }

            /// CSG acknowledge IRQ mask.
            ///
            /// Controls which flags in CSG_ACK trigger a host IRQ when updated.
            pub CSG_ACK_IRQ_MASK(u32) @ 0x04 {
                /// Execution state change event.
                2:0 state ?=> CsgStateIrqMask;
                /// Endpoint configuration complete event.
                4:4 ep_cfg => bool;
                /// Status update event.
                5:5 status_update => bool;
                /// Sync status change event.
                28:28 sync_update => bool;
                /// Idle event.
                29:29 idle => bool;
                /// Progress timer event.
                31:31 progress_timer_event => bool;
            }

            /// CS doorbell request.
            ///
            /// Each bit is a request flag for the doorbell to the corresponding CS
            /// within this CSG. Checked when the global DOORBELL register is written.
            pub CSG_DB_REQ(u32) @ 0x08 {
                31:0 mask;
            }

            /// CS IRQ acknowledge.
            ///
            /// Each bit is an acknowledge flag for the IRQ to the corresponding
            /// CS within the CSG.
            pub CSG_IRQ_ACK(u32) @ 0x0C {
                31:0 mask;
            }

            /// Allowed compute endpoints.
            pub CSG_ALLOW_COMPUTE(u64) @ 0x20 {
                63:0 mask;
            }

            /// Allowed fragment endpoints.
            pub CSG_ALLOW_FRAGMENT(u64) @ 0x28 {
                63:0 mask;
            }

            /// Allowed other endpoints.
            pub CSG_ALLOW_OTHER(u32) @ 0x30 {
                31:0 mask;
            }

            /// Endpoint allocation request.
            ///
            /// Configures the allowed requests for each type of endpoint for this CSG.
            pub CSG_EP_REQ(u32) @ 0x34 {
                /// Maximum number of endpoints which can run compute jobs.
                7:0 compute_ep;
                /// Maximum number of endpoints which can run fragment jobs.
                15:8 fragment_ep;
                /// Maximum number of endpoints which can run tiler jobs.
                19:16 tiler_ep;
                /// Endpoint exclusively runs compute jobs.
                20:20 exclusive_compute => bool;
                /// Endpoint exclusively runs fragment jobs.
                21:21 exclusive_fragment => bool;
                /// Priority of the CSG with respect to other CSGs (higher value = higher priority).
                31:28 priority;
            }

            /// Endpoint allocation request, 64-bit form.
            ///
            /// CSF interface 4.0 and later take the endpoint request from this
            /// register. The low 32 bits keep the `CSG_EP_REQ` field layout.
            pub CSG_EP_REQ2(u64) @ 0x38 {
                /// Maximum number of endpoints which can run compute jobs.
                7:0 compute_ep;
                /// Maximum number of endpoints which can run fragment jobs.
                15:8 fragment_ep;
                /// Maximum number of endpoints which can run tiler jobs.
                19:16 tiler_ep;
                /// Endpoint exclusively runs compute jobs.
                20:20 exclusive_compute => bool;
                /// Endpoint exclusively runs fragment jobs.
                21:21 exclusive_fragment => bool;
                /// Priority of the CSG with respect to other CSGs (higher value = higher priority).
                31:28 priority;
            }

            /// Normal mode suspend buffer address.
            pub CSG_SUSPEND_BUF(u64) @ 0x40 {
                63:0 pointer;
            }

            /// Protected mode suspend buffer address.
            pub CSG_PROTM_SUSPEND_BUF(u64) @ 0x48 {
                63:0 pointer;
            }

            /// CSG configuration options.
            pub CSG_CONFIG(u32) @ 0x50 {
                3:0 jasid;
                8:8 l2c_allocate_ring => bool;
                16:16 l2c_allocate_other => bool;
            }
        }

        // Bitwise composition for CSG_REQ values and bit-masks of fields
        // within CSG_REQ. The per-tick CSG scheduler uses CSG_REQ both
        // as the typed register value and as the masks of bits it owns
        // (`STATE_MASK`, `EP_CFG_MASK`, `STATUS_UPDATE_MASK`, ...), so
        // these operators let it compose without round-tripping through
        // the raw u32 storage.
        use core::{
            fmt,
            ops::{
                BitAnd,
                BitAndAssign,
                BitOr,
                BitOrAssign,
                BitXor,
                Not, //
            }, //
        };

        impl CSG_REQ {
            #[inline(always)]
            pub(crate) const fn is_empty(self) -> bool {
                self.into_raw() == 0
            }
        }

        impl BitOr for CSG_REQ {
            type Output = Self;
            #[inline(always)]
            fn bitor(self, rhs: Self) -> Self {
                Self::from_raw(self.into_raw() | rhs.into_raw())
            }
        }

        impl BitOrAssign for CSG_REQ {
            #[inline(always)]
            fn bitor_assign(&mut self, rhs: Self) {
                *self = *self | rhs;
            }
        }

        impl BitAnd for CSG_REQ {
            type Output = Self;
            #[inline(always)]
            fn bitand(self, rhs: Self) -> Self {
                Self::from_raw(self.into_raw() & rhs.into_raw())
            }
        }

        impl BitAndAssign for CSG_REQ {
            #[inline(always)]
            fn bitand_assign(&mut self, rhs: Self) {
                *self = *self & rhs;
            }
        }

        impl BitXor for CSG_REQ {
            type Output = Self;
            #[inline(always)]
            fn bitxor(self, rhs: Self) -> Self {
                Self::from_raw(self.into_raw() ^ rhs.into_raw())
            }
        }

        impl Not for CSG_REQ {
            type Output = Self;
            #[inline(always)]
            fn not(self) -> Self {
                Self::from_raw(!self.into_raw())
            }
        }

        impl fmt::LowerHex for CSG_REQ {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::LowerHex::fmt(&self.into_raw(), f)
            }
        }
    }

    /// CSG_OUTPUT_BLOCK - CSG control, output area.
    ///
    /// Only the CSF updates the registers in this area. This area is used for control
    /// of a particular CSG.
    ///
    /// Instances of this virtual register page are referenced by the
    /// GROUP_CONTROL_BLOCK.GROUP_OUTPUT_VA register.
    pub(super) mod output {
        use kernel::register;

        use super::{
            super::CsgOutputBlock,
            CsgExecutionState, //
        };

        register! {
            base: CsgOutputBlock;

            /// CSG acknowledge flags.
            ///
            /// Interacts with CSG_REQ to control various features of the CSG
            /// through request/acknowledge communication.
            pub CSG_ACK(u32) @ 0x00 {
                /// Current Execution state.
                2:0 state ?=> CsgExecutionState;
                /// Completion of endpoint configuration.
                4:4 ep_cfg => bool;
                /// Completion of status update.
                5:5 status_update => bool;
                /// Notification of sync status change.
                28:28 sync_update => bool;
                /// Notification of idle status.
                29:29 idle => bool;
                /// Notification of forward progress timeout.
                31:31 progress_timer_event => bool;
            }

            /// CS kernel doorbell acknowledge flags.
            ///
            /// Each bit is an acknowledge flag for the doorbell to the corresponding
            /// CS within this CSG. The doorbell for CSn is active when
            /// bit n in CSG_DB_REQ and CSG_DB_ACK differ.
            pub CSG_DB_ACK(u32) @ 0x08 {
                31:0 mask;
            }

            /// CS IRQ request flags.
            pub CSG_IRQ_REQ(u32) @ 0x0C {
                31:0 mask;
            }

            /// Endpoint allocation status register.
            ///
            /// Provides information on the number of endpoints currently allocated
            /// to this CSG.
            pub CSG_STATUS_EP_CURRENT(u32) @ 0x10 {
                /// Number of compute endpoints.
                7:0 compute_ep;
                /// Number of fragment endpoints.
                15:8 fragment_ep;
                /// Number of tiler endpoints.
                19:16 tiler_ep;
            }

            /// Endpoint request status register.
            ///
            /// Provides information on the number of endpoints currently requested
            /// by this CSG.
            pub CSG_STATUS_EP_REQ(u32) @ 0x14 {
                /// Number of compute endpoints.
                7:0 compute_ep;
                /// Number of fragment endpoints.
                15:8 fragment_ep;
                /// Number of tiler endpoints.
                19:16 tiler_ep;
                /// Endpoint exclusively runs compute jobs.
                20:20 exclusive_compute => bool;
                /// Endpoint exclusively runs fragment jobs.
                21:21 exclusive_fragment => bool;
            }

            /// Overall state status register.
            pub CSG_STATUS_STATE(u32) @ 0x18 {
                0:0 idle => bool;
            }

            /// Current resource dependencies.
            pub CSG_RESOURCE_DEP(u32) @ 0x1C {
                /// Stream using no resources.
                0:0 none => bool;
                /// Stream using only compute resources.
                1:1 using_compute => bool;
                /// Stream using only fragment resources.
                2:2 using_fragment => bool;
                /// Stream using compute and fragment resources.
                3:3 using_compute_fragment => bool;
                /// Stream using only tiler resources.
                4:4 using_tiler => bool;
                /// Stream using compute and tiler resources.
                5:5 using_compute_tiler => bool;
                /// Stream using fragment and tiler resources.
                6:6 using_fragment_tiler => bool;
                /// Stream using compute, fragment and tiler resources.
                7:7 using_compute_fragment_tiler => bool;
                /// Compute resource available.
                16:16 avail_compute => bool;
                /// Fragment resource available.
                17:17 avail_fragment => bool;
                /// Tiler resource available.
                18:18 avail_tiler => bool;
                /// Active compute resource request.
                20:20 active_compute => bool;
                /// Active fragment resource request.
                21:21 active_fragment => bool;
                /// Active tiler resource request.
                22:22 active_tiler => bool;
            }
        }
    }
}

/// CS interface definitions for STREAM_CONTROL_BLOCK
///
/// This module contains the register definitions and types for CS interfaces,
/// including control, input, and output blocks.
pub(super) mod cs {
    use core::convert::TryFrom;

    use kernel::{
        error::{
            code::EINVAL,
            Error, //
        },
        num::Bounded, //
    };

    /// Size of a single CS control block header.
    ///
    /// This covers the per-CS control registers at offsets 0x00-0x08
    /// CS blocks are accessed separately via runtime calculations.
    pub(in crate::fw) const CS_CONTROL_BLOCK_SIZE: usize = 0xC;

    /// Size of the CS_KERNEL_INPUT_BLOCK register block.
    pub(in crate::fw) const CS_KERNEL_INPUT_BLOCK_SIZE: usize = 0x58;

    /// Size of the CS_KERNEL_OUTPUT_BLOCK register block.
    pub(in crate::fw) const CS_KERNEL_OUTPUT_BLOCK_SIZE: usize = 0xD8;

    /// CS execution state.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsState {
        /// Stop the command stream.
        /// The execution of command stream instructions stops and any job active from the
        /// command stream runs to completion (unless terminated at the CSG level) before
        /// the STOP request completes.
        Stop = 0,
        /// Initialize the command stream and start execution.
        Start = 1,
    }

    impl TryFrom<Bounded<u32, 3>> for CsState {
        type Error = Error;

        fn try_from(val: Bounded<u32, 3>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(CsState::Stop),
                1 => Ok(CsState::Start),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsState> for Bounded<u32, 3> {
        fn from(state: CsState) -> Self {
            match state {
                CsState::Stop => Self::new::<0>(),
                CsState::Start => Self::new::<1>(),
            }
        }
    }

    /// CS state interrupt mask.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(super) enum CsStateIrqMask {
        /// Host interrupt disabled.
        Disabled = 0,
        /// Host interrupt enabled.
        /// This interrupt mask enables interrupts for all 3 bits of the STATUS field,
        /// and therefore triggers on any value change.
        Enabled = 7,
    }

    impl TryFrom<Bounded<u32, 3>> for CsStateIrqMask {
        type Error = Error;

        fn try_from(val: Bounded<u32, 3>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(CsStateIrqMask::Disabled),
                7 => Ok(CsStateIrqMask::Enabled),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsStateIrqMask> for Bounded<u32, 3> {
        fn from(mask: CsStateIrqMask) -> Self {
            match mask {
                CsStateIrqMask::Disabled => Self::new::<0>(),
                CsStateIrqMask::Enabled => Self::new::<7>(),
            }
        }
    }

    /// CS scoreboard wait source.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(super) enum CsSbWaitSource {
        /// Not waiting for scoreboards.
        None = 0x0,
        /// WAIT instruction.
        /// The SB_MASK field shows which scoreboard entries the WAIT instruction is waiting for.
        Wait = 0x8,
    }

    impl TryFrom<Bounded<u32, 4>> for CsSbWaitSource {
        type Error = Error;

        fn try_from(val: Bounded<u32, 4>) -> Result<Self, Self::Error> {
            match val.get() {
                0x0 => Ok(CsSbWaitSource::None),
                0x8 => Ok(CsSbWaitSource::Wait),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsSbWaitSource> for Bounded<u32, 4> {
        fn from(source: CsSbWaitSource) -> Self {
            match source {
                CsSbWaitSource::None => Self::new::<0>(),
                CsSbWaitSource::Wait => Self::new::<8>(),
            }
        }
    }

    /// CS wait condition.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsWaitCondition {
        /// Sync Object <= Comparison Register.
        Le = 0,
        /// Sync Object > Comparison Register.
        Gt = 1,
        /// Sync Object >= Comparison Register.
        Ge = 5,
    }

    impl TryFrom<Bounded<u32, 4>> for CsWaitCondition {
        type Error = Error;

        fn try_from(val: Bounded<u32, 4>) -> Result<Self, Self::Error> {
            match val.get() {
                0 => Ok(CsWaitCondition::Le),
                1 => Ok(CsWaitCondition::Gt),
                5 => Ok(CsWaitCondition::Ge),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsWaitCondition> for Bounded<u32, 4> {
        fn from(condition: CsWaitCondition) -> Self {
            match condition {
                CsWaitCondition::Le => Self::new::<0>(),
                CsWaitCondition::Gt => Self::new::<1>(),
                CsWaitCondition::Ge => Self::new::<5>(),
            }
        }
    }

    /// CS blocked reason.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsBlockedReason {
        /// The command stream is not blocked.
        Unblocked = 0,
        /// Blocked on scoreboards in some way.
        /// See CS_STATUS_WAIT for further information.
        SbWait = 1,
        /// Blocked on PROGRESS_WAIT instruction.
        ProgressWait = 2,
        /// Blocked on a SYNC_WAIT32 or SYNC_WAIT64 instruction.
        /// See CS_STATUS_WAIT, CS_STATUS_WAIT_SYNC_POINTER and CS_STATUS_WAIT_SYNC_VALUE for
        /// more information.
        SyncWait = 3,
        /// Blocked awaiting storage for a deferred instruction.
        Deferred = 4,
        /// Blocked awaiting resource allocation.
        /// See CS_STATUS_REQ_RESOURCE for more information.
        Resource = 5,
        /// Blocked awaiting completion of a synchronous FLUSH_CACHE2 instruction.
        Flush = 6,
        /// Reserved encoding, treated as not blocking.
        Unknown = 7,
    }

    impl From<Bounded<u32, 4>> for CsBlockedReason {
        fn from(val: Bounded<u32, 4>) -> Self {
            match val.get() {
                0 => CsBlockedReason::Unblocked,
                1 => CsBlockedReason::SbWait,
                2 => CsBlockedReason::ProgressWait,
                3 => CsBlockedReason::SyncWait,
                4 => CsBlockedReason::Deferred,
                5 => CsBlockedReason::Resource,
                6 => CsBlockedReason::Flush,
                _ => CsBlockedReason::Unknown,
            }
        }
    }

    impl From<CsBlockedReason> for Bounded<u32, 4> {
        fn from(reason: CsBlockedReason) -> Self {
            match reason {
                CsBlockedReason::Unblocked => Self::new::<0>(),
                CsBlockedReason::SbWait => Self::new::<1>(),
                CsBlockedReason::ProgressWait => Self::new::<2>(),
                CsBlockedReason::SyncWait => Self::new::<3>(),
                CsBlockedReason::Deferred => Self::new::<4>(),
                CsBlockedReason::Resource => Self::new::<5>(),
                CsBlockedReason::Flush => Self::new::<6>(),
                CsBlockedReason::Unknown => Self::new::<7>(),
            }
        }
    }

    /// CS_FAULT exception type.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsFaultExceptionType {
        /// No error.
        Ok = 0x00,
        /// Shader program executed a KABOOM instruction.
        Kaboom = 0x05,
        /// Iterator terminated.
        CsResourceTerminated = 0x0F,
        /// Command stream bus error.
        CsBusFault = 0x48,
        /// A fault has been inherited.
        CsInheritFault = 0x4B,
        /// Shader invalid Program Counter.
        InstrInvalidPc = 0x50,
        /// Shader invalid instruction.
        InstrInvalidEnc = 0x51,
        /// Shader barrier failure.
        InstrBarrierFault = 0x55,
        /// Invalid descriptor.
        DataInvalidFault = 0x58,
        /// Tile out of bounds.
        TileRangeFault = 0x59,
        /// Address out of bounds.
        AddrRangeFault = 0x5A,
        /// No detailed error information available.
        ImpreciseFault = 0x5B,
        /// Firmware error.
        ResourceEvictionTimeout = 0x69,
    }

    impl TryFrom<Bounded<u32, 8>> for CsFaultExceptionType {
        type Error = Error;

        fn try_from(val: Bounded<u32, 8>) -> Result<Self, Self::Error> {
            match val.get() {
                0x00 => Ok(CsFaultExceptionType::Ok),
                0x05 => Ok(CsFaultExceptionType::Kaboom),
                0x0F => Ok(CsFaultExceptionType::CsResourceTerminated),
                0x48 => Ok(CsFaultExceptionType::CsBusFault),
                0x4B => Ok(CsFaultExceptionType::CsInheritFault),
                0x50 => Ok(CsFaultExceptionType::InstrInvalidPc),
                0x51 => Ok(CsFaultExceptionType::InstrInvalidEnc),
                0x55 => Ok(CsFaultExceptionType::InstrBarrierFault),
                0x58 => Ok(CsFaultExceptionType::DataInvalidFault),
                0x59 => Ok(CsFaultExceptionType::TileRangeFault),
                0x5A => Ok(CsFaultExceptionType::AddrRangeFault),
                0x5B => Ok(CsFaultExceptionType::ImpreciseFault),
                0x69 => Ok(CsFaultExceptionType::ResourceEvictionTimeout),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsFaultExceptionType> for Bounded<u32, 8> {
        fn from(exc_type: CsFaultExceptionType) -> Self {
            (exc_type as u8).into()
        }
    }

    /// CS_FATAL exception type.
    #[derive(Copy, Clone, Debug, PartialEq)]
    #[repr(u8)]
    pub(crate) enum CsFatalExceptionType {
        /// No error.
        Ok = 0x00,
        /// Command stream config invalid.
        CsConfigFault = 0x40,
        /// Command stream marked as unrecoverable. The firmware will not resume it.
        CsUnrecoverable = 0x41,
        /// No endpoints available.
        CsEndpointFault = 0x44,
        /// Command stream bus error.
        CsBusFault = 0x48,
        /// Command stream invalid instruction.
        CsInvalidInstruction = 0x49,
        /// Command stream call stack overflow.
        CsCallStackOverflow = 0x4A,
        /// Firmware error.
        FirmwareInternalError = 0x68,
    }

    impl TryFrom<Bounded<u32, 8>> for CsFatalExceptionType {
        type Error = Error;

        fn try_from(val: Bounded<u32, 8>) -> Result<Self, Self::Error> {
            match val.get() {
                0x00 => Ok(CsFatalExceptionType::Ok),
                0x40 => Ok(CsFatalExceptionType::CsConfigFault),
                0x41 => Ok(CsFatalExceptionType::CsUnrecoverable),
                0x44 => Ok(CsFatalExceptionType::CsEndpointFault),
                0x48 => Ok(CsFatalExceptionType::CsBusFault),
                0x49 => Ok(CsFatalExceptionType::CsInvalidInstruction),
                0x4A => Ok(CsFatalExceptionType::CsCallStackOverflow),
                0x68 => Ok(CsFatalExceptionType::FirmwareInternalError),
                _ => Err(EINVAL),
            }
        }
    }

    impl From<CsFatalExceptionType> for Bounded<u32, 8> {
        fn from(exc_type: CsFatalExceptionType) -> Self {
            (exc_type as u8).into()
        }
    }

    /// STREAM_CONTROL_BLOCK - CS interface control and capabilities.
    ///
    /// This defines the register layout for a single CS interface control block.
    /// Each CS's control block is accessed by calculating its runtime offset.
    pub(super) mod control {
        use kernel::register;

        use super::super::CsControlBlock;

        register! {
            base: CsControlBlock;

            /// CS features.
            pub STREAM_FEATURES(u32) @ 0x00 {
                /// Number of work registers.
                7:0 work_registers;
                /// Number of scoreboards.
                15:8 scoreboards;
                /// Compute jobs are supported.
                16:16 compute => bool;
                /// Fragment jobs are supported.
                17:17 fragment => bool;
                /// Tiler jobs are supported.
                18:18 tiler => bool;
            }

            /// MCU virtual address of CS_KERNEL_INPUT_BLOCK.
            pub STREAM_INPUT_VA(u32) @ 0x04 {
                31:0 value;
            }

            /// MCU virtual address of CS_KERNEL_OUTPUT_BLOCK.
            pub STREAM_OUTPUT_VA(u32) @ 0x08 {
                31:0 value;
            }
        }
    }

    /// CS_KERNEL_INPUT_BLOCK.
    pub(super) mod input {
        use kernel::register;

        use super::{
            super::CsInputBlock,
            CsState,
            CsStateIrqMask, //
        };

        // Command stream control, kernel input area.
        register! {
            base: CsInputBlock;

            /// Command stream request flags.
            pub CS_REQ(u32) @ 0x00 {
                /// Requested command stream state.
                2:0 state ?=> CsState;
                /// Enable extract events.
                4:4 extract_event => bool;
                /// Enable idle events for sync/wait.
                8:8 idle_sync_wait => bool;
                /// Enable idle events for protected mode pending.
                9:9 idle_protm_pend => bool;
                /// Enable idle events for empty ring buffer.
                10:10 idle_empty => bool;
                /// Enable idle events for resource requests.
                11:11 idle_resource_req => bool;
                /// Clear tiler-out-of-memory notification.
                26:26 tiler_oom => bool;
                /// Clear protected mode pending notification.
                27:27 protm_pend => bool;
                /// Clear fatal error notification.
                30:30 fatal => bool;
                /// Clear fault notification.
                31:31 fault => bool;
            }

            /// Command stream configuration.
            pub CS_CONFIG(u32) @ 0x04 {
                3:0 priority;
                15:8 user_doorbell;
            }

            /// Command stream interrupt mask.
            pub CS_ACK_IRQ_MASK(u32) @ 0x0C {
                /// CS state change event.
                2:0 state ?=> CsStateIrqMask;
                /// Extract event.
                4:4 extract_event => bool;
                /// Tiler out of memory.
                26:26 tiler_oom => bool;
                /// Protected mode pending.
                27:27 protm_pend => bool;
                /// Non-recoverable error.
                30:30 fatal => bool;
                /// Recoverable error.
                31:31 fault => bool;
            }

            /// Base pointer for the ring buffer.
            pub CS_BASE(u64) @ 0x10 {
                63:0 pointer;
            }

            /// Size of the ring buffer.
            pub CS_SIZE(u32) @ 0x18 {
                31:0 size;
            }

            /// Pointer to start of heap chunk list.
            pub CS_TILER_HEAP_START(u64) @ 0x20 {
                63:0 pointer;
            }

            /// Pointer to end of heap chunk list.
            pub CS_TILER_HEAP_END(u64) @ 0x28 {
                63:0 pointer;
            }

            /// CS user mode input page address.
            pub CS_USER_INPUT(u64) @ 0x30 {
                63:0 pointer;
            }

            /// CS user mode output page address.
            pub CS_USER_OUTPUT(u64) @ 0x38 {
                63:0 pointer;
            }

            /// Instrumentation buffer configuration.
            pub CS_INSTR_CONFIG(u32) @ 0x40 {
                3:0 jasid;
                7:4 event_size;
                23:16 event_state;
            }

            /// Instrumentation buffer size.
            pub CS_INSTR_BUFFER_SIZE(u32) @ 0x44 {
                31:0 size;
            }

            /// Instrumentation buffer base pointer.
            pub CS_INSTR_BUFFER_BASE(u64) @ 0x48 {
                63:0 pointer;
            }

            /// Instrumentation buffer pointer to insert offset.
            pub CS_INSTR_BUFFER_OFFSET_POINTER(u64) @ 0x50 {
                63:0 pointer;
            }
        }
    }

    /// CS_KERNEL_OUTPUT_BLOCK.
    pub(super) mod output {
        use kernel::register;

        use super::{
            super::CsOutputBlock,
            CsFatalExceptionType,
            CsFaultExceptionType,
            CsSbWaitSource,
            CsState, //
        };
        pub(crate) use super::{
            CsBlockedReason,
            CsWaitCondition, //
        };

        // Command stream control, kernel output area.
        register! {
            base: CsOutputBlock;

            /// Command stream acknowledge flags.
            pub CS_ACK(u32) @ 0x00 {
                /// Current command stream state.
                2:0 state ?=> CsState;
                /// Extract event notification.
                4:4 extract_event => bool;
                /// Tiler out of memory notification.
                26:26 tiler_oom => bool;
                /// Stalled waiting for protected mode.
                27:27 protm_pend => bool;
                /// Unrecoverable error notification.
                30:30 fatal => bool;
                /// Recoverable error notification.
                31:31 fault => bool;
            }

            /// Program pointer current value.
            pub CS_STATUS_CMD_PTR(u64) @ 0x40 {
                /// Program Counter current value.
                63:0 pointer;
            }

            /// Wait condition status register.
            pub CS_STATUS_WAIT(u32) @ 0x48 {
                /// Waiting for scoreboard entry.
                15:0 sb_mask;
                /// Source of scoreboard wait status, if any.
                19:16 sb_source ?=> CsSbWaitSource;
                /// SYNC_WAIT condition.
                27:24 sync_wait_condition ?=> CsWaitCondition;
                /// Waiting for PROGRESS_WAIT instruction.
                28:28 progress_wait => bool;
                /// Waiting for protected execution.
                29:29 protm_pend => bool;
                /// Size of sync object waited for.
                30:30 sync_wait_size => bool;
                /// Waiting for SYNC_WAIT instruction.
                31:31 sync_wait => bool;
            }

            /// Indicates the resources requested by the command stream.
            pub CS_STATUS_REQ_RESOURCE(u32) @ 0x4C {
                /// Compute resources requested.
                0:0 compute_requested => bool;
                /// Fragment resources requested.
                1:1 fragment_requested => bool;
                /// Tiler resources requested.
                2:2 tiler_requested => bool;
                /// IDVS resources requested.
                3:3 idvs_requested => bool;
                /// Compute resources granted.
                16:16 compute_granted => bool;
                /// Fragment resources granted.
                17:17 fragment_granted => bool;
                /// Tiler resources granted.
                18:18 tiler_granted => bool;
                /// IDVS resources granted.
                19:19 idvs_granted => bool;
            }

            /// Sync object pointer.
            pub CS_STATUS_WAIT_SYNC_POINTER(u64) @ 0x50 {
                /// Sync object address.
                63:0 pointer;
            }

            /// Sync object test value, low half.
            pub CS_STATUS_WAIT_SYNC_VALUE(u32) @ 0x58 {
                /// Sync object test value.
                31:0 value;
            }

            /// Scoreboard status.
            pub CS_STATUS_SCOREBOARDS(u32) @ 0x5C {
                /// Which scoreboard entries are non-zero.
                15:0 nonzero;
            }

            /// Blocked reason.
            pub CS_STATUS_BLOCKED_REASON(u32) @ 0x60 {
                3:0 reason => CsBlockedReason;
            }

            /// Sync object test value, high half.
            pub CS_STATUS_WAIT_SYNC_VALUE_HI(u32) @ 0x64 {
                /// Sync object test value.
                31:0 value;
            }

            /// Recoverable fault information.
            pub CS_FAULT(u32) @ 0x80 {
                /// Exception type.
                7:0 exception_type ?=> CsFaultExceptionType;
                /// Exception specific data.
                31:8 exception_data;
            }

            /// Unrecoverable fault information.
            pub CS_FATAL(u32) @ 0x84 {
                /// Exception type.
                7:0 exception_type ?=> CsFatalExceptionType;
                /// Exception specific data.
                31:8 exception_data;
            }

            /// Additional information about a recoverable fault.
            pub CS_FAULT_INFO(u64) @ 0x88 {
                /// Exception specific data.
                63:0 exception_data;
            }

            /// Additional information about a non-recoverable fault.
            pub CS_FATAL_INFO(u64) @ 0x90 {
                /// Exception specific data.
                63:0 exception_data;
            }

            /// Number of vertex/tiling operations started.
            pub CS_HEAP_VT_START(u32) @ 0xC0 {
                31:0 value;
            }

            /// Number of vertex/tiling operations completed.
            pub CS_HEAP_VT_END(u32) @ 0xC4 {
                31:0 value;
            }

            /// Number of fragment completed.
            pub CS_HEAP_FRAG_END(u32) @ 0xCC {
                31:0 value;
            }

            /// Heap context address.
            pub CS_HEAP_ADDRESS(u64) @ 0xD0 {
                63:0 pointer;
            }
        }
    }
}
