// SPDX-License-Identifier: GPL-2.0 or MIT

pub(crate) mod irq;

use core::ops::{
    Deref,
    DerefMut, //
};
use kernel::{
    device::{
        Bound,
        Device, //
    },
    io::{
        poll,
        register::Array,
        Io, //
    },
    nvmem,
    prelude::*,
    time::Delta,
    transmute::AsBytes,
    uapi, //
};

use crate::{
    driver::{
        IoMem,
        TyrDrmDevice,
        TyrDrmRegistrationData, //
    },
    heap,
    irq::{
        quiesce,
        unquiesce, //
    },
    pwr,
    regs::{
        gpu_control::*,
        join_u64,
        pwr_control,
        read_u64_no_tearing, //
    },
    trace, //
};

/// Number of CS work registers the kernel reserves at the top of the
/// register file for its own wrapper prologue/epilogue. The value is constant
/// across all current CSF chips.
pub(crate) const UNPRESERVED_CS_REG_COUNT: u32 = 4;

/// Largest supported `L2_FEATURES.line_size`, the log2 of the L2 cache line
/// size in bytes. A heap context pool at a larger stride does not fit in
/// `u32`.
const MAX_L2_LINE_SIZE: u32 = 24;

static_assert!((heap::MAX_HEAPS_PER_POOL as u64) << MAX_L2_LINE_SIZE <= u32::MAX as u64);

/// CSIF (Command Stream Interface) information.
///
/// # Invariants
///
/// - The layout of this struct is identical to the C `struct drm_panthor_csif_info`.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub(crate) struct CsifInfo(pub(crate) uapi::drm_panthor_csif_info);

impl CsifInfo {
    pub(crate) fn new(
        csg_slot_count: u32,
        cs_slot_count: u32,
        cs_reg_count: u32,
        scoreboard_slot_count: u32,
    ) -> Self {
        Self(uapi::drm_panthor_csif_info {
            csg_slot_count,
            cs_slot_count,
            cs_reg_count,
            scoreboard_slot_count,
            unpreserved_cs_reg_count: UNPRESERVED_CS_REG_COUNT,
            ..Default::default()
        })
    }
}

impl Deref for CsifInfo {
    type Target = uapi::drm_panthor_csif_info;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// SAFETY: `CsifInfo`'s invariant guarantees that it is the same type that is
// already exposed to userspace by the C driver. This implies that it fulfills
// the requirements for `AsBytes`.
//
// This means:
//
// - No implicit padding,
// - No kernel pointers,
// - No interior mutability.
unsafe impl AsBytes for CsifInfo {}

/// Struct containing information that can be queried by userspace. This is read from
/// the GPU's registers.
///
/// # Invariants
///
/// - The layout of this struct is identical to the C `struct drm_panthor_gpu_info`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct GpuInfo(pub(crate) uapi::drm_panthor_gpu_info);

/// Returns the shader-present override from the `shader-present` NVMEM cell,
/// or `shader_present` when the board has no such cell.
fn override_shader_present(dev: &Device<Bound>, shader_present: u64) -> Result<u64> {
    match nvmem::read_variable_le_u64(dev, c"shader-present") {
        Err(e) if e == ENOENT => Ok(shader_present),
        result => result,
    }
}

impl GpuInfo {
    pub(crate) fn new(
        dev: &Device<Bound>,
        io: &IoMem<'_>,
        coherency: CoherencyMode,
    ) -> Result<Self> {
        let gpu_id = io.read(GPU_ID);

        // Architecture 14 and later report the present bitmaps through
        // PWR_CONTROL instead of GPU_CONTROL.
        let (shader_present, tiler_present, l2_present) = if gpu_id.arch_major().get() >= 14 {
            (
                join_u64(
                    io.read(pwr_control::PWR_SHADER_PRESENT_LO).into_raw(),
                    io.read(pwr_control::PWR_SHADER_PRESENT_HI).into_raw(),
                ),
                join_u64(
                    io.read(pwr_control::PWR_TILER_PRESENT_LO).into_raw(),
                    io.read(pwr_control::PWR_TILER_PRESENT_HI).into_raw(),
                ),
                join_u64(
                    io.read(pwr_control::PWR_L2_PRESENT_LO).into_raw(),
                    io.read(pwr_control::PWR_L2_PRESENT_HI).into_raw(),
                ),
            )
        } else {
            (
                join_u64(
                    io.read(SHADER_PRESENT_LO).into_raw(),
                    io.read(SHADER_PRESENT_HI).into_raw(),
                ),
                join_u64(
                    io.read(TILER_PRESENT_LO).into_raw(),
                    io.read(TILER_PRESENT_HI).into_raw(),
                ),
                join_u64(
                    io.read(L2_PRESENT_LO).into_raw(),
                    io.read(L2_PRESENT_HI).into_raw(),
                ),
            )
        };

        let shader_present = override_shader_present(dev, shader_present).inspect_err(|e| {
            if *e != EPROBE_DEFER {
                dev_err!(dev, "Failed to read shader-present nvmem cell: {:?}\n", e);
            }
        })?;

        Ok(Self(uapi::drm_panthor_gpu_info {
            gpu_id: gpu_id.into_raw(),
            gpu_rev: io.read(REVIDR).into_raw(),
            csf_id: io.read(CSF_ID).into_raw(),
            l2_features: io.read(L2_FEATURES).into_raw(),
            tiler_features: io.read(TILER_FEATURES).into_raw(),
            mem_features: io.read(MEM_FEATURES).into_raw(),
            mmu_features: io.read(MMU_FEATURES).into_raw(),
            thread_features: io.read(THREAD_FEATURES).into_raw(),
            max_threads: io.read(THREAD_MAX_THREADS).into_raw(),
            thread_max_workgroup_size: io.read(THREAD_MAX_WORKGROUP_SIZE).into_raw(),
            thread_max_barrier_size: io.read(THREAD_MAX_BARRIER_SIZE).into_raw(),
            coherency_features: io.read(COHERENCY_FEATURES).into_raw(),
            texture_features: [
                io.read(TEXTURE_FEATURES::at(0)).supported_formats().get(),
                io.read(TEXTURE_FEATURES::at(1)).supported_formats().get(),
                io.read(TEXTURE_FEATURES::at(2)).supported_formats().get(),
                io.read(TEXTURE_FEATURES::at(3)).supported_formats().get(),
            ],
            as_present: io.read(AS_PRESENT).into_raw(),
            selected_coherency: coherency as u32,
            shader_present,
            l2_present,
            tiler_present,
            core_features: io.read(CORE_FEATURES).into_raw(),
            gpu_features: join_u64(
                io.read(GPU_FEATURES_LO).into_raw(),
                io.read(GPU_FEATURES_HI).into_raw(),
            ),
            // Zero unsupported and newly added UAPI fields.
            ..pin_init::zeroed()
        }))
    }

    pub(crate) fn log(&self, dev: &Device<Bound>) {
        let gpu_id = GPU_ID::from_raw(self.gpu_id);

        dev_info!(
            dev,
            "mali-{} GPU_ID 0x{:x} major 0x{:x} minor 0x{:x} status 0x{:x}",
            self.model_name(),
            gpu_id.into_raw(),
            gpu_id.ver_major().get(),
            gpu_id.ver_minor().get(),
            gpu_id.ver_status().get()
        );

        dev_info!(
            dev,
            "Features: L2:{:#x} Tiler:{:#x} Mem:{:#x} MMU:{:#x} AS:{:#x}",
            self.l2_features,
            self.tiler_features,
            self.mem_features,
            self.mmu_features,
            self.as_present,
        );

        dev_info!(
            dev,
            "shader_present=0x{:016x} l2_present=0x{:016x} tiler_present=0x{:016x}",
            self.shader_present,
            self.l2_present,
            self.tiler_present,
        );
    }

    pub(crate) fn check_l2_line_size(&self, dev: &Device<Bound>) -> Result {
        let line_size = L2_FEATURES::from_raw(self.l2_features).line_size().get();
        if line_size > MAX_L2_LINE_SIZE {
            dev_err!(dev, "Unsupported L2 line size: {}\n", line_size);
            return Err(EINVAL);
        }
        Ok(())
    }

    pub(crate) fn heap_context_stride(&self) -> u32 {
        let line_size = 1u32 << L2_FEATURES::from_raw(self.l2_features).line_size().get();
        let heap_context_size = 32u32;

        heap_context_size.next_multiple_of(line_size)
    }

    /// Returns the product name, or `"unknown"` for an unrecognized GPU.
    fn model_name(&self) -> &'static str {
        let gpu_id = GPU_ID::from_raw(self.gpu_id);
        let arch_major = gpu_id.arch_major().get();
        let prod_major = gpu_id.prod_major().get();
        let ray_intersection = (self.gpu_features & GPU_FEATURES_RAY_INTERSECTION) != 0;
        let shader_core_count = self.shader_present.count_ones();

        match (arch_major, prod_major) {
            (10, 2) => "g710",
            (10, 3) => "g510",
            (10, 4) => "g310",
            (10, 7) => "g610",
            (11, 2) => {
                if shader_core_count >= 10 && ray_intersection {
                    "g715-immortalis"
                } else if shader_core_count >= 7 {
                    "g715"
                } else {
                    "g615"
                }
            }
            (11, 3) => "g615",
            (12, 0) => {
                if shader_core_count >= 10 && ray_intersection {
                    "g720-immortalis"
                } else if shader_core_count >= 6 {
                    "g720"
                } else {
                    "g620"
                }
            }
            (12, 1) => "g620",
            (13, 0) => {
                if shader_core_count >= 10 && ray_intersection {
                    "g925-immortalis"
                } else if shader_core_count >= 6 {
                    "g725"
                } else {
                    "g625"
                }
            }
            (13, 1) => "g625",
            (14, 0) => "g1-ultra",
            (14, 1) => "g1-premium",
            (14, 3) => "g1-pro",
            _ => "unknown",
        }
    }
}

impl Deref for GpuInfo {
    type Target = uapi::drm_panthor_gpu_info;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for GpuInfo {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

// SAFETY: `GpuInfo`'s invariant guarantees that it is the same type that is
// already exposed to userspace by the C driver. This implies that it fulfills
// the requirements for `AsBytes`.
//
// This means:
//
// - No implicit padding,
// - No kernel pointers,
// - No interior mutability.
unsafe impl AsBytes for GpuInfo {}

/// `gpu_features` bit set when the GPU supports ray intersection.
const GPU_FEATURES_RAY_INTERSECTION: u64 = 1 << 2;

/// `gpu_features` bit set when the GPU has a neural engine.
pub(crate) const GPU_FEATURES_NEURAL_ENGINE: u64 = 1 << 4;

/// `gpu_features` bit set when the GPU has a ray traversal unit.
const GPU_FEATURES_RAY_TRAVERSAL: u64 = 1 << 5;

/// Selects the coherency protocol to program into `COHERENCY_ENABLE`.
///
/// The ACE protocol has never been supported for CSF GPUs.
pub(crate) fn select_coherency(
    dev: &Device<Bound>,
    io: &IoMem<'_>,
    coherent: bool,
) -> Result<CoherencyMode> {
    if !coherent {
        return Ok(CoherencyMode::None);
    }

    if io.read(COHERENCY_FEATURES).ace_lite() {
        Ok(CoherencyMode::AceLite)
    } else {
        dev_err!(dev, "Coherency not supported by the device\n");
        Err(EOPNOTSUPP)
    }
}

/// Per-SoC match data attached to a device-tree `compatible`.
///
/// The ASN hash must be reprogrammed each time the L2 block powers up.
#[derive(Clone, Copy, Default)]
pub(crate) struct SocData {
    /// Custom L2 ASN hash to program before L2 power-up, or `None` to keep
    /// the hardware default.
    pub(crate) asn_hash: Option<[u32; 3]>,
}

/// Hardware operations selected by GPU architecture major.
///
/// Bound once at probe and dispatched at reset and L2 power transitions.
#[derive(Clone, Copy)]
pub(crate) enum HwOps {
    /// Architectures 10 through 13.
    V10,
    /// Architecture 14, driving resets and power through PWR_CONTROL.
    V14 {
        /// Whether the GPU has a ray traversal unit, a subdomain of the
        /// shader power domain.
        has_rtu: bool,
        /// Whether the GPU has a neural engine, which has its own power
        /// domain.
        has_neural: bool,
        /// L2 domain present bitmap.
        l2_present: u64,
    },
}

impl HwOps {
    /// Selects the operations for the GPU behind `io`.
    pub(crate) fn bind(io: &IoMem<'_>) -> Result<Self> {
        match io.read(GPU_ID).arch_major().get() {
            10..=13 => Ok(Self::V10),
            14 => {
                let gpu_features = join_u64(
                    io.read(GPU_FEATURES_LO).into_raw(),
                    io.read(GPU_FEATURES_HI).into_raw(),
                );

                Ok(Self::V14 {
                    has_rtu: gpu_features & GPU_FEATURES_RAY_TRAVERSAL != 0,
                    has_neural: gpu_features & GPU_FEATURES_NEURAL_ENGINE != 0,
                    l2_present: join_u64(
                        io.read(pwr_control::PWR_L2_PRESENT_LO).into_raw(),
                        io.read(pwr_control::PWR_L2_PRESENT_HI).into_raw(),
                    ),
                })
            }
            _ => Err(EOPNOTSUPP),
        }
    }

    fn soft_reset(self, dev: &Device, io: &IoMem<'_>) -> Result {
        match self {
            Self::V10 => soft_reset(dev, io),
            Self::V14 { .. } => pwr::reset_soft(dev, io),
        }
    }

    pub(crate) fn l2_power_off(self, dev: &Device, io: &IoMem<'_>) -> Result {
        match self {
            Self::V10 => l2_power_off(dev, io),
            Self::V14 {
                has_rtu,
                has_neural,
                l2_present,
            } => pwr::l2_power_off(dev, io, l2_present, has_rtu, has_neural),
        }
    }

    fn l2_power_on(
        self,
        dev: &Device,
        io: &IoMem<'_>,
        coherency: CoherencyMode,
        soc_data: SocData,
    ) -> Result {
        match self {
            Self::V10 => l2_power_on(dev, io, coherency, soc_data),
            // The PWR_CONTROL path programs neither the coherency mode nor
            // the ASN hash.
            Self::V14 {
                has_rtu,
                has_neural,
                l2_present,
            } => pwr::l2_power_on(dev, io, l2_present, has_rtu, has_neural),
        }
    }

    /// Runs one synchronous GPU reset pass.
    ///
    /// On success, the GPU is left in a state suitable for reinitialization.
    pub(crate) fn reset(
        self,
        dev: &Device,
        io: &IoMem<'_>,
        coherency: CoherencyMode,
        soc_data: SocData,
    ) -> Result {
        self.soft_reset(dev, io)?;
        self.l2_power_on(dev, io, coherency, soc_data)?;
        Ok(())
    }
}

/// Timeout for an L2 power transition to complete.
const L2_TRANSITION_TIMEOUT: Delta = Delta::from_millis(20);

/// Waits for an L2 power transition in progress to complete.
fn l2_wait_transition(io: &IoMem<'_>) -> Result {
    poll::read_poll_timeout(
        || Ok(io.read(L2_PWRTRANS_LO)),
        |status| status.changing() == 0,
        Delta::from_micros(100),
        L2_TRANSITION_TIMEOUT,
    )?;

    Ok(())
}

/// Powers off the L2 block.
fn l2_power_off(dev: &Device, io: &IoMem<'_>) -> Result {
    l2_wait_transition(io).inspect_err(|_| dev_err!(dev, "Failed to power off the GPU.\n"))?;

    io.write_reg(L2_PWROFF_LO::zeroed().with_const_request::<1>());

    l2_wait_transition(io).inspect_err(|_| dev_err!(dev, "Failed to power off the GPU.\n"))?;

    Ok(())
}

/// Programs the custom L2 ASN hash, if the SoC data has one.
///
/// The hash needs architecture 11 or newer. Older cores log an error
/// and keep the default hash.
fn l2_config_set(dev: &Device, io: &IoMem<'_>, soc_data: SocData) {
    let Some(asn_hash) = soc_data.asn_hash else {
        return;
    };

    if io.read(GPU_ID).arch_major().get() < 11 {
        dev_err!(dev, "Custom ASN hash not supported by the device\n");
        return;
    }

    io.write(GPU_ASN_HASH::at(0), GPU_ASN_HASH::from_raw(asn_hash[0]));
    io.write(GPU_ASN_HASH::at(1), GPU_ASN_HASH::from_raw(asn_hash[1]));
    io.write(GPU_ASN_HASH::at(2), GPU_ASN_HASH::from_raw(asn_hash[2]));

    io.write_reg(io.read(L2_CONFIG).with_asn_hash_enable(true));
}

/// Powers on the l2 block.
fn l2_power_on(
    dev: &Device,
    io: &IoMem<'_>,
    coherency: CoherencyMode,
    soc_data: SocData,
) -> Result {
    // The coherency protocol must be selected before the L2 powers up.
    io.write_reg(COHERENCY_ENABLE::zeroed().with_l2_cache_protocol_select(coherency));
    l2_config_set(dev, io, soc_data);

    l2_wait_transition(io).inspect_err(|_| dev_err!(dev, "Failed to power on the GPU.\n"))?;

    io.write_reg(L2_PWRON_LO::zeroed().with_const_request::<1>());

    let r = poll::read_poll_timeout(
        || Ok(io.read(L2_READY_LO)),
        |status| status.ready() == 1,
        Delta::from_millis(1),
        Delta::from_millis(100),
    )
    .inspect_err(|_| dev_err!(dev, "Failed to power on the GPU."));

    let errno = match &r {
        Ok(_) => 0,
        Err(e) => e.to_errno(),
    };
    trace::l2_power_on(errno);
    r?;

    trace_shader_power_state(io);

    Ok(())
}

/// Issues a soft reset command and waits for reset-complete IRQ status.
fn soft_reset(dev: &Device, io: &IoMem<'_>) -> Result {
    // Clear any stale reset-complete IRQ state before issuing a new soft reset.
    io.write_reg(GPU_IRQ_CLEAR::zeroed().with_reset_completed(true));

    io.write_reg(GPU_COMMAND::reset(ResetMode::SoftReset));

    poll::read_poll_timeout(
        || Ok(io.read(GPU_IRQ_RAWSTAT)),
        |status| status.reset_completed(),
        Delta::from_millis(1),
        Delta::from_millis(100),
    )
    .inspect_err(|_| dev_err!(dev, "GPU reset timed out."))?;

    Ok(())
}

/// Masks the interrupts and powers the L2 block off for runtime suspend.
pub(crate) fn suspend(
    tdev: &TyrDrmDevice,
    reg_data: &TyrDrmRegistrationData<'_>,
    io: &IoMem<'_>,
) -> Result {
    quiesce(&reg_data.gpu_irq, io, irq::gpu_irq_disable);
    let result = tdev.hw_ops.l2_power_off(reg_data.pdev.as_ref(), io);
    trace::pm_hw(
        trace::PmHwStep::L2Off,
        result.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    if let Some(pwr_irq) = &reg_data.pwr_irq {
        quiesce(pwr_irq, io, pwr::pwr_irq_disable);
    }
    result
}

/// Powers the L2 block on and unmasks the interrupts for runtime resume.
pub(crate) fn resume(
    tdev: &TyrDrmDevice,
    reg_data: &TyrDrmRegistrationData<'_>,
    io: &IoMem<'_>,
) -> Result {
    if let Some(pwr_irq) = &reg_data.pwr_irq {
        unquiesce(pwr_irq, io, pwr::pwr_irq_enable);
    }
    unquiesce(&reg_data.gpu_irq, io, irq::gpu_irq_enable);
    let l2_res = tdev
        .hw_ops
        .l2_power_on(reg_data.pdev.as_ref(), io, tdev.coherency, tdev.soc_data);
    trace::pm_hw(
        trace::PmHwStep::L2On,
        l2_res.as_ref().err().map_or(0, |e| e.to_errno()),
    );
    l2_res
}

/// Snapshots shader-domain power state for tracing. Used to diagnose
/// firmware allocation failures that stem from cores not being powered
/// on.
pub(crate) fn trace_shader_power_state(io: &IoMem<'_>) {
    if !trace::shader_power_state_enabled() {
        return;
    }
    let ready = read_u64_no_tearing(
        || io.read(SHADER_READY_LO).into_raw(),
        || io.read(SHADER_READY_HI).into_raw(),
    );
    let pwrtrans = read_u64_no_tearing(
        || io.read(SHADER_PWRTRANS_LO).into_raw(),
        || io.read(SHADER_PWRTRANS_HI).into_raw(),
    );
    let pwractive = read_u64_no_tearing(
        || io.read(SHADER_PWRACTIVE_LO).into_raw(),
        || io.read(SHADER_PWRACTIVE_HI).into_raw(),
    );
    trace::shader_power_state(ready, pwrtrans, pwractive);
}
