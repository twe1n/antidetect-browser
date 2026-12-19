//! Real machines, drawn as one whole device instead of four independent dice.
//!
//! The seed used to pick screen, cores, memory and GPU separately, so a profile
//! could be "1920×1080 + 24 cores + 8 GB + RTX 3060": nobody owns that box, and
//! a contradiction like that is what a detector actually flags. Here each entry
//! is a configuration that exists in the wild (screen/dpr, cores, memory, GPU in
//! one row), so the four surfaces can never disagree.
//!
//! Renderer strings keep the ANGLE `(0x0000XXXX)` PCI id that a real Windows
//! Chrome prints. Dropping it is a cheap tell: the id is the same for every
//! machine with that GPU, so it can be copied from a real `chrome://gpu`.

/// One plausible Windows 11 desktop or laptop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Device {
    pub screen: (u32, u32, f64),
    pub cores: u32,
    pub mem: u32,
    pub gpu: (&'static str, &'static str),
    /// True when the machine has a touchscreen, which `maxTouchPoints` reports.
    pub touch: bool,
}

const fn dev(
    screen: (u32, u32, f64),
    cores: u32,
    mem: u32,
    gpu: (&'static str, &'static str),
    touch: bool,
) -> Device {
    Device { screen, cores, mem, gpu, touch }
}

const NVIDIA: &str = "Google Inc. (NVIDIA)";
const AMD: &str = "Google Inc. (AMD)";
const INTEL: &str = "Google Inc. (Intel)";
const ANGLE_NV_1660S: &str = "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_NV_3070: &str = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 (0x00002488) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_NV_1060: &str = "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 6GB (0x00001C03) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_NV_3060: &str = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_NV_2060: &str = "ANGLE (NVIDIA, NVIDIA GeForce RTX 2060 (0x00001F08) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_AMD_6600: &str = "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_AMD_580: &str = "ANGLE (AMD, AMD Radeon RX 580 Series (0x000067DF) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_AMD_VEGA: &str = "ANGLE (AMD, AMD Radeon(TM) Graphics (0x00001638) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_INTEL_630: &str = "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_INTEL_XE: &str = "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_INTEL_UHD620: &str = "ANGLE (Intel, Intel(R) UHD Graphics 620 (0x00005917) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const ANGLE_INTEL_770: &str = "ANGLE (Intel, Intel(R) Arc(TM) A770 Graphics (0x000056A0) Direct3D11 vs_5_0 ps_5_0, D3D11)";

/// Configurations real people own, ordered roughly by how common they are.
/// Everything here is a full Windows desktop; touch laptops are marked.
pub const DEVICES: &[Device] = &[
    // mainstream 1080p desktop / laptop
    dev((1920, 1080, 1.0), 8, 16, (NVIDIA, ANGLE_NV_1660S), false),
    dev((1920, 1080, 1.0), 6, 16, (NVIDIA, ANGLE_NV_1060), false),
    dev((1920, 1080, 1.0), 8, 16, (AMD, ANGLE_AMD_580), false),
    dev((1920, 1080, 1.0), 4, 8, (INTEL, ANGLE_INTEL_630), false),
    dev((1920, 1080, 1.0), 12, 32, (NVIDIA, ANGLE_NV_2060), false),
    dev((1920, 1080, 1.0), 16, 16, (AMD, ANGLE_AMD_6600), false),
    // laptops
    dev((1366, 768, 1.0), 4, 8, (INTEL, ANGLE_INTEL_UHD620), false),
    dev((1536, 864, 1.25), 4, 8, (INTEL, ANGLE_INTEL_XE), true),
    dev((1920, 1080, 1.25), 8, 16, (INTEL, ANGLE_INTEL_XE), true),
    dev((1920, 1080, 1.5), 12, 16, (INTEL, ANGLE_INTEL_XE), true),
    dev((1920, 1080, 1.0), 8, 16, (AMD, ANGLE_AMD_VEGA), false),
    dev((1600, 900, 1.0), 4, 8, (AMD, ANGLE_AMD_VEGA), false),
    // 1440p / gaming
    dev((2560, 1440, 1.0), 8, 32, (NVIDIA, ANGLE_NV_3070), false),
    dev((2560, 1440, 1.0), 16, 32, (NVIDIA, ANGLE_NV_3060), false),
    dev((2560, 1440, 1.25), 16, 32, (NVIDIA, ANGLE_NV_3070), false),
    dev((2560, 1440, 1.0), 12, 32, (AMD, ANGLE_AMD_6600), false),
    // ultrawide / 4K
    dev((3440, 1440, 1.0), 16, 32, (NVIDIA, ANGLE_NV_3070), false),
    dev((1920, 1200, 1.0), 8, 16, (NVIDIA, ANGLE_NV_1660S), false),
    dev((3840, 2160, 1.5), 16, 64, (NVIDIA, ANGLE_NV_3070), false),
    dev((3840, 2160, 1.0), 24, 64, (INTEL, ANGLE_INTEL_770), false),
    // older / budget boxes that are still common in the wild
    dev((1280, 1024, 1.0), 2, 4, (INTEL, ANGLE_INTEL_630), false),
    dev((1440, 900, 1.0), 4, 4, (INTEL, ANGLE_INTEL_UHD620), false),
    dev((1366, 768, 1.0), 2, 4, (AMD, ANGLE_AMD_VEGA), false),
    dev((1680, 1050, 1.0), 4, 8, (NVIDIA, ANGLE_NV_1060), false),
    // workstations
    dev((1920, 1080, 1.0), 32, 64, (NVIDIA, ANGLE_NV_3060), false),
    dev((2560, 1440, 1.0), 24, 64, (AMD, ANGLE_AMD_6600), false),
];

/// The GL limits every Chrome-on-Windows-11/ANGLE-D3D11 build answers, measured
/// on this machine's real driver and on the swiftshader path. They are constant
/// across GPUs from 2017 to 2023 because ANGLE clamps to D3D11's maximums, so the
/// lie we must avoid is the *other* direction: swiftshader reports smaller
/// values (8192/2048), which is what a detector compares against the renderer.
/// Keeping this map means a profile claiming an RTX does not answer 8192.
pub fn gl_limits() -> serde_json::Value {
    serde_json::json!({
        "MAX_TEXTURE_SIZE": 16384,
        "MAX_CUBE_MAP_TEXTURE_SIZE": 16384,
        "MAX_RENDERBUFFER_SIZE": 16384,
        "MAX_VIEWPORT_DIMS": [32767, 32767],
        "MAX_VERTEX_ATTRIBS": 16,
        "MAX_TEXTURE_MAX_ANISOTROPY_EXT": 16,
    })
}

/// One device per seed, drawn as a whole. The index is what the seed commits to;
/// a new entry may only ever be appended, or every existing profile silently
/// changes machine.
pub fn pick_device(seed_index: u64) -> &'static Device {
    &DEVICES[(seed_index % DEVICES.len() as u64) as usize]
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing in the table may be a configuration that does not exist: the
    /// point of the module is that the four dice are correlated.
    #[test]
    fn every_device_is_believable() {
        assert!(DEVICES.len() >= 20, "a small table re-creates the fingerprint problem");
        for d in DEVICES {
            let (w, h, dpr) = d.screen;
            assert!(w >= 1280 && h >= 720, "{w}x{h} is not a Windows desktop");
            assert!((1.0..=2.0).contains(&dpr), "dpr {dpr} is out of range");
            assert!((2..=32).contains(&d.cores), "cores {}", d.cores);
            assert!((4..=64).contains(&d.mem), "memory {}", d.mem);
            // Integrated graphics do not come with 64 GB, discrete cards do not
            // ship with 2 GB system memory.
            if d.gpu.1.contains("UHD Graphics") {
                assert!(d.mem <= 16, "integrated GPU with {} GB", d.mem);
                assert!(d.cores <= 8, "integrated GPU with {} cores", d.cores);
            }
            if d.cores <= 2 {
                assert!(d.mem <= 8, "{} cores with {} GB", d.cores, d.mem);
            }
            // A renderer a real Chrome prints carries the PCI id.
            assert!(d.gpu.1.contains("(0x0000"), "renderer without PCI id: {}", d.gpu.1);
        }
    }

    /// Appending to the table is the only safe edit: an existing profile's seed
    /// maps to an index, so reordering would rotate every machine in the wild.
    #[test]
    fn pick_is_stable_for_a_seed() {
        let a = pick_device(7);
        let b = pick_device(7);
        assert!(std::ptr::eq(a, b));
        assert!(pick_device(0).cores > 0);
        assert!(std::ptr::eq(pick_device(DEVICES.len() as u64), pick_device(0)), "wraps, never panics");
    }

    /// The GL caps a swiftshader/headless path answers are lower than these;
    /// the map exists so a profile claiming a discrete GPU does not look like
    /// software rendering.
    #[test]
    fn gl_limits_are_the_desktop_ones() {
        let l = gl_limits();
        assert_eq!(l["MAX_TEXTURE_SIZE"], 16384);
        assert_eq!(l["MAX_RENDERBUFFER_SIZE"], 16384);
    }
}
