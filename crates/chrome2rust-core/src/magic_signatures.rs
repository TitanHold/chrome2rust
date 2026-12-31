use super::*;

pub fn detect_magic_bytes(b: &[u8]) -> Option<(&'static str, &'static str, &'static str, DetectionSource)> {
    let len = b.len();
    if len == 0 {
        return None;
    }

    // PNG / APNG
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        let head = &b[..len.min(512)];
        let desc = if find_subslice(head, b"acTL").is_some() {
            "APNG Animated Image"
        } else {
            "PNG Image"
        };
        return Some(("image/png", "png", desc, DetectionSource::MagicSignature));
    }

    // JPEG
    if len >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff {
        return Some(("image/jpeg", "jpg", "JPEG Image", DetectionSource::MagicSignature));
    }

    // GIF
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        return Some(("image/gif", "gif", "GIF Image", DetectionSource::MagicSignature));
    }

    // RIFF container: WEBP / WAVE / AVI / ANI
    if len >= 12 && b.starts_with(b"RIFF") {
        match &b[8..12] {
            b"WEBP" => {
                return Some((
                    "image/webp",
                    "webp",
                    "WebP Image (RIFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            b"WAVE" => {
                return Some((
                    "audio/wav",
                    "wav",
                    "WAV Audio (RIFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            b"AVI " => {
                return Some((
                    "video/x-msvideo",
                    "avi",
                    "AVI Video (RIFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            b"ACON" => {
                return Some((
                    "application/x-navi-animation",
                    "ani",
                    "Windows Animated Cursor",
                    DetectionSource::ContainerInspection,
                ));
            }
            _ => {}
        }
    }

    // JPEG XL (codestream or ISOBMFF container)
    if b.starts_with(b"\xff\x0a") || b.starts_with(b"\x00\x00\x00\x0cJXL \r\n\x87\n") {
        return Some(("image/jxl", "jxl", "JPEG XL Image", DetectionSource::MagicSignature));
    }

    // JPEG 2000
    if b.starts_with(b"\x00\x00\x00\x0cjP  \r\n\x87\n") {
        return Some(("image/jp2", "jp2", "JPEG 2000 Image", DetectionSource::MagicSignature));
    }

    // ISO BMFF (AVIF, HEIC, HEIF, MP4, M4A, MOV, fMP4 M4S)
    if len >= 12
        && let Some(hit) = detect_isobmff(b)
    {
        return Some(hit);
    }

    // ICO / CUR (verify resource count & directory bounds)
    if len >= 22 && (b.starts_with(b"\x00\x00\x01\x00") || b.starts_with(b"\x00\x00\x02\x00")) {
        let count = u16::from_le_bytes([b[4], b[5]]) as usize;
        if (1..=64).contains(&count) && b[9] == 0 {
            if b[2] == 1 {
                return Some((
                    "image/x-icon",
                    "ico",
                    "Windows Icon (ICO)",
                    DetectionSource::MagicSignature,
                ));
            }
            return Some((
                "image/cur",
                "cur",
                "Windows Cursor (CUR)",
                DetectionSource::MagicSignature,
            ));
        }
    }

    // BMP (verify DIB header size)
    if len >= 26 && b.starts_with(b"BM") {
        let dib_size = u32::from_le_bytes([b[14], b[15], b[16], b[17]]);
        if matches!(dib_size, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
            return Some(("image/bmp", "bmp", "BMP Bitmap Image", DetectionSource::MagicSignature));
        }
    }

    // TIFF
    if b.starts_with(b"II*\x00") || b.starts_with(b"MM\x00*") {
        return Some(("image/tiff", "tiff", "TIFF Image", DetectionSource::MagicSignature));
    }

    // PSD & DDS
    if len >= 26 && b.starts_with(b"8BPS\x00\x01") {
        return Some((
            "image/vnd.adobe.photoshop",
            "psd",
            "Adobe Photoshop Document",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 128 && b.starts_with(b"DDS ") && u32::from_le_bytes([b[4], b[5], b[6], b[7]]) == 124 {
        return Some((
            "image/vnd.ms-dds",
            "dds",
            "DirectDraw Surface Texture",
            DetectionSource::MagicSignature,
        ));
    }

    // Fonts: WOFF2, WOFF, OTF, TTC, TTF, EOT
    if b.starts_with(b"wOF2") {
        return Some(("font/woff2", "woff2", "WOFF2 Web Font", DetectionSource::MagicSignature));
    }
    if b.starts_with(b"wOFF") {
        return Some(("font/woff", "woff", "WOFF Web Font", DetectionSource::MagicSignature));
    }
    if b.starts_with(b"OTTO") {
        return Some((
            "font/otf",
            "otf",
            "OpenType Font (CFF)",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"ttcf") && len >= 12 {
        return Some((
            "font/collection",
            "ttc",
            "TrueType Font Collection",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 28 && (b.starts_with(b"\x00\x01\x00\x00") || b.starts_with(b"true")) && looks_like_sfnt_ttf(b) {
        return Some(("font/ttf", "ttf", "TrueType Font", DetectionSource::ContainerInspection));
    }
    if len >= 82 && &b[34..36] == b"LP" && matches!(b[36..40], [0, 0, 1, 0] | [1, 0, 2, 0] | [2, 0, 2, 0]) {
        return Some((
            "application/vnd.ms-fontobject",
            "eot",
            "Embedded OpenType Font",
            DetectionSource::MagicSignature,
        ));
    }

    // WebAssembly
    if b.starts_with(b"\x00asm\x01\x00\x00\x00") {
        return Some((
            "application/wasm",
            "wasm",
            "WebAssembly Binary Module",
            DetectionSource::MagicSignature,
        ));
    }

    // WebM / Matroska (EBML)
    if len >= 16 && b.starts_with(b"\x1a\x45\xdf\xa3") {
        let head = &b[..len.min(128)];
        if find_subslice(head, b"webm").is_some() {
            return Some((
                "video/webm",
                "webm",
                "WebM Media Container",
                DetectionSource::ContainerInspection,
            ));
        }
        return Some((
            "video/x-matroska",
            "mkv",
            "Matroska Media Container",
            DetectionSource::ContainerInspection,
        ));
    }

    // Ogg container
    if len >= 36 && b.starts_with(b"OggS") {
        let head = &b[..len.min(128)];
        if find_subslice(head, b"OpusHead").is_some() {
            return Some((
                "audio/opus",
                "opus",
                "Opus Audio (Ogg)",
                DetectionSource::ContainerInspection,
            ));
        }
        if find_subslice(head, b"\x80theora").is_some() {
            return Some((
                "video/ogg",
                "ogv",
                "Ogg Theora Video",
                DetectionSource::ContainerInspection,
            ));
        }
        return Some((
            "audio/ogg",
            "ogg",
            "Ogg Vorbis Audio",
            DetectionSource::ContainerInspection,
        ));
    }

    // FLAC, MIDI, FLV, MP3 (ID3), MPEG-TS
    if b.starts_with(b"fLaC") {
        return Some((
            "audio/flac",
            "flac",
            "FLAC Lossless Audio",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 14 && b.starts_with(b"MThd\x00\x00\x00\x06") {
        return Some(("audio/midi", "mid", "MIDI Sequence", DetectionSource::MagicSignature));
    }
    if len >= 9 && b.starts_with(b"FLV\x01") {
        return Some((
            "video/x-flv",
            "flv",
            "Flash Video (FLV)",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 10 && b.starts_with(b"ID3") && b[3] <= 4 {
        return Some(("audio/mpeg", "mp3", "MP3 Audio (ID3)", DetectionSource::MagicSignature));
    }
    if looks_like_raw_aac_adts(b) {
        return Some((
            "audio/aac",
            "aac",
            "AAC Audio (ADTS)",
            DetectionSource::ContainerInspection,
        ));
    }
    if looks_like_raw_mp3_frames(b) {
        return Some((
            "audio/mpeg",
            "mp3",
            "MP3 Audio (MPEG Frames)",
            DetectionSource::ContainerInspection,
        ));
    }
    if len >= 377 && b[0] == 0x47 && b[188] == 0x47 && b[376] == 0x47 {
        return Some((
            "video/mp2t",
            "ts",
            "MPEG Transport Stream",
            DetectionSource::ContainerInspection,
        ));
    }
    if len >= 389 && b[4] == 0x47 && b[196] == 0x47 && b[388] == 0x47 {
        return Some((
            "video/mp2t",
            "m2ts",
            "MPEG-2 Transport Stream (M2TS/BDAV)",
            DetectionSource::ContainerInspection,
        ));
    }

    // PDF & PostScript
    if b.starts_with(b"%PDF-") {
        return Some((
            "application/pdf",
            "pdf",
            "PDF Document",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"%!PS-Adobe-") {
        return Some((
            "application/postscript",
            "ps",
            "PostScript Document",
            DetectionSource::MagicSignature,
        ));
    }

    // Chrome Extension CRX (v2/v3)
    if len >= 12 && b.starts_with(b"Cr24") && matches!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 2 | 3) {
        return Some((
            "application/x-chrome-extension",
            "crx",
            "Chrome Extension Package (CRX)",
            DetectionSource::MagicSignature,
        ));
    }

    // Flash SWF
    if len >= 8 && (b.starts_with(b"FWS") || b.starts_with(b"CWS") || b.starts_with(b"ZWS")) && (1..=60).contains(&b[3])
    {
        return Some((
            "application/x-shockwave-flash",
            "swf",
            "Adobe Flash (SWF)",
            DetectionSource::MagicSignature,
        ));
    }

    // WebBundle (Signed HTTP Exchanges / Chrome WebBundle)
    if b.starts_with(b"\x84\x48\xf0\x9f\x8c\x90\xf0\x9f\x93\xa6")
        || b.starts_with(b"\x86\x48\xf0\x9f\x8c\x90\xf0\x9f\x93\xa6")
    {
        return Some((
            "application/webbundle",
            "wbn",
            "WebBundle Archive",
            DetectionSource::MagicSignature,
        ));
    }

    // SQLite 3 Database
    if b.starts_with(b"SQLite format 3\0") {
        return Some((
            "application/vnd.sqlite3",
            "sqlite",
            "SQLite 3 Database",
            DetectionSource::MagicSignature,
        ));
    }

    // Windows PE Executable / DLL (verify e_lfanew -> PE\0\0 header)
    if let Some(pe) = detect_pe(b) {
        return Some(pe);
    }

    // ELF Executable / Shared Object
    if len >= 20 && b.starts_with(b"\x7fELF") && (1..=2).contains(&b[4]) && (1..=2).contains(&b[5]) {
        let e_type = if b[5] == 1 {
            u16::from_le_bytes([b[16], b[17]])
        } else {
            u16::from_be_bytes([b[16], b[17]])
        };
        if e_type == 3 {
            return Some((
                "application/x-sharedlib",
                "so",
                "ELF Shared Object / PIE",
                DetectionSource::MagicSignature,
            ));
        }
        return Some((
            "application/x-elf",
            "elf",
            "ELF Binary",
            DetectionSource::MagicSignature,
        ));
    }

    // Mach-O Executable / Fat Binary
    if len >= 20
        && matches!(
            &b[0..4],
            [0xfe, 0xed, 0xfa, 0xce] | [0xfe, 0xed, 0xfa, 0xcf] | [0xce, 0xfa, 0xed, 0xfe] | [0xcf, 0xfa, 0xed, 0xfe]
        )
    {
        return Some((
            "application/x-mach-binary",
            "macho",
            "Mach-O Executable / Dylib",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 28 && &b[0..4] == b"\xca\xfe\xba\xbe" && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) <= 16 {
        return Some((
            "application/x-mach-binary",
            "macho",
            "Mach-O Universal Binary",
            DetectionSource::MagicSignature,
        ));
    }

    // ZIP + OOXML / JAR / APK / EPUB container inspection
    if len >= 30 && (b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06")) {
        return Some(inspect_zip_container(b));
    }

    // Microsoft OLE2 Compound File Binary Format (DOC/XLS/PPT/MSI)
    if b.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        let head = &b[..len.min(4096)];
        if find_subslice(head, b"WordDocument").is_some() || find_utf16_le(head, "WordDocument") {
            return Some((
                "application/msword",
                "doc",
                "Microsoft Word Document (OLE2)",
                DetectionSource::ContainerInspection,
            ));
        }
        if find_utf16_le(head, "Workbook") || find_subslice(head, b"Workbook").is_some() {
            return Some((
                "application/vnd.ms-excel",
                "xls",
                "Microsoft Excel Workbook (OLE2)",
                DetectionSource::ContainerInspection,
            ));
        }
        if find_utf16_le(head, "PowerPoint Document") {
            return Some((
                "application/vnd.ms-powerpoint",
                "ppt",
                "Microsoft PowerPoint Presentation (OLE2)",
                DetectionSource::ContainerInspection,
            ));
        }
        return Some((
            "application/x-ole-storage",
            "ole",
            "OLE2 Compound Binary Document",
            DetectionSource::MagicSignature,
        ));
    }

    // RTF
    if b.starts_with(b"{\\rtf") {
        return Some((
            "application/rtf",
            "rtf",
            "Rich Text Format (RTF)",
            DetectionSource::MagicSignature,
        ));
    }

    // Archives & Compressors
    if b.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some((
            "application/x-7z-compressed",
            "7z",
            "7-Zip Archive",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"Rar!\x1a\x07\x00") || b.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Some((
            "application/vnd.rar",
            "rar",
            "RAR Archive",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 3 && b.starts_with(b"\x1f\x8b\x08") {
        return Some((
            "application/gzip",
            "gz",
            "Gzip Compressed Stream",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"\x28\xb5\x2f\xfd") {
        return Some((
            "application/zstd",
            "zst",
            "Zstandard Archive",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 4 && b.starts_with(b"BZh") && (b'1'..=b'9').contains(&b[3]) {
        return Some((
            "application/x-bzip2",
            "bz2",
            "Bzip2 Archive",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"\xfd7zXZ\x00") {
        return Some((
            "application/x-xz",
            "xz",
            "XZ Compressed Stream",
            DetectionSource::MagicSignature,
        ));
    }
    if b.starts_with(b"\x04\x22\x4d\x18") {
        return Some(("application/x-lz4", "lz4", "LZ4 Frame", DetectionSource::MagicSignature));
    }
    if len >= 36 && b.starts_with(b"MSCF\x00\x00\x00\x00") {
        return Some((
            "application/vnd.ms-cab-compressed",
            "cab",
            "Microsoft Cabinet Archive",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 28 && b.starts_with(b"xar!") {
        return Some((
            "application/vnd.apple.installer+xml",
            "pkg",
            "XAR / macOS PKG Installer",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 512 && &b[len - 512..len - 508] == b"koly" {
        return Some((
            "application/x-apple-diskimage",
            "dmg",
            "Apple UDIF Disk Image",
            DetectionSource::MagicSignature,
        ));
    }
    if len >= 265 && &b[257..262] == b"ustar" {
        return Some((
            "application/x-tar",
            "tar",
            "POSIX TAR Archive",
            DetectionSource::MagicSignature,
        ));
    }

    // Windows Shortcut LNK
    if len >= 76 && b.starts_with(b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00") {
        return Some((
            "application/x-ms-shortcut",
            "lnk",
            "Windows Shell Link (LNK)",
            DetectionSource::MagicSignature,
        ));
    }

    // SPIR-V Shader (GPUCache / DawnCache)
    if len >= 20 && b.starts_with(b"\x03\x02\x23\x07") && b[6] <= 2 {
        return Some((
            "application/x-spirv",
            "spv",
            "SPIR-V Shader Binary",
            DetectionSource::MagicSignature,
        ));
    }

    None
}

fn detect_isobmff(b: &[u8]) -> Option<(&'static str, &'static str, &'static str, DetectionSource)> {
    let box_len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;

    match &b[4..8] {
        b"ftyp" => {
            if !(16..=1024).contains(&box_len) {
                return None;
            }
            let brand = &b[8..12];
            // Check AVIF / HEIC first across major brand & compatible brands
            let limit = box_len.min(b.len());
            let mut has_avif = matches!(brand, b"avif" | b"avis");
            let mut has_heic = matches!(brand, b"heic" | b"heix" | b"heim" | b"heis");
            let mut has_heif = matches!(brand, b"mif1" | b"msf1" | b"heif");

            let mut off = 16;
            while off + 4 <= limit {
                match &b[off..off + 4] {
                    b"avif" | b"avis" => has_avif = true,
                    b"heic" | b"heix" | b"heim" | b"heis" => has_heic = true,
                    b"mif1" | b"msf1" | b"heif" => has_heif = true,
                    _ => {}
                }
                off += 4;
            }

            if has_avif {
                return Some((
                    "image/avif",
                    "avif",
                    "AVIF Image (ISO BMFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            if has_heic {
                return Some((
                    "image/heic",
                    "heic",
                    "HEIC Image (ISO BMFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            if has_heif {
                return Some((
                    "image/heif",
                    "heif",
                    "HEIF Image (ISO BMFF)",
                    DetectionSource::ContainerInspection,
                ));
            }
            match brand {
                b"M4A " | b"M4B " | b"M4P " => Some((
                    "audio/mp4",
                    "m4a",
                    "MPEG-4 Audio (M4A)",
                    DetectionSource::ContainerInspection,
                )),
                b"qt  " => Some((
                    "video/quicktime",
                    "mov",
                    "Apple QuickTime Video",
                    DetectionSource::ContainerInspection,
                )),
                b"dash" | b"msdh" | b"cmfc" => Some((
                    "video/iso.segment",
                    "m4s",
                    "MPEG-DASH Media Segment",
                    DetectionSource::ContainerInspection,
                )),
                _ => Some((
                    "video/mp4",
                    "mp4",
                    "MP4 Media Container",
                    DetectionSource::ContainerInspection,
                )),
            }
        }
        b"styp" => {
            if !(16..=1024).contains(&box_len) {
                return None;
            }
            Some((
                "video/iso.segment",
                "m4s",
                "Fragmented MP4 Segment (styp)",
                DetectionSource::ContainerInspection,
            ))
        }
        b"sidx" => {
            if !(24..=1_048_576).contains(&box_len) {
                return None;
            }
            Some((
                "video/iso.segment",
                "m4s",
                "Fragmented MP4 Segment Index (sidx)",
                DetectionSource::ContainerInspection,
            ))
        }
        b"moof" => {
            if !(16..=67_108_864).contains(&box_len) || b.len() < 16 || &b[12..16] != b"mfhd" {
                return None;
            }
            Some((
                "video/iso.segment",
                "m4s",
                "Fragmented MP4 Media Segment (moof)",
                DetectionSource::ContainerInspection,
            ))
        }
        _ => None,
    }
}

fn looks_like_sfnt_ttf(b: &[u8]) -> bool {
    let num_tables = u16::from_be_bytes([b[4], b[5]]) as usize;
    if !(4..=64).contains(&num_tables) {
        return false;
    }
    let table_end = 12 + num_tables.min(4) * 16;
    if b.len() < table_end {
        return false;
    }
    // Check first table tag is printable ASCII SFNT tag
    b[12..16].iter().all(|&c| (0x20..=0x7e).contains(&c))
}

fn looks_like_raw_aac_adts(b: &[u8]) -> bool {
    let parse_frame = |slice: &[u8]| -> Option<(u8, usize)> {
        if slice.len() < 7 {
            return None;
        }
        // ADTS 12-bit syncword (0xFFF) + MPEG Layer 00
        if slice[0] != 0xff || (slice[1] & 0xf6) != 0xf0 {
            return None;
        }
        let freq_idx = (slice[2] >> 2) & 0x0f;
        if freq_idx >= 13 {
            return None;
        }
        let frame_len =
            (((slice[3] & 0x03) as usize) << 11) | ((slice[4] as usize) << 3) | (((slice[5] >> 5) as usize) & 0x07);
        if !(7..=8192).contains(&frame_len) {
            return None;
        }
        Some((freq_idx, frame_len))
    };

    let Some((freq1, len1)) = parse_frame(b) else {
        return false;
    };
    if len1 + 7 > b.len() {
        return false;
    }
    parse_frame(&b[len1..]).is_some_and(|(freq2, _)| freq1 == freq2)
}

fn looks_like_raw_mp3_frames(b: &[u8]) -> bool {
    let parse_frame = |slice: &[u8]| -> Option<(u8, u8, usize)> {
        if slice.len() < 4 {
            return None;
        }
        if slice[0] != 0xff || (slice[1] & 0xe0) != 0xe0 {
            return None;
        }
        let ver_bits = (slice[1] >> 3) & 0x03; // 0 = 2.5, 1 = reserved, 2 = 2, 3 = 1
        let layer = (slice[1] >> 1) & 0x03; // 1 = Layer III
        if ver_bits == 1 || layer != 1 {
            return None;
        }
        let br_idx = ((slice[2] >> 4) & 0x0f) as usize;
        let sr_idx = ((slice[2] >> 2) & 0x03) as usize;
        if br_idx == 0 || br_idx == 15 || sr_idx >= 3 {
            return None;
        }
        let padding = ((slice[2] >> 1) & 0x01) as usize;

        const SR_V1: [usize; 3] = [44100, 48000, 32000];
        const SR_V2: [usize; 3] = [22050, 24000, 16000];
        const SR_V25: [usize; 3] = [11025, 12000, 8000];
        const BR_V1_L3: [usize; 16] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0];
        const BR_V2_L3: [usize; 16] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0];

        let (sample_rate, bitrate_kbps, coeff) = if ver_bits == 3 {
            (SR_V1[sr_idx], BR_V1_L3[br_idx], 144usize)
        } else if ver_bits == 2 {
            (SR_V2[sr_idx], BR_V2_L3[br_idx], 72usize)
        } else {
            (SR_V25[sr_idx], BR_V2_L3[br_idx], 72usize)
        };
        let frame_size = coeff * (bitrate_kbps * 1000) / sample_rate + padding;
        if frame_size < 24 {
            return None;
        }
        Some((ver_bits, u8::try_from(sr_idx).unwrap_or(0), frame_size))
    };

    let Some((ver1, sr1, len1)) = parse_frame(b) else {
        return false;
    };
    if len1 + 4 > b.len() {
        return false;
    }
    parse_frame(&b[len1..]).is_some_and(|(ver2, sr2, _)| ver1 == ver2 && sr1 == sr2)
}

fn detect_pe(b: &[u8]) -> Option<(&'static str, &'static str, &'static str, DetectionSource)> {
    if b.len() < 0x40 || !b.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    if e_lfanew >= 0x40
        && e_lfanew.checked_add(24).is_some_and(|end| end <= b.len())
        && &b[e_lfanew..e_lfanew + 4] == b"PE\0\0"
    {
        let chars = u16::from_le_bytes([b[e_lfanew + 22], b[e_lfanew + 23]]);
        let opt_magic = if e_lfanew.checked_add(26).is_some_and(|end| end <= b.len()) {
            u16::from_le_bytes([b[e_lfanew + 24], b[e_lfanew + 25]])
        } else {
            0
        };
        let bitness = match opt_magic {
            0x020b => "PE32+",
            0x010b => "PE32",
            _ => "PE",
        };
        if (chars & 0x2000) != 0 {
            let desc = if bitness == "PE32+" {
                "Windows PE32+ DLL"
            } else {
                "Windows PE32 DLL"
            };
            return Some((
                "application/vnd.microsoft.portable-executable",
                "dll",
                desc,
                DetectionSource::MagicSignature,
            ));
        }
        let desc = if bitness == "PE32+" {
            "Windows PE32+ Executable"
        } else {
            "Windows PE32 Executable"
        };
        return Some((
            "application/vnd.microsoft.portable-executable",
            "exe",
            desc,
            DetectionSource::MagicSignature,
        ));
    }
    if find_subslice(&b[..b.len().min(256)], b"This program cannot be run in DOS mode").is_some() {
        return Some((
            "application/vnd.microsoft.portable-executable",
            "exe",
            "Windows PE Executable (DOS Stub)",
            DetectionSource::MagicSignature,
        ));
    }
    None
}

fn inspect_zip_container(b: &[u8]) -> (&'static str, &'static str, &'static str, DetectionSource) {
    let head = &b[..b.len().min(16 * 1024)];
    if find_subslice(head, b"mimetypeapplication/epub+zip").is_some() {
        return (
            "application/epub+zip",
            "epub",
            "EPUB E-Book Archive",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"mimetypeapplication/vnd.oasis.opendocument.text").is_some() {
        return (
            "application/vnd.oasis.opendocument.text",
            "odt",
            "OpenDocument Text (ODT)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"mimetypeapplication/vnd.oasis.opendocument.spreadsheet").is_some() {
        return (
            "application/vnd.oasis.opendocument.spreadsheet",
            "ods",
            "OpenDocument Spreadsheet (ODS)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"mimetypeapplication/vnd.oasis.opendocument.presentation").is_some() {
        return (
            "application/vnd.oasis.opendocument.presentation",
            "odp",
            "OpenDocument Presentation (ODP)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"AndroidManifest.xml").is_some() {
        return (
            "application/vnd.android.package-archive",
            "apk",
            "Android Package (APK)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"word/document.xml").is_some() || find_subslice(head, b"word/_rels/").is_some() {
        return (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "docx",
            "Microsoft Word Document (OOXML)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"xl/workbook.xml").is_some() || find_subslice(head, b"xl/_rels/").is_some() {
        return (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "xlsx",
            "Microsoft Excel Workbook (OOXML)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"ppt/presentation.xml").is_some() || find_subslice(head, b"ppt/_rels/").is_some() {
        return (
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "pptx",
            "Microsoft PowerPoint Presentation (OOXML)",
            DetectionSource::ContainerInspection,
        );
    }
    if find_subslice(head, b"META-INF/MANIFEST.MF").is_some() {
        return (
            "application/java-archive",
            "jar",
            "Java Archive (JAR)",
            DetectionSource::ContainerInspection,
        );
    }
    ("application/zip", "zip", "ZIP Archive", DetectionSource::MagicSignature)
}
