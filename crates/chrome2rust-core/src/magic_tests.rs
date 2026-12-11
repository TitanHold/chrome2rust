use super::*;

#[test]
fn test_magic_detection_and_missing_extensions() {
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let d_png = detect_content(png, None, Some("https://cdn.example.com/avatar/12345"), None);
    assert_eq!(d_png.mime.as_deref(), Some("image/png"));
    assert_eq!(d_png.extension.as_deref(), Some("png"));
    assert!(!d_png.mime_mismatch);

    // WebP masquerading with octet-stream header (should upgrade cleanly without mismatch alert)
    let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 ";
    let d_webp = detect_content(
        webp,
        Some("application/octet-stream"),
        Some("https://pbs.twimg.com/media/AbcDef?format=webp"),
        None,
    );
    assert_eq!(d_webp.mime.as_deref(), Some("image/webp"));
    assert_eq!(d_webp.extension.as_deref(), Some("webp"));
    assert!(!d_webp.mime_mismatch);

    // AVIF ISO BMFF with compatible brand
    let mut avif = vec![0u8; 24];
    avif[0..4].copy_from_slice(&24u32.to_be_bytes());
    avif[4..8].copy_from_slice(b"ftyp");
    avif[8..12].copy_from_slice(b"mif1");
    avif[16..20].copy_from_slice(b"avif");
    let d_avif = detect_content(&avif, None, None, None);
    assert_eq!(d_avif.mime.as_deref(), Some("image/avif"));
    assert_eq!(d_avif.extension.as_deref(), Some("avif"));

    // Fragmented MP4 moof + mfhd larger than 512 bytes (.m4s)
    let mut moof = vec![0u8; 1024];
    moof[0..4].copy_from_slice(&1024u32.to_be_bytes());
    moof[4..8].copy_from_slice(b"moof");
    moof[8..12].copy_from_slice(&16u32.to_be_bytes());
    moof[12..16].copy_from_slice(b"mfhd");
    let d_m4s = detect_content(&moof, Some("video/mp4"), None, None);
    assert_eq!(d_m4s.mime.as_deref(), Some("video/iso.segment"));
    assert_eq!(d_m4s.extension.as_deref(), Some("m4s"));
    assert!(!d_m4s.mime_mismatch);

    // WOFF2 + WASM
    assert_eq!(
        detect_content(b"wOF2\x00\x01\x00\x00", None, None, None)
            .extension
            .as_deref(),
        Some("woff2")
    );
    assert_eq!(
        detect_content(b"\x00asm\x01\x00\x00\x00", None, None, None)
            .extension
            .as_deref(),
        Some("wasm")
    );
}

#[test]
fn test_raw_aac_adts_and_raw_mp3_frames() {
    // Two valid ADTS frames of length 16 each, freq_idx = 4 (44100Hz)
    let mut aac = vec![0u8; 40];
    for start in [0usize, 16usize] {
        aac[start] = 0xff;
        aac[start + 1] = 0xf1;
        aac[start + 2] = 0x50; // profile=1, freq_idx=4 (0100 << 2)
        aac[start + 3] = 0x40;
        aac[start + 4] = 0x02; // (16 >> 3) = 2
        aac[start + 5] = 0x1f;
        aac[start + 6] = 0xfc;
    }
    let d_aac = detect_content(&aac, Some("audio/x-aac"), None, None);
    assert_eq!(d_aac.mime.as_deref(), Some("audio/aac"));
    assert_eq!(d_aac.extension.as_deref(), Some("aac"));
    assert!(!d_aac.mime_mismatch);

    // Two valid MPEG-1 Layer III 128kbps 44100Hz frames (frame_size = 144 * 128000 / 44100 = 417 bytes each)
    let mut mp3 = vec![0u8; 417 * 2 + 16];
    for start in [0usize, 417usize] {
        mp3[start] = 0xff;
        mp3[start + 1] = 0xfb; // MPEG 1 (11), Layer III (01), no CRC (1)
        mp3[start + 2] = 0x90; // br_idx = 9 (128kbps), sr_idx = 0 (44100Hz), pad = 0
        mp3[start + 3] = 0x00;
    }
    let d_mp3 = detect_content(&mp3, Some("audio/mp3"), None, None);
    assert_eq!(d_mp3.mime.as_deref(), Some("audio/mpeg"));
    assert_eq!(d_mp3.extension.as_deref(), Some("mp3"));
    assert!(!d_mp3.mime_mismatch);
}

#[test]
fn test_pe_and_mime_mismatch_detection() {
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[64 + 22..64 + 24].copy_from_slice(&0x2000u16.to_le_bytes()); // IMAGE_FILE_DLL
    pe[64 + 24..64 + 26].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+

    let det = detect_content(&pe, Some("image/png"), Some("https://evil.test/logo.png"), None);
    assert_eq!(
        det.mime.as_deref(),
        Some("application/vnd.microsoft.portable-executable")
    );
    assert_eq!(det.extension.as_deref(), Some("dll"));
    assert!(det.mime_mismatch);
    assert!(is_high_risk_mime_mismatch("image/png", det.mime.as_deref().unwrap()));

    // application/x-msdownload matching PE without false mismatch
    let det_ok = detect_content(&pe, Some("application/x-msdownload"), None, None);
    assert!(!det_ok.mime_mismatch);
}

#[test]
fn test_ooxml_odt_zip_and_text_heuristics() {
    let mut zip_docx = b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11\x00\x00\x00word/document.xml".to_vec();
    zip_docx.extend_from_slice(b"rest");
    let det = detect_content(&zip_docx, None, Some("https://example.org/get?id=1"), None);
    assert_eq!(det.extension.as_deref(), Some("docx"));

    let mut zip_odt = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00mimetypeapplication/vnd.oasis.opendocument.text".to_vec();
    zip_odt.extend_from_slice(b"rest");
    assert_eq!(
        detect_content(&zip_odt, None, None, None).extension.as_deref(),
        Some("odt")
    );

    let svg = b"<!-- icon --><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
    assert_eq!(detect_content(svg, None, None, None).extension.as_deref(), Some("svg"));

    let mhtml = b"From: <Saved by Blink>\r\nSubject: Page\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"--abc\"\r\n\r\n";
    assert_eq!(
        detect_content(mhtml, None, None, None).extension.as_deref(),
        Some("mhtml")
    );

    let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    assert!(!detect_content(pem, Some("text/plain"), None, None).mime_mismatch);
    assert_eq!(
        detect_content(pem, Some("text/plain"), None, None).extension.as_deref(),
        Some("pem")
    );

    let json = br#"{"hello":"world","n":42}"#;
    assert_eq!(
        detect_content(json, Some("text/plain"), None, None)
            .extension
            .as_deref(),
        Some("json")
    );
    assert!(!detect_content(json, Some("text/plain"), None, None).mime_mismatch);

    // Truncated > 16 KiB JSON payload should still classify as JSON (not text/plain)
    let mut big_json = br#"{"items":["#.to_vec();
    while big_json.len() < 20 * 1024 {
        big_json.extend_from_slice(br#"{"id":1,"name":"sample"},"#);
    }
    assert_eq!(
        detect_content(&big_json, None, None, None).extension.as_deref(),
        Some("json")
    );

    // JavaScript IIFE / arrow variants
    assert_eq!(
        detect_content(b"(()=>{console.log(1)})()", None, None, None)
            .extension
            .as_deref(),
        Some("js")
    );
    assert_eq!(
        detect_content(b"'use strict';\nconst a = 1; export default a;", None, None, None)
            .extension
            .as_deref(),
        Some("js")
    );
}

#[test]
fn test_content_disposition_and_url_query_parsing() {
    assert_eq!(
        parse_content_disposition_filename("attachment; filename=\"../evil/report 2026.pdf\"").as_deref(),
        Some("report 2026.pdf")
    );
    assert_eq!(
        parse_content_disposition_filename("attachment; filename=fallback.bin; filename*=UTF-8''invoice%20%231.xlsx")
            .as_deref(),
        Some("invoice #1.xlsx")
    );

    assert_eq!(extension_from_url("https://example.com/"), None);
    assert_eq!(extension_from_url("https://cdn.example.com/lib/jquery-3.7.1"), None);
    assert_eq!(extension_from_url("https://cdn.example.com/image.php?id=55"), None);
    assert_eq!(
        extension_from_url("https://pbs.twimg.com/media/123?format=avif&name=orig").as_deref(),
        Some("avif")
    );
    assert_eq!(
        extension_from_url("https://cdn.example.com/assets/app.min.js?v=9").as_deref(),
        Some("js")
    );
}

#[test]
fn test_text_utf8_boundary_2048_and_pe_overflow() {
    // Multi-byte UTF-8 char ('€', 3 bytes) straddling byte 2048 must not panic
    let mut s = "a".repeat(2047);
    s.push('€');
    s.push_str(" trailing text");
    let det = detect_text_bytes(s.as_bytes(), None);
    assert!(det.is_some());

    // Huge e_lfanew close to u32::MAX must not overflow or panic
    let mut mz = vec![0u8; 128];
    mz[0..2].copy_from_slice(b"MZ");
    mz[0x3c..0x40].copy_from_slice(&(u32::MAX - 8).to_le_bytes());
    assert!(detect_magic_bytes(&mz).is_none());
}

#[test]
fn test_dash_mpd_and_m2ts_detection() {
    let mpd = br#"<?xml version="1.0"?><MPD mediaPresentationDuration="PT12S"></MPD>"#;
    let det_mpd = detect_content(mpd, None, None, None);
    assert_eq!(det_mpd.mime.as_deref(), Some("application/dash+xml"));
    assert_eq!(det_mpd.extension.as_deref(), Some("mpd"));

    let mut m2ts = vec![0u8; 576];
    m2ts[4] = 0x47;
    m2ts[196] = 0x47;
    m2ts[388] = 0x47;
    let det_m2ts = detect_content(&m2ts, None, None, None);
    assert_eq!(det_m2ts.mime.as_deref(), Some("video/mp2t"));
    assert_eq!(det_m2ts.extension.as_deref(), Some("m2ts"));
}
