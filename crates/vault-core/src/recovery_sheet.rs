//! Printable offline Shamir M-of-N recovery sheet generator.
//!
//! Generates a 100% self-contained, monochrome HTML/SVG recovery kit using a pure-Rust
//! QR code generator (`qrcode`) with zero external URLs, zero external fonts, and zero JavaScript.

use crate::error::CoreError;
use qrcode::{render::svg, QrCode};
use zeroize::Zeroizing;

/// Renders a single Shamir shard string into a crisp monochrome inline SVG QR code.
///
/// # Errors
/// Returns `CoreError::Shamir` if QR encoding fails.
pub fn render_shard_svg(shard: &str) -> Result<String, CoreError> {
    let code = QrCode::new(shard.as_bytes())
        .map_err(|e| CoreError::Shamir(format!("Failed to encode QR code: {e}")))?;
    let svg_str = code
        .render::<svg::Color<'_>>()
        .min_dimensions(156, 156)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Ok(svg_str)
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a self-contained, monochrome, print-ready HTML recovery kit for M-of-N Shamir shards.
///
/// # Errors
/// Returns `CoreError::Shamir` if `shards` is empty or QR generation fails.
pub fn render_recovery_sheet_html(
    vault_name: &str,
    threshold: u8,
    total: u8,
    created_date: &str,
    shards: &[String],
) -> Result<Zeroizing<String>, CoreError> {
    if shards.is_empty() {
        return Err(CoreError::Shamir(
            "Cannot generate recovery sheet without shards".to_string(),
        ));
    }

    let safe_name = escape_html(vault_name);
    let safe_date = escape_html(created_date);

    let mut cards_html = String::new();
    for (idx, shard) in shards.iter().enumerate() {
        let svg_qr = render_shard_svg(shard)?;
        let safe_shard = escape_html(shard);
        let num = idx + 1;
        cards_html.push_str(&format!(
            r#"<section class="shard-card">
  <div class="shard-meta">
    <span class="shard-title">SHARD {num} OF {total}</span>
    <span class="shard-req">Threshold: Any {threshold} of {total} shards required</span>
  </div>
  <div class="shard-body">
    <div class="qr-box">{svg_qr}</div>
    <div class="shard-text-wrap">
      <div class="label">Vault: {safe_name} · Generated: {safe_date}</div>
      <code class="shard-code">{safe_shard}</code>
    </div>
  </div>
</section>
"#
        ));
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ARCA Emergency Recovery Kit — {safe_name}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color: #000000;
    background: #ffffff;
    margin: 0;
    padding: 24px;
    line-height: 1.45;
  }}
  .header {{
    border-bottom: 2px solid #000000;
    padding-bottom: 12px;
    margin-bottom: 18px;
  }}
  h1 {{ font-size: 18px; margin: 0 0 4px 0; letter-spacing: 0.04em; text-transform: uppercase; }}
  .sub {{ font-size: 12px; color: #333333; }}
  .instructions {{
    border: 1px solid #000000;
    padding: 12px 14px;
    margin-bottom: 18px;
    font-size: 11px;
  }}
  .shard-card {{
    border: 1px dashed #000000;
    padding: 14px;
    margin-bottom: 14px;
    page-break-inside: avoid;
  }}
  .shard-meta {{
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    font-weight: 700;
    border-bottom: 1px solid #cccccc;
    padding-bottom: 6px;
    margin-bottom: 10px;
  }}
  .shard-body {{
    display: flex;
    gap: 16px;
    align-items: center;
  }}
  .qr-box {{ flex-shrink: 0; }}
  .shard-text-wrap {{ flex: 1; min-width: 0; }}
  .label {{ font-size: 10px; color: #444444; margin-bottom: 6px; }}
  .shard-code {{
    display: block;
    font-size: 11px;
    word-break: break-all;
    background: #f5f5f5;
    padding: 8px;
    border: 1px solid #dddddd;
  }}
  @media print {{
    body {{ padding: 0; }}
    .no-print {{ display: none; }}
  }}
</style>
</head>
<body>
  <header class="header">
    <h1>ARCA — Shamir Emergency Recovery Kit</h1>
    <div class="sub">Vault: <strong>{safe_name}</strong> · Policy: <strong>{threshold}-of-{total}</strong> · Date: {safe_date}</div>
  </header>
  <div class="instructions">
    <strong>OFFLINE RECOVERY INSTRUCTIONS:</strong>
    1. Cut along dashed lines and store each shard in a separate physical location.
    2. To recover your vault without your master passphrase, gather any <strong>{threshold}</strong> shards and run:
    <code>arca --vault &lt;vault.vlt&gt; recovery reconstruct</code>
    3. Securely delete this HTML file immediately after printing.
  </div>
  {cards_html}
</body>
</html>
"#
    );

    Ok(Zeroizing::new(html))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::split_secret;

    #[test]
    fn test_recovery_sheet_html_contains_svg_qr_and_zero_external_urls() {
        let vek = [0x42u8; 32];
        let shards = split_secret(&vek, 3, 5).expect("split");
        let html = render_recovery_sheet_html("vault.vlt", 3, 5, "2026-11-27", &shards)
            .expect("render html");

        assert!(html.contains("<svg"));
        assert!(!html.contains("<script"));
        let without_svg_ns = html.replace("http://www.w3.org/2000/svg", "");
        assert!(!without_svg_ns.contains("http://"));
        assert!(!without_svg_ns.contains("https://"));
        for shard in &shards {
            assert!(html.contains(shard));
        }
    }
}
