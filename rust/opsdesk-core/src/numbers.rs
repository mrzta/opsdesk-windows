//! Number formatting that matches the .NET custom formats the UI was built with.

/// Like .NET `"0.00"`: rounds halves away from zero on the 15 significant digits a person sees, so
/// 1.0005 gives 1.001 even though its nearest double is slightly smaller.
pub(crate) fn fixed_decimal(value: f64, places: usize) -> String {
    let scientific = format!("{:.14e}", value.abs());
    let parts = scientific
        .split_once('e')
        .and_then(|(digits, exponent)| {
            Some((digits.replace('.', "").parse::<u128>().ok()?, exponent.parse::<i32>().ok()?))
        });
    let Some((digits, exponent)) = parts.filter(|(_, exponent)| *exponent < 20) else {
        return format!("{value:.places$}");
    };
    // `digits` has 14 decimals more than its exponent says; drop those beyond `places`.
    let drop = 14 - exponent - places as i32;
    let scaled = match drop {
        ..=0 => digits * 10u128.pow(drop.unsigned_abs()),
        1..=30 => (digits + 10u128.pow(drop as u32) / 2) / 10u128.pow(drop as u32),
        _ => 0,
    };
    let sign = if value < 0.0 && scaled > 0 { "-" } else { "" };
    let text = format!("{scaled:0width$}", width = places + 1);
    let (whole, fraction) = text.split_at(text.len() - places);
    if places == 0 { format!("{sign}{whole}") } else { format!("{sign}{whole}.{fraction}") }
}

/// Like .NET `"0.##"`: the same rounding without trailing zeros.
pub(crate) fn short_decimal(value: f64, places: usize) -> String {
    let text = fixed_decimal(value, places);
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halves_round_away_from_zero_like_dotnet() {
        assert_eq!(short_decimal(1.0005, 3), "1.001");
        assert_eq!(short_decimal(10.125, 2), "10.13");
        assert_eq!(short_decimal(1.005, 2), "1.01");
        assert_eq!(short_decimal(100.0, 0), "100");
        assert_eq!(fixed_decimal(999.96, 1), "1000.0");
        assert_eq!(fixed_decimal(-0.01, 1), "0.0");
        assert_eq!(fixed_decimal(-2.25, 1), "-2.3");
        assert_eq!(fixed_decimal(5e-324, 2), "0.00");
        assert_eq!(fixed_decimal(1e300, 0).len(), 301);
    }
}
