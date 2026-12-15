//! Métadonnées EXIF des photos : date de prise de vue, appareil, position GPS.

use exif::{In, Tag, Value};

/// Angle GPS (degrés, minutes, secondes) en degrés décimaux signés.
fn gps(exif: &exif::Exif, value: Tag, reference: Tag) -> Option<f64> {
    let field = exif.get_field(value, In::PRIMARY)?;
    let Value::Rational(parts) = &field.value else { return None };
    if parts.len() < 3 || parts.iter().take(3).any(|r| r.denom == 0) {
        return None;
    }
    let deg = parts[0].to_f64() + parts[1].to_f64() / 60.0 + parts[2].to_f64() / 3600.0;
    let r = exif.get_field(reference, In::PRIMARY)?.display_value().to_string();
    Some(if r.starts_with('S') || r.starts_with('W') { -deg } else { deg })
}

/// Date EXIF (« 2024:03:15 14:30:07 », heure de l'appareil) au format des
/// dates réglé ; `None` : absente ou impossible (« 0000:00:00 00:00:00 »).
fn date(value: &Value) -> Option<String> {
    let Value::Ascii(v) = value else { return None };
    let d = exif::DateTime::from_ascii(v.first()?).ok()?;
    let (y, mo, da) = (i64::from(d.year), i64::from(d.month), i64::from(d.day));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || d.hour > 23 || d.minute > 59 || d.second > 59 {
        return None;
    }
    let days = oexplore_engine::catalog::days_from_civil(y, mo, da);
    // Jour qui n'existe pas dans ce mois (31 avril) : la date telle que l'EXIF la donne.
    if oexplore_engine::format_dates::civil(days * 86_400).2 != da {
        return None;
    }
    let secs = days * 86_400 + i64::from(d.hour) * 3600 + i64::from(d.minute) * 60 + i64::from(d.second);
    Some(oexplore_engine::catalog::fmt_time(secs))
}

/// Lit les champs utiles à une enquête. `None` si le fichier n'a pas d'EXIF lisible.
pub fn read(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let exif = exif::Reader::new().read_from_container(&mut std::io::Cursor::new(bytes)).ok()?;
    let mut out = Vec::new();
    for (label, tag) in [
        (tr!("Prise de vue", "Date taken"), Tag::DateTimeOriginal),
        (tr!("Numérisation", "Digitized"), Tag::DateTimeDigitized),
        (tr!("Modification (EXIF)", "Modification (EXIF)"), Tag::DateTime),
        (tr!("Fabricant", "Manufacturer"), Tag::Make),
        (tr!("Appareil", "Camera"), Tag::Model),
        (tr!("Objectif", "Lens"), Tag::LensModel),
        (tr!("Logiciel", "Software"), Tag::Software),
        (tr!("Auteur", "Author"), Tag::Artist),
        (tr!("Droits", "Copyright"), Tag::Copyright),
        ("Description", Tag::ImageDescription),
        ("Orientation", Tag::Orientation),
        (tr!("Largeur", "Width"), Tag::PixelXDimension),
        (tr!("Hauteur", "Height"), Tag::PixelYDimension),
        (tr!("Temps de pose", "Exposure time"), Tag::ExposureTime),
        (tr!("Ouverture", "Aperture"), Tag::FNumber),
        (tr!("Sensibilité ISO", "ISO speed"), Tag::PhotographicSensitivity),
        (tr!("Focale", "Focal length"), Tag::FocalLength),
        (tr!("Date GPS", "GPS date"), Tag::GPSDateStamp),
        (tr!("Heure GPS (UTC)", "GPS time (UTC)"), Tag::GPSTimeStamp),
        ("Altitude", Tag::GPSAltitude),
    ] {
        if let Some(f) = exif.get_field(tag, In::PRIMARY) {
            // Dates de l'appareil (heure locale, sans fuseau) : au format des dates
            // réglé, telles qu'écrites ; illisibles, comme l'EXIF les donne.
            if matches!(tag, Tag::DateTimeOriginal | Tag::DateTimeDigitized | Tag::DateTime) {
                if let Some(v) = date(&f.value) {
                    out.push((label.to_string(), v));
                    continue;
                }
            }
            let v = f.display_value().with_unit(&exif).to_string();
            let v = v.trim_matches('"').trim().to_string();
            if !v.is_empty() {
                out.push((label.to_string(), v));
            }
        }
    }
    if let (Some(lat), Some(lon)) = (gps(&exif, Tag::GPSLatitude, Tag::GPSLatitudeRef), gps(&exif, Tag::GPSLongitude, Tag::GPSLongitudeRef)) {
        out.push((tr!("Position GPS", "GPS position").into(), format!("{lat:.6}, {lon:.6}")));
    }
    (!out.is_empty()).then_some(out)
}
