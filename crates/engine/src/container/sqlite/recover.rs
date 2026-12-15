//! Enregistrements effacés ou remplacés d'une base SQLite.
//!
//! Quatre sources, de la plus sûre à la plus incertaine :
//!  1. les versions antérieures des pages que le journal WAL remplace : la page
//!     du fichier principal (l'état d'avant les transactions du journal) et les
//!     trames plus anciennes du journal lui-même. Les cellules y sont intactes ;
//!     seules celles qui n'existent plus telles quelles sont retenues ;
//!  2. les pages libres qui étaient des feuilles de table : leurs cellules
//!     sont souvent intactes, clé de ligne comprise ;
//!  3. la zone non allouée de chaque feuille (entre les pointeurs de cellules
//!     et les cellules) : une cellule effacée en bordure y reste entière ;
//!  4. les blocs libres : une cellule effacée y a perdu ses quatre premiers
//!     octets (longueur, clé de ligne, début de l'en-tête). L'en-tête est
//!     retrouvé d'après le schéma de la table (nombre de colonnes, types
//!     déclarés) ; la clé de ligne est perdue, et une colonne dont le type
//!     est perdu est laissée vide et signalée.
//!
//! Chaque ligne retrouvée dit d'où elle vient (page, position, source) : ce
//! sont des indices à vérifier, pas un état certifié de la base.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};

use super::{be16, be32, int_of, read_vec, serial_len, text_of, varint, walk, Notes, Pager, Table};

/// Au plus tant de lignes retrouvées par base.
const MAX_ROWS: usize = 100_000;
/// Au plus tant de colonnes par enregistrement plausible.
const MAX_COLS: usize = 2000;

/// Affinité de type d'une colonne, d'après son type déclaré (règles de SQLite).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Affinity {
    Integer,
    Text,
    Blob,
    Real,
    Numeric,
}

impl Affinity {
    pub(super) fn of(declared: &str) -> Affinity {
        let t = declared.to_ascii_uppercase();
        if t.contains("INT") {
            Affinity::Integer
        } else if t.contains("CHAR") || t.contains("CLOB") || t.contains("TEXT") {
            Affinity::Text
        } else if t.contains("BLOB") || t.trim().is_empty() {
            Affinity::Blob
        } else if t.contains("REAL") || t.contains("FLOA") || t.contains("DOUB") {
            Affinity::Real
        } else {
            Affinity::Numeric
        }
    }

    /// Le type sériel `t` est-il celui qu'on attend d'une valeur de cette colonne ?
    fn expects(self, t: u64) -> bool {
        match self {
            Affinity::Integer => t <= 6 || t == 8 || t == 9,
            Affinity::Text => t == 0 || (t >= 13 && t % 2 == 1),
            Affinity::Real | Affinity::Numeric => t <= 9,
            Affinity::Blob => true,
        }
    }
}

/// Une valeur retrouvée, prête à écrire.
fn show(t: u64, b: &[u8], encoding: u32) -> String {
    match t {
        0 => String::new(),
        7 => b.get(..8).map_or(String::new(), |v| f64::from_be_bytes(v.try_into().unwrap_or([0; 8])).to_string()),
        1..=6 | 8 | 9 => int_of(b, t).map_or(String::new(), |v| v.to_string()),
        t if t >= 13 && t % 2 == 1 => text_of(b, encoding),
        _ => {
            let hex: String = b.iter().take(64).map(|c| format!("{c:02x}")).collect();
            if b.len() > 64 {
                format!("x'{hex}…' ({} octets)", b.len())
            } else {
                format!("x'{hex}'")
            }
        }
    }
}

/// Une ligne retrouvée.
pub(super) struct Row {
    pub origin: String,
    pub rowid: Option<i64>,
    /// `None` : valeur perdue (type écrasé, ou au-delà de la partie locale).
    pub values: Vec<Option<String>>,
    pub complete: bool,
}

/// Lignes retrouvées pour une table (ou pour un nombre de colonnes, si la
/// table n'a pas pu être déterminée).
pub(super) struct Recovered {
    pub table: String,
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
}

/// Une cellule de feuille de table décodée.
struct Cell {
    rowid: i64,
    types: Vec<u64>,
    values: Vec<Option<String>>,
    /// Octets occupés dans la page.
    len: usize,
    complete: bool,
    digest: u64,
}

fn digest(rowid: i64, payload: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    rowid.hash(&mut h);
    payload.hash(&mut h);
    h.finish()
}

/// Décode une cellule entière de feuille de table à `o`, sans dépasser `limit`.
/// Exige que la longueur annoncée égale exactement en-tête plus valeurs.
fn parse_cell(buf: &[u8], o: usize, limit: usize, pg: &Pager) -> Option<Cell> {
    let (total, a) = varint(buf, o)?;
    if total == 0 || total > 1 << 30 {
        return None;
    }
    let (rowid, b) = varint(buf, o + a)?;
    let start = o + a + b;
    let local = pg.local_size(total, true);
    let spill = (local as u64) < total;
    let end = start + local + if spill { 4 } else { 0 };
    if end > limit.min(buf.len()) {
        return None;
    }
    let payload = &buf[start..start + local];
    let (hlen, n) = varint(payload, 0)?;
    let hlen = hlen as usize;
    if hlen <= n || hlen > payload.len() || hlen > 4 * MAX_COLS {
        return None;
    }
    let mut types = Vec::new();
    let mut at = n;
    let mut body = 0u64;
    while at < hlen {
        let (t, k) = varint(payload, at)?;
        at += k;
        body = body.checked_add(serial_len(t)?)?;
        types.push(t);
        if types.len() > MAX_COLS {
            return None;
        }
    }
    if at != hlen || hlen as u64 + body != total {
        return None;
    }
    let mut values = Vec::with_capacity(types.len());
    let mut off = hlen;
    let mut complete = true;
    for &t in &types {
        let l = serial_len(t)? as usize;
        match payload.get(off..off + l) {
            Some(v) => values.push(Some(show(t, v, pg.encoding))),
            None => {
                values.push(None);
                complete = false;
            }
        }
        off += l;
    }
    // Identité : comme pour les lignes présentes (partie locale, et longueur si débordement).
    let mut id = payload.to_vec();
    if spill {
        id.extend_from_slice(&total.to_le_bytes());
    }
    Some(Cell { rowid: rowid as i64, types, values, len: end - o, complete, digest: digest(rowid as i64, &id) })
}

/// Cellules d'une feuille de table, d'après son tableau de pointeurs.
fn leaf_cells(buf: &[u8], hdr: usize, pg: &Pager) -> Vec<(usize, Cell)> {
    let mut out = Vec::new();
    if buf.get(hdr) != Some(&0x0D) {
        return out;
    }
    let n = be16(buf, hdr + 3) as usize;
    let ptrs = hdr + 8;
    if ptrs + 2 * n > pg.usable {
        return out;
    }
    for i in 0..n {
        let off = be16(buf, ptrs + 2 * i) as usize;
        if off < ptrs + 2 * n || off >= pg.usable {
            continue;
        }
        if let Some(c) = parse_cell(buf, off, pg.usable, pg) {
            out.push((off, c));
        }
    }
    out
}

/// Ce qu'on sait d'une table pour reconnaître ses enregistrements.
struct Shape {
    index: usize,
    affinities: Vec<Affinity>,
    alias: Option<usize>,
}

/// Table à laquelle rattacher un enregistrement de `ncols` colonnes : celle
/// de la page si on la connaît, sinon la seule table de ce nombre de colonnes.
fn owner(shapes: &[Shape], page_table: Option<usize>, types: &[u64]) -> Option<usize> {
    if let Some(s) = page_table.and_then(|t| shapes.iter().find(|s| s.index == t)) {
        if s.affinities.len() == types.len() {
            return Some(s.index);
        }
    }
    let fits: Vec<usize> = shapes.iter().filter(|s| s.affinities.len() == types.len() && types.iter().zip(&s.affinities).all(|(t, a)| a.expects(*t))).map(|s| s.index).collect();
    (fits.len() == 1).then(|| fits[0])
}

/// Cherche un enregistrement dans un bloc libre de `area` (le bloc entier, ses
/// quatre premiers octets écrasés), pour une table de forme `shape`.
/// Rend (types, valeurs, complet, octets du contenu) du meilleur candidat.
/// Enregistrement reconstitué : types sériels (`None` : perdu) et valeurs.
type Rebuilt = (Vec<Option<u64>>, Vec<Option<String>>);

fn freeblock_record(area: &[u8], shape: &Shape, encoding: u32) -> Option<Rebuilt> {
    let ncols = shape.affinities.len();
    if ncols == 0 || area.len() < 6 {
        return None;
    }
    let mut best: Option<(u32, Rebuilt)> = None;
    // `s` : position où commencent les types sériels dans la cellule d'origine.
    // En dessous de 4, le premier type a été écrasé : seul l'alias du rowid
    // (rangé vide) permet alors de le retrouver.
    for s in 3..=12usize {
        let (first, lost) = if s >= 4 { (s, 0usize) } else { (4, 1usize) };
        if lost == 1 && shape.alias != Some(0) {
            continue;
        }
        let mut types: Vec<Option<u64>> = vec![None; lost];
        let mut at = first;
        let mut ok = true;
        while types.len() < ncols {
            match varint(area, at) {
                Some((t, k)) if serial_len(t).is_some() => {
                    types.push(Some(t));
                    at += k;
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        // Octet de longueur d'en-tête (un octet, plus les types), s'il n'a pas
        // été écrasé : il doit concorder.
        let checked = s >= 5 && area[s - 1] as usize == 1 + (at - first);
        if s >= 5 && !checked {
            continue;
        }
        let lens: Vec<usize> = types.iter().map(|t| serial_len(t.unwrap_or(0)).unwrap_or(0) as usize).collect();
        let body: usize = lens.iter().sum();
        if at + body > area.len() {
            continue;
        }
        // Chaque colonne doit avoir un type attendu ; l'alias du rowid est vide.
        let plausible = types.iter().enumerate().all(|(i, t)| {
            let t = t.unwrap_or(0);
            if shape.alias == Some(i) {
                t == 0
            } else {
                shape.affinities[i].expects(t)
            }
        });
        if !plausible {
            continue;
        }
        let mut values = Vec::with_capacity(ncols);
        let mut off = at;
        let mut texts_ok = true;
        for (i, t) in types.iter().enumerate() {
            let v = &area[off..off + lens[i]];
            let t = t.unwrap_or(0);
            if t >= 13 && t % 2 == 1 && encoding == 1 && std::str::from_utf8(v).is_err() {
                texts_ok = false;
            }
            values.push(Some(show(t, v, encoding)));
            off += lens[i];
        }
        if !texts_ok {
            continue;
        }
        let score = types.iter().filter(|t| t.is_some_and(|t| t != 0)).count() as u32 + if checked { 100 } else { 0 };
        if best.as_ref().is_none_or(|b| score > b.0) {
            best = Some((score, (types, values)));
        }
    }
    best.map(|(_, r)| r)
}

/// Lignes retrouvées, par table (`None` : table indéterminée).
#[derive(Default)]
struct Found {
    total: usize,
    by_table: HashMap<Option<usize>, Vec<Row>>,
}

impl Found {
    fn push(&mut self, table: Option<usize>, row: Row) {
        if self.total < MAX_ROWS {
            self.total += 1;
            self.by_table.entry(table).or_default().push(row);
        }
    }
}

/// Inventaire des enregistrements effacés ou remplacés.
pub(super) fn recover(pg: &Pager, tables: &[Table], affinities: &[Vec<Affinity>], cancel: &AtomicBool) -> (Vec<Recovered>, Vec<String>) {
    let mut notes = Vec::new();
    let shapes: Vec<Shape> = tables
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.without_rowid)
        .map(|(i, t)| Shape { index: i, affinities: affinities[i].clone(), alias: t.alias })
        .collect();
    let shape_of = |table: usize| shapes.iter().find(|s| s.index == table);
    // État actuel : lignes présentes (clé et contenu), et table de chaque feuille.
    let mut present: HashSet<u64> = HashSet::new();
    let mut page_table: HashMap<u32, usize> = HashMap::new();
    let mut seen = HashSet::new();
    let mut quiet = Notes::default();
    // Le schéma (page 1) aussi : une entrée encore présente n'est pas « effacée ».
    walk(pg, 1, tr!("schéma", "schema"), &mut seen, cancel, &mut quiet, &mut |key, pl, _| {
        if let Some(k) = key {
            present.insert(digest(k, pl.local));
        }
        true
    });
    for s in &shapes {
        let t = &tables[s.index];
        walk(pg, t.root, &t.name, &mut seen, cancel, &mut quiet, &mut |key, pl, _| {
            page_table.insert(pl.page, s.index);
            if let Some(k) = key {
                let mut payload = pl.local.to_vec();
                if (payload.len() as u64) < pl.total {
                    // Contenu débordant : la partie locale et la longueur suffisent à l'identifier.
                    payload.extend_from_slice(&pl.total.to_le_bytes());
                }
                present.insert(digest(k, &payload));
            }
            true
        });
    }
    let mut found = Found::default();
    let cell_row = |c: &Cell, origin: String| Row { origin, rowid: Some(c.rowid), values: c.values.clone(), complete: c.complete };
    let size = pg.size;
    let main_pages = (pg.main.len() / size as u64).min(u32::MAX as u64) as u32;

    // 1. Versions antérieures : fichier principal sous le journal, trames anciennes.
    for &page in pg.frames.keys() {
        if page > main_pages || cancel.load(Ordering::Relaxed) {
            continue;
        }
        let Ok(buf) = read_vec(pg.main, (page as u64 - 1) * size as u64, size) else { continue };
        let hdr = if page == 1 { 100 } else { 0 };
        for (off, c) in leaf_cells(&buf, hdr, pg) {
            if present.contains(&c.digest) {
                continue;
            }
            let t = owner(&shapes, page_table.get(&page).copied(), &c.types);
            found.push(t, cell_row(&c, format!("fichier principal, page {page} à l'octet {off} (avant le journal WAL)")));
        }
    }
    let latest: HashSet<u64> = pg.frames.values().copied().collect();
    if let Some(wal) = pg.wal {
        for (k, &(page, at)) in pg.history.iter().enumerate() {
            if latest.contains(&at) || cancel.load(Ordering::Relaxed) {
                continue;
            }
            let Ok(buf) = read_vec(wal, at, size) else { continue };
            let hdr = if page == 1 { 100 } else { 0 };
            for (off, c) in leaf_cells(&buf, hdr, pg) {
                if present.contains(&c.digest) {
                    continue;
                }
                let t = owner(&shapes, page_table.get(&page).copied(), &c.types);
                found.push(t, cell_row(&c, format!("journal WAL, trame {} (page {page}, octet {off}), version remplacée", k + 1)));
            }
        }
    }

    // 2 à 4. Fichier principal : pages libres, zones non allouées, blocs libres.
    let mut free_pages: HashSet<u32> = HashSet::new();
    if let Ok(h) = read_vec(pg.main, 0, 100) {
        let mut trunk = be32(&h, 32);
        let count = be32(&h, 36) as usize;
        let mut trunks = HashSet::new();
        while trunk != 0 && trunk <= main_pages && trunks.len() <= count && trunks.insert(trunk) {
            let Ok(t) = read_vec(pg.main, (trunk as u64 - 1) * size as u64, size) else { break };
            let n = (be32(&t, 4) as usize).min((pg.usable - 8) / 4);
            for i in 0..n {
                let leaf = be32(&t, 8 + 4 * i);
                if leaf != 0 && leaf <= main_pages {
                    free_pages.insert(leaf);
                }
            }
            trunk = be32(&t, 0);
        }
    }
    for p in 1..=main_pages {
        if cancel.load(Ordering::Relaxed) || found.total >= MAX_ROWS {
            break;
        }
        if pg.frames.contains_key(&p) {
            continue;
        }
        let Ok(buf) = read_vec(pg.main, (p as u64 - 1) * size as u64, size) else { continue };
        let hdr = if p == 1 { 100 } else { 0 };
        if buf.get(hdr) != Some(&0x0D) {
            continue;
        }
        let owner_page = page_table.get(&p).copied();
        if free_pages.contains(&p) {
            for (off, c) in leaf_cells(&buf, hdr, pg) {
                if present.contains(&c.digest) {
                    continue;
                }
                let t = owner(&shapes, None, &c.types);
                found.push(t, cell_row(&c, format!("page libre {p}, octet {off}")));
            }
            continue;
        }
        if owner_page.is_none() {
            continue;
        }
        // Zone non allouée : cellules entières, à chercher octet par octet.
        let n = be16(&buf, hdr + 3) as usize;
        let gap_start = hdr + 8 + 2 * n;
        let gap_end = match be16(&buf, hdr + 5) as usize {
            0 => 65536,
            c => c,
        }
        .min(pg.usable);
        let mut o = gap_start;
        while o + 4 < gap_end {
            match parse_cell(&buf, o, gap_end, pg) {
                Some(c) if !c.types.is_empty() && owner(&shapes, owner_page, &c.types).is_some() => {
                    if !present.contains(&c.digest) && c.values.iter().any(|v| v.as_ref().is_some_and(|v| !v.is_empty())) {
                        let t = owner(&shapes, owner_page, &c.types);
                        found.push(t, cell_row(&c, format!("page {p}, zone non allouée, octet {o}")));
                    }
                    o += c.len.max(1);
                }
                _ => o += 1,
            }
        }
        // Blocs libres : quatre premiers octets écrasés, en-tête reconstitué.
        let mut fb = be16(&buf, hdr + 1) as usize;
        let mut guard = 0;
        while fb != 0 && fb + 4 <= pg.usable && guard < 4096 {
            guard += 1;
            let len = be16(&buf, fb + 2) as usize;
            if len < 4 || fb + len > pg.usable {
                break;
            }
            if let Some(shape) = owner_page.and_then(shape_of) {
                if let Some((types, values)) = freeblock_record(&buf[fb..fb + len], shape, pg.encoding) {
                    if values.iter().any(|v| v.as_ref().is_some_and(|v| !v.is_empty())) {
                        let lost = types.iter().filter(|t| t.is_none()).count();
                        found.push(Some(shape.index), Row { origin: format!("page {p}, bloc libre à l'octet {fb} (clé de ligne perdue)"), rowid: None, values, complete: lost == 0 });
                    }
                }
            }
            fb = be16(&buf, fb) as usize;
        }
    }
    if found.total >= MAX_ROWS {
        notes.push(trf!("plus de {MAX_ROWS} enregistrements retrouvés : recherche arrêtée", "more than {MAX_ROWS} records found: search stopped"));
    }
    let mut by_table = found.by_table;
    let mut out: Vec<Recovered> = Vec::new();
    let mut keys: Vec<Option<usize>> = by_table.keys().copied().collect();
    keys.sort_by_key(|k| k.map_or(usize::MAX, |v| v));
    for k in keys {
        let rows = by_table.remove(&k).unwrap_or_default();
        match k {
            Some(i) => {
                let mut rows = rows;
                // Colonne alias du rowid : rangée vide, sa valeur est la clé de ligne.
                if let Some(a) = tables[i].alias {
                    for r in &mut rows {
                        if let (Some(id), Some(Some(v))) = (r.rowid, r.values.get_mut(a)) {
                            if v.is_empty() {
                                *v = id.to_string();
                            }
                        }
                    }
                }
                out.push(Recovered { table: tables[i].name.clone(), columns: tables[i].columns.clone(), rows });
            }
            None => {
                // Groupées par nombre de colonnes.
                let mut groups: HashMap<usize, Vec<Row>> = HashMap::new();
                for r in rows {
                    groups.entry(r.values.len()).or_default().push(r);
                }
                let mut sizes: Vec<usize> = groups.keys().copied().collect();
                sizes.sort_unstable();
                for n in sizes {
                    let rows = groups.remove(&n).unwrap_or_default();
                    out.push(Recovered { table: format!("table inconnue ({n} colonnes)"), columns: (1..=n).map(|i| format!("colonne {i}")).collect(), rows });
                }
            }
        }
    }
    (out, notes)
}

/// Écrit les lignes retrouvées d'une table en CSV (séparateur « ; », champs
/// entre guillemets, formules neutralisées), avec leur origine.
pub(super) fn to_csv(r: &Recovered) -> Vec<u8> {
    fn field(s: &str) -> String {
        let active = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
        let body = if active { format!("'{s}") } else { s.to_string() };
        format!("\"{}\"", body.replace('"', "\"\""))
    }
    let mut out = String::from("\u{FEFF}");
    let mut head = vec!["origine".to_string(), "rowid".to_string(), "complet".to_string()];
    head.extend(r.columns.iter().cloned());
    out.push_str(&head.iter().map(|h| field(h)).collect::<Vec<_>>().join(";"));
    out.push_str("\r\n");
    for row in &r.rows {
        let mut f = vec![row.origin.clone(), row.rowid.map_or(String::new(), |v| v.to_string()), if row.complete { "oui" } else { "non" }.to_string()];
        f.extend(row.values.iter().map(|v| v.clone().unwrap_or_else(|| "(perdu)".into())));
        out.push_str(&f.iter().map(|x| field(x)).collect::<Vec<_>>().join(";"));
        out.push_str("\r\n");
    }
    out.into_bytes()
}
