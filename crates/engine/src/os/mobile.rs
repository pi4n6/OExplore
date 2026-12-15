//! Téléphones : Android et iOS, d'après une extraction de leur système de
//! fichiers (image d'une partition de données, dossier, archive extraite).
//!
//! La table des signatures reconnaît leurs bases (SMS, appels, contacts,
//! messageries) ; l'analyse lit les plus parlantes, en lecture seule :
//! - Android : identification (build.prop), comptes, applications installées,
//!   SMS et MMS, journal d'appels, contacts, messages WhatsApp ;
//! - iOS : identification (SystemVersion.plist), Messages (SMS, iMessage),
//!   journal d'appels, contacts, messages WhatsApp.
//!
//! Les autres artefacts sont recensés par l'inventaire commun (`inventory`).
//! Une partition de données n'a pas les mêmes chemins qu'une extraction
//! complète (`/data/data/…` y devient `/data/…`, `/private/var/mobile/…`
//! `/mobile/…`) : chaque chemin est essayé sous les deux formes.

use super::{clip, cocoa, plausible, step, when, Ctx, Group, Key, Report, Row, Section, Table};
use crate::browser::plist::{self, Plist};
use crate::container::sqlite;

// ------------------------------------------------------------- détection

/// Racines possibles des données d'Android : extraction complète, ou partition `userdata` seule.
const ANDROID_DATA: [&str; 2] = ["/data/", "/"];
/// Racines possibles des données d'iOS : extraction complète, ou partition des données (`/private/var`) seule.
const IOS_DATA: [&str; 3] = ["/private/var/", "/var/", "/"];

fn first_of(ctx: &Ctx, roots: &[&str], rels: &[&str]) -> Option<Key> {
    rels.iter().find_map(|rel| roots.iter().find_map(|r| ctx.file(&format!("{r}{rel}"))))
}

/// Date en millisecondes Unix (Android), si plausible.
fn ms(v: Option<i64>) -> Option<i64> {
    v.and_then(|t| plausible(t / 1000))
}

/// Date de Messages (iOS) : secondes depuis 2001, ou nanosecondes depuis iOS 11.
fn apple_date(v: &sqlite::Value) -> Option<i64> {
    let d = v.real()?;
    cocoa(if d.abs() > 1e11 { d / 1e9 } else { d })
}

fn run(ctx: &Ctx, s: &mut Section, k: Key, f: impl FnOnce(&mut sqlite::Db) -> Vec<String>) {
    s.source(ctx, k);
    match sqlite::with_db(ctx.vol(k), k.1, ctx.cancel, |db| {
        let mut notes = f(db);
        notes.extend(db.take_notes());
        notes
    }) {
        Ok(notes) => notes.into_iter().for_each(|n| s.note(n)),
        Err(e) => s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k))),
    }
}

// --------------------------------------------------------------- Android

fn build_props(ctx: &Ctx) -> Option<(Key, Vec<(String, String)>)> {
    let k = ["/system/build.prop", "/system/system/build.prop", "/build.prop", "/vendor/build.prop"].iter().find_map(|p| ctx.file(p))?;
    let text = super::text(&ctx.read(k, 4 << 20).ok()?);
    let props = text.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| !k.trim_start().starts_with('#')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    Some((k, props))
}

/// Titre d'une installation d'Android : fabricant, modèle, version.
pub(super) fn android_title(ctx: &Ctx) -> String {
    let Some((_, props)) = build_props(ctx) else { return "Android".into() };
    let get = |k: &str| props.iter().find(|p| p.0 == k).map(|p| p.1.clone()).unwrap_or_default();
    let model = [get("ro.product.manufacturer"), get("ro.product.model")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    let version = get("ro.build.version.release");
    match (model.is_empty(), version.is_empty()) {
        (false, false) => format!("{model} — Android {version}"),
        (true, false) => format!("Android {version}"),
        (false, true) => format!("{model} — Android"),
        _ => "Android".into(),
    }
}

fn android_system(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Identification du téléphone", "Phone identification"),
        tr!("Fabricant, modèle, version d'Android et niveau des correctifs de sécurité, d'après build.prop ; comptes enregistrés \
         sur le téléphone (Google, messageries, réseaux sociaux).", "Manufacturer, model, Android version and security patch level, from build.prop; accounts registered on the phone (Google, messaging, social networks)."),
    );
    if let Some((k, props)) = build_props(ctx) {
        s.primary(ctx, k);
        for (key, label) in [
            ("ro.product.manufacturer", tr!("Fabricant", "Manufacturer")),
            ("ro.product.brand", tr!("Marque", "Brand")),
            ("ro.product.model", tr!("Modèle", "Model")),
            ("ro.product.device", tr!("Appareil", "Camera")),
            ("ro.build.version.release", tr!("Version d'Android", "Android version")),
            ("ro.build.version.sdk", tr!("Niveau d'API", "API level")),
            ("ro.build.version.security_patch", tr!("Correctifs de sécurité", "Security patches")),
            ("ro.build.id", tr!("Version du système", "System version")),
            ("ro.build.fingerprint", tr!("Empreinte du système", "System fingerprint")),
        ] {
            if let Some((_, v)) = props.iter().find(|p| p.0 == key) {
                s.fact(label, v.clone());
            }
        }
    }
    let mut t = Table::new(tr!("Comptes", "Accounts"), &[tr!("Compte", "Account"), "Type", "Base"]);
    for k in [first_of(ctx, &ANDROID_DATA, &["system_ce/0/accounts_ce.db"]), first_of(ctx, &ANDROID_DATA, &["system/accounts.db"])].into_iter().flatten() {
        run(ctx, &mut s, k, |db| {
            let _ = db.rows("accounts", &["name", "type"], &mut |v| {
                t.push(Row::new(vec![v[0].text(), v[1].text(), ctx.path(k)]).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    s.table(t);
    // Applications installées : packages.list (texte), une ligne par application.
    let mut apps = Table::new(tr!("Applications installées", "Installed applications"), &["Application", "UID", tr!("Dossier de données", "Data folder")]);
    if let Some(k) = first_of(ctx, &ANDROID_DATA, &["system/packages.list"]) {
        s.source(ctx, k);
        if let Ok(b) = ctx.read(k, 16 << 20) {
            for line in super::text(&b).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 4 {
                    apps.push(Row::new(vec![f[0].to_string(), f[1].to_string(), f[3].to_string()]).from(Some(k)));
                }
            }
        }
    }
    s.table(apps);
    vec![s]
}

/// Sens d'un SMS d'Android (colonne `type`).
fn sms_box(t: Option<i64>) -> &'static str {
    match t {
        Some(1) => tr!("reçu", "received"),
        Some(2) => tr!("envoyé", "sent"),
        Some(3) => tr!("brouillon", "draft"),
        Some(4) => tr!("à envoyer", "outbox"),
        Some(5) => tr!("échec d'envoi", "sending failed"),
        Some(6) => tr!("en attente", "queued"),
        _ => "",
    }
}

/// Type d'un appel d'Android (colonne `type`).
fn call_kind(t: Option<i64>) -> &'static str {
    match t {
        Some(1) => tr!("entrant", "incoming"),
        Some(2) => tr!("sortant", "outgoing"),
        Some(3) => tr!("manqué", "missed"),
        Some(4) => tr!("messagerie vocale", "voicemail"),
        Some(5) => tr!("rejeté", "rejected"),
        Some(6) => tr!("bloqué", "blocked"),
        Some(7) => tr!("répondu ailleurs", "answered elsewhere"),
        _ => "",
    }
}

fn android_comms(ctx: &Ctx) -> Vec<Section> {
    let mut out = Vec::new();
    let mut s = Section::new(
        Group::Communications,
        tr!("SMS et MMS", "SMS and MMS"),
        tr!("Messages du fournisseur de téléphonie d'Android (mmssms.db) : date, sens, correspondant, texte. Un message effacé peut \
         subsister dans l'espace libre de la base (objets enfants « $Enregistrements effacés »).", "Messages of Android's telephony provider (mmssms.db): date, direction, correspondent, text. A deleted message may remain in the database's free space (“$Enregistrements effacés” child objects)."),
    );
    let mut t = Table::new("Messages", &["Date (UTC)", tr!("Sens", "Direction"), tr!("Correspondant", "Correspondent"), tr!("Lu", "Read"), "Message"]);
    if let Some(k) = first_of(ctx, &ANDROID_DATA, &["user_de/0/com.android.providers.telephony/databases/mmssms.db", "data/com.android.providers.telephony/databases/mmssms.db"]) {
        run(ctx, &mut s, k, |db| {
            let _ = db.rows("sms", &["date", "type", "address", "read", "body"], &mut |v| {
                let tm = ms(v[0].int());
                t.push(Row::new(vec![when(tm), sms_box(v[1].int()).into(), v[2].text(), if v[3].int() == Some(1) { tr!("oui", "yes").into() } else { String::new() }, clip(&v[4].text(), 4000)]).at(tm).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    t.sort_recent();
    s.table(t);
    out.push(s);

    let mut s = Section::new(
        Group::Communications,
        tr!("Journal d'appels", "Call log"),
        tr!("Appels passés, reçus, manqués et rejetés (calllog.db, ou contacts2.db des versions anciennes) : date, numéro, durée, nom \
         enregistré au moment de l'appel.", "Calls made, received, missed and rejected (calllog.db, or contacts2.db of old versions): date, number, duration, name recorded at the time of the call."),
    );
    let mut t = Table::new(tr!("Appels", "Calls"), &["Date (UTC)", "Type", tr!("Numéro", "Number"), tr!("Nom", "Name"), tr!("Durée (s)", "Duration (s)")]);
    for k in [
        first_of(ctx, &ANDROID_DATA, &["data/com.android.providers.contacts/databases/calllog.db", "user_de/0/com.android.providers.contacts/databases/calllog.db"]),
        first_of(ctx, &ANDROID_DATA, &["data/com.android.providers.contacts/databases/contacts2.db"]),
    ]
    .into_iter()
    .flatten()
    {
        run(ctx, &mut s, k, |db| {
            let _ = db.rows("calls", &["date", "type", "number", "name", "duration"], &mut |v| {
                let tm = ms(v[0].int());
                t.push(Row::new(vec![when(tm), call_kind(v[1].int()).into(), v[2].text(), v[3].text(), v[4].text()]).at(tm).from(Some(k)));
                true
            });
            Vec::new()
        });
        if !t.is_empty() {
            break;
        }
    }
    t.sort_recent();
    s.table(t);
    out.push(s);

    let mut s = Section::new(Group::Communications, "Contacts", tr!("Contacts du téléphone (contacts2.db) : nom affiché et numéros de téléphone.", "Phone contacts (contacts2.db): display name and phone numbers."));
    let mut t = Table::new("Contacts", &[tr!("Nom", "Name"), tr!("Numéros", "Numbers"), tr!("Supprimé", "Deleted")]);
    if let Some(k) = first_of(ctx, &ANDROID_DATA, &["data/com.android.providers.contacts/databases/contacts2.db"]) {
        run(ctx, &mut s, k, |db| {
            let mut phone_mime = None;
            let _ = db.rows("mimetypes", &["_id", "mimetype"], &mut |v| {
                if v[1].text() == "vnd.android.cursor.item/phone_v2" {
                    phone_mime = v[0].int();
                }
                true
            });
            let mut phones: std::collections::HashMap<i64, Vec<String>> = Default::default();
            let _ = db.rows("data", &["raw_contact_id", "mimetype_id", "data1"], &mut |v| {
                if v[1].int().is_some() && v[1].int() == phone_mime {
                    if let Some(id) = v[0].int() {
                        phones.entry(id).or_default().push(v[2].text());
                    }
                }
                true
            });
            let _ = db.rows("raw_contacts", &["_id", "display_name", "deleted"], &mut |v| {
                let nums = v[0].int().and_then(|id| phones.get(&id)).map(|p| p.join(", ")).unwrap_or_default();
                t.push(Row::new(vec![v[1].text(), nums, if v[2].int() == Some(1) { tr!("oui", "yes").into() } else { String::new() }]).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    s.table(t);
    out.push(s);
    out.push(whatsapp_android(ctx));
    out
}

fn whatsapp_android(ctx: &Ctx) -> Section {
    let mut s = Section::new(
        Group::Communications,
        "Messages WhatsApp",
        tr!("Base msgstore.db de WhatsApp (en clair dans le dossier de l'application ; les sauvegardes .crypt12 à .crypt15 de la \
         mémoire partagée sont chiffrées et ne sont pas lues). Ancien schéma (messages) et nouveau (message, chat, jid).", "WhatsApp msgstore.db database (in clear in the application's folder; the .crypt12 to .crypt15 backups in shared storage are encrypted and are not read). Old schema (messages) and new one (message, chat, jid)."),
    );
    let mut t = Table::new("Messages", &["Date (UTC)", "Conversation", tr!("Sens", "Direction"), "Message"]);
    if let Some(k) = first_of(ctx, &ANDROID_DATA, &["data/com.whatsapp/databases/msgstore.db", "data/com.whatsapp.w4b/databases/msgstore.db"]) {
        run(ctx, &mut s, k, |db| {
            if db.has("message") && db.has("chat") && db.has("jid") {
                let mut jids: std::collections::HashMap<i64, String> = Default::default();
                let _ = db.rows("jid", &["_id", "raw_string"], &mut |v| {
                    if let Some(i) = v[0].int() {
                        jids.insert(i, v[1].text());
                    }
                    true
                });
                let mut chats: std::collections::HashMap<i64, String> = Default::default();
                let _ = db.rows("chat", &["_id", "jid_row_id", "subject"], &mut |v| {
                    if let Some(i) = v[0].int() {
                        let jid = v[1].int().and_then(|j| jids.get(&j)).cloned().unwrap_or_default();
                        let subject = v[2].text();
                        chats.insert(i, if subject.is_empty() { jid } else { format!("{subject} ({jid})") });
                    }
                    true
                });
                let _ = db.rows("message", &["timestamp", "chat_row_id", "from_me", "text_data"], &mut |v| {
                    let tm = ms(v[0].int());
                    let chat = v[1].int().and_then(|c| chats.get(&c)).cloned().unwrap_or_default();
                    t.push(Row::new(vec![when(tm), chat, if v[2].int() == Some(1) { tr!("envoyé", "sent").into() } else { tr!("reçu", "received").into() }, clip(&v[3].text(), 4000)]).at(tm).from(Some(k)));
                    true
                });
            } else {
                let _ = db.rows("messages", &["timestamp", "key_remote_jid", "key_from_me", "data"], &mut |v| {
                    let tm = ms(v[0].int());
                    t.push(Row::new(vec![when(tm), v[1].text(), if v[2].int() == Some(1) { tr!("envoyé", "sent").into() } else { tr!("reçu", "received").into() }, clip(&v[3].text(), 4000)]).at(tm).from(Some(k)));
                    true
                });
            }
            Vec::new()
        });
    }
    t.sort_recent();
    s.table(t);
    s
}

pub(super) fn analyze_android(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    progress(tr!("Identification du téléphone", "Phone identification"), 0, 2);
    report.title = android_title(ctx);
    step(ctx, report, "Identification", android_system);
    progress("Communications", 1, 2);
    step(ctx, report, "Communications", android_comms);
    progress(tr!("Terminé", "Finished"), 2, 2);
}

// ------------------------------------------------------------------- iOS

fn read_plist(ctx: &Ctx, k: Key) -> Option<Plist> {
    plist::parse(&ctx.read(k, 16 << 20).ok()?).ok()
}

/// Titre d'une installation d'iOS : « iOS 17.4 (21E219) ».
pub(super) fn ios_title(ctx: &Ctx) -> String {
    let Some(p) = ctx.file("/System/Library/CoreServices/SystemVersion.plist").and_then(|k| read_plist(ctx, k)) else { return "iOS".into() };
    let get = |k: &str| p.get(k).and_then(|v| v.str()).unwrap_or("").to_string();
    let name = if get("ProductName").is_empty() { "iOS".to_string() } else { get("ProductName").replace("iPhone OS", "iOS") };
    match (get("ProductVersion"), get("ProductBuildVersion")) {
        (v, b) if !v.is_empty() && !b.is_empty() => format!("{name} {v} ({b})"),
        (v, _) if !v.is_empty() => format!("{name} {v}"),
        _ => name,
    }
}

fn ios_system(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(Group::System, tr!("Identification du téléphone", "Phone identification"), tr!("Version d'iOS (SystemVersion.plist) et nom de l'appareil.", "iOS version (SystemVersion.plist) and device name."));
    if let Some(k) = ctx.file("/System/Library/CoreServices/SystemVersion.plist") {
        s.source(ctx, k);
        s.fact_from(tr!("Système", "System"), ios_title(ctx), Some(k));
    }
    if let Some(k) = first_of(ctx, &IOS_DATA, &["preferences/SystemConfiguration/preferences.plist"]) {
        if let Some(name) = read_plist(ctx, k).and_then(|p| p.get("System")?.get("System")?.get("ComputerName")?.str().map(str::to_string)) {
            s.source(ctx, k);
            s.fact_from(tr!("Nom de l'appareil", "Device name"), name, Some(k));
        }
    }
    vec![s]
}

fn ios_comms(ctx: &Ctx) -> Vec<Section> {
    let mut out = Vec::new();
    let mut s = Section::new(
        Group::Communications,
        tr!("Messages (SMS et iMessage)", "Messages (SMS and iMessage)"),
        tr!("Base sms.db de l'application Messages : date, sens, correspondant, service (SMS, iMessage, RCS) et texte. Depuis iOS 16, \
         le texte de certains messages n'est plus que dans la colonne attributedBody (archive NSArchiver), qui n'est pas décodée : \
         la ligne le signale.", "sms.db database of the Messages application: date, direction, correspondent, service (SMS, iMessage, RCS) and text. Since iOS 16, the text of some messages is only in the attributedBody column (NSArchiver archive), which is not decoded: the row says so."),
    );
    let mut t = Table::new("Messages", &["Date (UTC)", tr!("Sens", "Direction"), tr!("Correspondant", "Correspondent"), "Service", "Message"]);
    if let Some(k) = first_of(ctx, &IOS_DATA, &["mobile/Library/SMS/sms.db"]) {
        run(ctx, &mut s, k, |db| {
            let mut handles: std::collections::HashMap<i64, String> = Default::default();
            let _ = db.rows("handle", &["rowid", "id"], &mut |v| {
                if let Some(i) = v[0].int() {
                    handles.insert(i, v[1].text());
                }
                true
            });
            let _ = db.rows("message", &["date", "is_from_me", "handle_id", "service", "text", "attributedBody"], &mut |v| {
                let tm = apple_date(&v[0]);
                let who = v[2].int().and_then(|h| handles.get(&h)).cloned().unwrap_or_default();
                let text = match v[4].text() {
                    x if !x.is_empty() => x,
                    _ if !v[5].is_null() => tr!("(texte dans attributedBody, non décodé)", "(text in attributedBody, not decoded)").into(),
                    x => x,
                };
                t.push(Row::new(vec![when(tm), if v[1].int() == Some(1) { tr!("envoyé", "sent").into() } else { tr!("reçu", "received").into() }, who, v[3].text(), clip(&text, 4000)]).at(tm).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    t.sort_recent();
    s.table(t);
    out.push(s);

    let mut s = Section::new(Group::Communications, tr!("Journal d'appels", "Call log"), tr!("Appels téléphoniques et FaceTime (CallHistory.storedata) : date, sens, numéro ou adresse, durée.", "Phone and FaceTime calls (CallHistory.storedata): date, direction, number or address, duration."));
    let mut t = Table::new(tr!("Appels", "Calls"), &["Date (UTC)", tr!("Sens", "Direction"), tr!("Correspondant", "Correspondent"), tr!("Répondu", "Answered"), tr!("Durée (s)", "Duration (s)")]);
    if let Some(k) = first_of(ctx, &IOS_DATA, &["mobile/Library/CallHistoryDB/CallHistory.storedata"]) {
        run(ctx, &mut s, k, |db| {
            let _ = db.rows("ZCALLRECORD", &["ZDATE", "ZORIGINATED", "ZADDRESS", "ZANSWERED", "ZDURATION"], &mut |v| {
                let tm = v[0].real().and_then(cocoa);
                let addr = match v[2].blob() {
                    Some(b) => String::from_utf8_lossy(b).into_owned(),
                    None => v[2].text(),
                };
                let dur = v[4].real().map(|d| format!("{:.0}", d)).unwrap_or_default();
                t.push(Row::new(vec![when(tm), if v[1].int() == Some(1) { tr!("sortant", "outgoing").into() } else { tr!("entrant", "incoming").into() }, addr, if v[3].int() == Some(1) { tr!("oui", "yes").into() } else { tr!("non", "no").into() }, dur]).at(tm).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    t.sort_recent();
    s.table(t);
    out.push(s);

    let mut s = Section::new(Group::Communications, "Contacts", tr!("Carnet d'adresses (AddressBook.sqlitedb) : nom, organisation, numéros et adresses électroniques.", "Address book (AddressBook.sqlitedb): name, organization, numbers and email addresses."));
    let mut t = Table::new("Contacts", &[tr!("Nom", "Name"), tr!("Organisation", "Organization"), tr!("Coordonnées", "Contact details")]);
    if let Some(k) = first_of(ctx, &IOS_DATA, &["mobile/Library/AddressBook/AddressBook.sqlitedb"]) {
        run(ctx, &mut s, k, |db| {
            let mut values: std::collections::HashMap<i64, Vec<String>> = Default::default();
            let _ = db.rows("ABMultiValue", &["record_id", "value"], &mut |v| {
                if let (Some(id), x) = (v[0].int(), v[1].text()) {
                    if !x.is_empty() {
                        values.entry(id).or_default().push(x);
                    }
                }
                true
            });
            let _ = db.rows("ABPerson", &["rowid", "First", "Last", "Organization"], &mut |v| {
                let name = [v[1].text(), v[2].text()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
                let coords = v[0].int().and_then(|id| values.get(&id)).map(|x| x.join(", ")).unwrap_or_default();
                t.push(Row::new(vec![name, v[3].text(), coords]).from(Some(k)));
                true
            });
            Vec::new()
        });
    }
    s.table(t);
    out.push(s);

    // WhatsApp : ChatStorage.sqlite, dans le conteneur partagé de l'application (dossier au nom aléatoire).
    let mut s = Section::new(Group::Communications, "Messages WhatsApp", tr!("Base ChatStorage.sqlite de WhatsApp : date, conversation, sens, texte.", "WhatsApp ChatStorage.sqlite database: date, conversation, direction, text."));
    let mut t = Table::new("Messages", &["Date (UTC)", "Conversation", tr!("Sens", "Direction"), "Message"]);
    let groups: Vec<Key> = IOS_DATA.iter().filter_map(|r| ctx.find(&format!("{r}mobile/Containers/Shared/AppGroup"))).collect();
    for g in groups {
        for dir in ctx.children(g) {
            let Some(k) = ctx.child(dir, "ChatStorage.sqlite") else { continue };
            run(ctx, &mut s, k, |db| {
                let mut chats: std::collections::HashMap<i64, String> = Default::default();
                let _ = db.rows("ZWACHATSESSION", &["rowid", "ZPARTNERNAME", "ZCONTACTJID"], &mut |v| {
                    if let Some(i) = v[0].int() {
                        chats.insert(i, [v[1].text(), v[2].text()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · "));
                    }
                    true
                });
                let _ = db.rows("ZWAMESSAGE", &["ZMESSAGEDATE", "ZCHATSESSION", "ZISFROMME", "ZTEXT"], &mut |v| {
                    let tm = v[0].real().and_then(cocoa);
                    let chat = v[1].int().and_then(|c| chats.get(&c)).cloned().unwrap_or_default();
                    t.push(Row::new(vec![when(tm), chat, if v[2].int() == Some(1) { tr!("envoyé", "sent").into() } else { tr!("reçu", "received").into() }, clip(&v[3].text(), 4000)]).at(tm).from(Some(k)));
                    true
                });
                Vec::new()
            });
        }
    }
    t.sort_recent();
    s.table(t);
    out.push(s);
    out
}

pub(super) fn analyze_ios(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    progress(tr!("Identification du téléphone", "Phone identification"), 0, 2);
    report.title = ios_title(ctx);
    step(ctx, report, "Identification", ios_system);
    progress("Communications", 1, 2);
    step(ctx, report, "Communications", ios_comms);
    progress(tr!("Terminé", "Finished"), 2, 2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libelles() {
        assert_eq!((sms_box(Some(1)), sms_box(Some(2)), sms_box(None)), ("reçu", "envoyé", ""));
        assert_eq!(call_kind(Some(3)), "manqué");
        assert_eq!(ms(Some(1_700_000_000_123)), Some(1_700_000_000));
        assert_eq!(apple_date(&sqlite::Value::Int(700_000_000_000_000_000)), Some(1_678_307_200));
        assert_eq!(apple_date(&sqlite::Value::Int(700_000_000)), Some(1_678_307_200));
    }
}
