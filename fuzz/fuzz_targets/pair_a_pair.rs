//! Fichiers pair à pair : chaque lecteur (bencode et ses variantes, `.met`
//! d'eMule, Kademlia, collections, liens, chaînes) reçoit les octets
//! d'entrée, et l'identification aussi, sous les noms qui désignent ces
//! formats. Le premier octet choisit le lecteur ; ni panique, ni lecture hors
//! des données, ni boucle sans fin sur une taille ou un nombre démesurés.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oexplore_engine::p2p::{self, noms};

const LECTEURS: [(&str, &str); 23] = [
    (noms::TORRENT, "a.torrent"),
    (noms::FASTRESUME, "a.fastresume"),
    (noms::DELUGE, "torrents.fastresume"),
    (noms::UTORRENT, "resume.dat"),
    (noms::TRANSMISSION, "a.resume"),
    (noms::BENCODE, "x"),
    (noms::MET, "x.met"),
    (noms::KNOWN, "known.met"),
    (noms::PART_MET, "001.part.met"),
    (noms::SERVER, "server.met"),
    (noms::CLIENTS, "clients.met"),
    (noms::AMIS, "emfriends.met"),
    (noms::ANNULES, "cancelled.met"),
    (noms::RECHERCHES, "StoredSearches.met"),
    (noms::AICH, "known2_64.met"),
    (noms::PREFERENCES, "preferences.dat"),
    (noms::KAD_NOEUDS, "nodes.dat"),
    (noms::KAD_PREFS, "preferencesKad.dat"),
    (noms::COLLECTION, "a.emulecollection"),
    (noms::LIENS, "liens.txt"),
    (noms::LIMEWIRE, "downloads.dat"),
    (noms::SHAREAZA_SD, "a.sd"),
    (noms::KAD_INDEX, "key_index.dat"),
];

fuzz_target!(|data: &[u8]| {
    let Some((&choix, octets)) = data.split_first() else { return };
    let (type_name, nom) = LECTEURS[choix as usize % LECTEURS.len()];
    let _ = p2p::lire(octets, nom, type_name);
    let ext = nom.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let tete = &octets[..octets.len().min(oexplore_engine::sig::HEAD)];
    let _ = oexplore_engine::sig::identify_named(tete, nom, &ext);
    let _ = p2p::bencode::examiner(tete);
});
