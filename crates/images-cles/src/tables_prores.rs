//! Tables d'Apple ProRes, relevées dans ffmpeg 6.1.1 et contrôlées par
//! `outils/tables-prores/generer.py`, qui écrit ce fichier : ne pas le
//! modifier à la main.

/// Balayage des images progressives.
pub const BALAYAGE_PROGRESSIF: [u8; 64] = [
    0, 1, 8, 9, 2, 3, 10, 11, 16, 17, 24, 25, 18, 19, 26, 27,
    4, 5, 12, 20, 13, 6, 7, 14, 21, 28, 29, 22, 15, 23, 30, 31,
    32, 33, 40, 48, 41, 34, 35, 42, 49, 56, 57, 50, 43, 36, 37, 44,
    51, 58, 59, 52, 45, 38, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Balayage des images entrelacées.
pub const BALAYAGE_ENTRELACE: [u8; 64] = [
    0, 8, 1, 9, 16, 24, 17, 25, 2, 10, 3, 11, 18, 26, 19, 27,
    32, 40, 33, 34, 41, 48, 56, 49, 42, 35, 43, 50, 57, 58, 51, 59,
    4, 12, 5, 6, 13, 20, 28, 21, 14, 7, 15, 22, 29, 36, 44, 37,
    30, 23, 31, 38, 45, 52, 60, 53, 46, 39, 47, 54, 61, 62, 55, 63,
];

/// Livres de codes : ordre de Rice (bits 7-5), ordre exp-Golomb (4-2),
/// seuil de bascule (1-0).
pub const PREMIER_DC: u8 = 184;
/// Terme continu suivant, selon le code précédent (borné à 6).
pub const DC: [u8; 7] = [4, 40, 40, 77, 77, 112, 112];
/// Parcours, selon le parcours précédent (borné à 15).
pub const PARCOURS: [u8; 16] = [6, 6, 5, 5, 4, 41, 41, 41, 41, 40, 40, 40, 40, 40, 40, 76];
/// Niveau, selon le niveau précédent (borné à 9).
pub const NIVEAU: [u8; 10] = [4, 10, 5, 6, 4, 40, 40, 40, 40, 76];
