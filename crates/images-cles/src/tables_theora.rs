// Écrit par outils/tables-theora/generer.py d'après ffmpeg 6.1.1 (vp3data.h,
// vp3.c, mathtables.c) ; chaque table est contrôlée dans libavcodec.
// Ne pas modifier à la main.

/// Longueurs des codes des plages de superblocs (et des indices de
/// quantification par bloc), valeurs 1 à 34 dans l'ordre ; 34 : 12 bits de plus.
pub const PLAGE_SB: [u8; 34] = [
    1, 3, 3, 4, 4, 6, 6, 6, 6, 8, 8, 8, 8, 8, 8, 8, 8,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 6
];

/// Jetons 0 à 6 : plage de fins de bloc (base, bits de complément).
pub const FIN_DE_BLOC: [(u16, u8); 7] = [(1, 0), (2, 0), (3, 0), (4, 2), (8, 3), (16, 4), (0, 12)];

/// Plage de zéros de chaque jeton : base et bits de complément.
pub const ZEROS_BASE: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 10, 1, 2
];
pub const ZEROS_BITS: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 3, 6, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 0, 1
];

/// Bits de complément du coefficient de chaque jeton.
pub const COEFF_BITS: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1,
    1, 2, 3, 4, 5, 6, 10, 1, 1, 1, 1, 1, 1, 1, 2, 2
];

/// Coefficients des jetons sans base (7 à 16, 23 à 31), selon les bits lus.
pub const COEFF_CONSTANTS: [&[i16]; 32] = [
    &[],
    &[],
    &[],
    &[],
    &[],
    &[],
    &[],
    &[0],
    &[0],
    &[1],
    &[-1],
    &[2],
    &[-2],
    &[3, -3],
    &[4, -4],
    &[5, -5],
    &[6, -6],
    &[],
    &[],
    &[],
    &[],
    &[],
    &[],
    &[1, -1],
    &[1, -1],
    &[1, -1],
    &[1, -1],
    &[1, -1],
    &[1, -1],
    &[1, -1],
    &[2, 3, -2, -3],
    &[2, 3, -2, -3],
];

/// Jetons 17 à 22 : première valeur ; les bits de complément donnent
/// `base + k` (première moitié) ou `-(base + k)` (seconde).
pub const COEFF_BASE: [i16; 6] = [7, 9, 13, 21, 37, 69];

/// Position (x, y) des 16 blocs d'un superbloc, dans l'ordre de codage.
pub const HILBERT: [(u8, u8); 16] = [(0, 0), (1, 0), (1, 1), (0, 1), (0, 2), (0, 3), (1, 3), (1, 2), (2, 2), (2, 3), (3, 3), (3, 2), (3, 1), (2, 1), (2, 0), (3, 0)];

/// Balayage en zigzag (`ff_zigzag_direct`).
pub const ZIGZAG: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63
];
