// Décode un IVF AV1 avec libdav1d (paquet libdav1d-dev), code C seul
// (masque des fonctions du processeur à 0) ou non, et écrit les plans de
// chaque image (comme `ffmpeg -f rawvideo`, 16 bits petit-boutiste au-delà
// de 8 bits). ffmpeg n'a pas d'option pour le code C de libdav1d, dont les
// fonctions en assembleur diffèrent quand les transformées débordent.
//   cc -O2 -o dav1d_c dav1d_c.c -ldav1d
//   dav1d_c entree.ivf sortie.yuv [asm]
#include <dav1d/dav1d.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Exportée par libdav1d, absente de ses en-têtes publics.
void dav1d_set_cpu_flags_mask(unsigned mask);

static void ecrire(FILE *o, Dav1dPicture *p) {
    int hbd = p->p.bpc > 8;
    int ssx = p->p.layout == DAV1D_PIXEL_LAYOUT_I420 || p->p.layout == DAV1D_PIXEL_LAYOUT_I422;
    int ssy = p->p.layout == DAV1D_PIXEL_LAYOUT_I420;
    int n = p->p.layout == DAV1D_PIXEL_LAYOUT_I400 ? 1 : 3;
    for (int k = 0; k < n; k++) {
        int w = k ? (p->p.w + ssx) >> ssx : p->p.w;
        int h = k ? (p->p.h + ssy) >> ssy : p->p.h;
        ptrdiff_t s = p->stride[k ? 1 : 0];
        for (int y = 0; y < h; y++)
            fwrite((char *)p->data[k] + y * s, hbd ? 2 : 1, w, o);
    }
}

int main(int argc, char **argv) {
    if (argc < 4 || strcmp(argv[3], "asm"))
        dav1d_set_cpu_flags_mask(0);
    FILE *f = fopen(argv[1], "rb"), *o = fopen(argv[2], "wb");
    unsigned char h[32];
    if (!f || !o || fread(h, 1, 32, f) != 32) return 1;
    Dav1dSettings s;
    dav1d_default_settings(&s);
    s.n_threads = 1;
    s.max_frame_delay = 1;
    Dav1dContext *c;
    if (dav1d_open(&c, &s)) return 1;
    unsigned char e[12];
    while (fread(e, 1, 12, f) == 12) {
        unsigned n = e[0] | e[1] << 8 | e[2] << 16 | (unsigned)e[3] << 24;
        Dav1dData d;
        uint8_t *b = dav1d_data_create(&d, n);
        if (fread(b, 1, n, f) != n) return 1;
        while (d.sz) {
            int r = dav1d_send_data(c, &d);
            Dav1dPicture p = {0};
            int g = dav1d_get_picture(c, &p);
            if (g == 0) { ecrire(o, &p); dav1d_picture_unref(&p); }
            if (r < 0 && r != DAV1D_ERR(EAGAIN)) { fprintf(stderr, "erreur %d\n", r); dav1d_data_unref(&d); break; }
        }
    }
    for (;;) {
        Dav1dPicture p = {0};
        if (dav1d_get_picture(c, &p)) break;
        ecrire(o, &p);
        dav1d_picture_unref(&p);
    }
    dav1d_close(&c);
    fclose(o);
    return 0;
}
