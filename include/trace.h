#ifndef TRACE_H
#define TRACE_H

#include "simulator.h"

/**
 * Gorsellestirme icin simulasyonun adim adim kaydini (trace) uretir.
 *
 * Tum hesaplar mevcut veri yapilari ile C tarafinda yapilir:
 *  - toplu paket simulasyonu (QoS Min-Heap + FIFO Queue, AVL, Trie, Dijkstra, BFS)
 *  - baglanti kopmasi senaryosu (R6-R7 DOWN iken yeniden rota)
 *  - firewall kural ekleme + Stack ile geri alma (AVL agac anlik goruntuleri)
 *  - performans benchmark olcumleri
 *
 * Cikti, tarayicida dogrudan acilabilmesi icin "window.TRACE = {...};" seklinde
 * bir JavaScript dosyasidir (gorsel/index.html bu dosyayi okuyup sadece cizer).
 *
 * Basariliysa 1, dosya/bellek hatasinda 0 doner.
 */
int trace_export(SimContext *ctx, const char *packets_csv, const char *out_path);

#endif /* TRACE_H */
