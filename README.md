# Packet Router & Firewall Simulator

Veri Yapıları ve Algoritmalar dersi final projesi (C).

## Proje Amacı
Bir ağ topolojisi üzerinde gelen veri paketlerinin güvenlik duvarından (Firewall) geçirilmesini, QoS önceliklerine göre kuyruklanmasını, hedef alt ağın bulunmasını, en kısa/en az atlamalı rotanın hesaplanmasını ve trafik loglarının analiz edilmesini simüle eder.

## Kullanılan Veri Yapıları ve Algoritmalar
- **AVL Tree:** Firewall IP/port kuralları için $O(\log n)$ arama, ekleme ve silme.
- **Stack:** Firewall kural değişiklikleri için geri alma (Undo / Rollback).
- **Trie (Prefix Tree):** IPv4 alt ağ eşleştirme (*Longest Prefix Match*).
- **Graf (Adjacency List) + Dijkstra & BFS:** En düşük gecikmeli ve en az atlamalı rota hesaplama (dinamik bağlantı koparma destekli).
- **Min-Heap (Priority Queue) + FIFO Queue:** Acil ve standart paketler için QoS trafik yönetimi.
- **QuickSort, MergeSort & Binary Search:** Trafik loglarının sıralanması, performans karşılaştırması ve hızlı arama.

## Derleme ve Çalıştırma
```bash
mingw32-make
./packet_sim.exe
```

## Ekip
- **Sabri Yiğit Arpacı** (`@sabri-arpaci`)
- **Emin** (`@eminbs57`)
