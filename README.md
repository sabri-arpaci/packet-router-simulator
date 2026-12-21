# Packet Router & Firewall Simulator

Veri Yapıları ve Algoritmalar dersi final projesi (C11).

📝 Projeyi anlatan Medium yazısı: [Bir Ağ Paketinin Yolculuğu: C ile Router ve Firewall Simülatörü](https://medium.com/p/5d662187f7c9)

🔗 Paketin yolculuğunu canlı izleyin: [sabri-arpaci.github.io/packet-router-simulator/gorsel](https://sabri-arpaci.github.io/packet-router-simulator/gorsel/)

## Proje Amacı
Bir ağ topolojisi üzerinde gelen veri paketlerinin güvenlik duvarından (Firewall) geçirilmesini, QoS önceliklerine göre kuyruklanmasını, hedef alt ağın bulunmasını, en düşük gecikmeli ve en az atlamalı rotanın hesaplanmasını ve trafik loglarının analiz edilmesini simüle eder.

## Dosya Yapısı
```text
packet-router-simulator/
├── include/
│   ├── common.h       # Paket, Log, IPv4 yardimcilari ve zamanlayici
│   ├── avl.h          # Firewall kurallari (AVL Tree)
│   ├── stack.h        # Firewall Undo/Rollback yigini
│   ├── trie.h         # IPv4 Longest Prefix Match (Binary Trie)
│   ├── queue.h        # FIFO Paket kuyrugu & BFS Int kuyrugu
│   ├── heap.h         # QoS Min-Heap & Dijkstra Min-Heap
│   ├── graph.h        # Adjacency List graf, Dijkstra & BFS
│   ├── sort_search.h  # QuickSort, MergeSort & Binary Search
│   ├── csv_io.h       # CSV veri yukleme ve log export
│   ├── simulator.h    # Ana simulasyon motoru ve benchmark
│   └── trace.h        # Gorsellestirme icin adim adim simulasyon kaydi
├── src/               # Modul implementasyonlari ve CLI (main.c)
├── data/              # routers.csv, links.csv, routes.csv, firewall.csv, packets.csv
├── tests/             # Birim ve entegrasyon testleri (test_all.c)
├── gorsel/            # Canli gorsellestirme: index.html + trace.js (C ciktisi)
└── Makefile
```

## Kullanılan Veri Yapıları, Karmaşıklık ve Yöntem Tablosu

| Veri Yapısı / Algoritma | Operasyon | Zaman Karmaşıklığı | Uzay Karmaşıklığı | Uygulama |
| :--- | :--- | :--- | :--- | :--- |
| **AVL Tree** | `insert` / `delete` | $O(\log n)$ | $O(n)$ | Rekürsif |
| **AVL Tree** | `search` (Firewall) | $O(\log n)$ | $O(1)$ ek | İteratif |
| **Undo Stack** | `push` / `pop` / `peek` | $O(1)$ amortize | $O(k)$ | İteratif |
| **Binary Trie (IPv4)** | `insert` / `LPM` | $O(32) = O(1)$ | $O(32 \cdot R)$ | İteratif |
| **FIFO Packet Queue** | `enqueue` / `dequeue` | $O(1)$ | $O(n)$ | İteratif |
| **Min-Heap (QoS)** | `push` / `pop` | $O(\log n)$ | $O(n)$ | İteratif |
| **Graf + Dijkstra** | En düşük gecikme | $O((V + E)\log V)$ | $O(V + E)$ | İteratif |
| **Graf + BFS** | En az hop rota | $O(V + E)$ | $O(V + E)$ | İteratif |
| **QuickSort (Median-3)** | Log sıralama | Ort. $O(n \log n)$ | $O(\log n)$ | Rekürsif |
| **MergeSort (Stable)** | Log sıralama | $O(n \log n)$ | $O(n)$ | Rekürsif |
| **Binary Search** | ID / Min-gecikme | $O(\log n)$ | $O(1)$ | İteratif |

## Derleme, Çalıştırma ve Test
```bash
# Derle
mingw32-make

# Calistir
./packet_sim.exe

# Tum birim ve entegrasyon testlerini calistir (8 test grubu)
mingw32-make test
```

## Görselleştirme
🔗 **Canlı görsel:** https://sabri-arpaci.github.io/packet-router-simulator/gorsel/

Simülatör, her adımı `gorsel/trace.js` dosyasına kaydedebilir. `gorsel/index.html` bu kaydı okuyup canlı olarak çizer:

- **Toplu simülasyon:** Paketlerin Min-Heap ve FIFO kuyruğuna alınması, AVL ağacında firewall araması, Trie'de bit bit en uzun önek eşleşmesi, Dijkstra'nın router'ları kesinleştirme sırası ve paketin harita üzerinde hedefe gidişi.
- **Bağlantı kopması:** R6–R7 hattı koptuğunda Dijkstra'nın yeni yolu (17 ms → 21 ms).
- **Kural ekle ve geri al:** AVL ağacına kural ekleme ve Stack ile geri alma.
- **Performans:** 10.000 paketlik ölçümlerin çubuk grafiği.

Tüm hesaplar C programında yapılır; sayfa yalnızca kaydı oynatır.

```bash
# Kaydi uret (ya da ana menude 10. secenek)
./packet_sim.exe --trace

# Sayfayi yerel sunucuyla ac: http://127.0.0.1:8000
python -m http.server 8000 --bind 127.0.0.1 --directory gorsel
```

`gorsel/index.html` dosyasına çift tıklayarak da açılabilir. Klavye: `Boşluk` oynat/duraklat, `←` `→` adım.

## Ekip
- **Sabri Yiğit Arpacı** (`@sabri-arpaci`)
- **Emin** (`@eminbs57`)
