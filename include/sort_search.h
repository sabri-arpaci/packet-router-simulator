#ifndef SORT_SEARCH_H
#define SORT_SEARCH_H

#include "common.h"

typedef enum {
    SORT_BY_ID = 0,
    SORT_BY_LATENCY = 1,
    SORT_BY_SIZE = 2
} SortField;

/**
 * Median-of-three pivot seçimiyle rekürsif QuickSort.
 */
void quicksort_logs(PacketLog *arr, int n, SortField field);

/**
 * Tek seferlik yardımcı tampon kullanan kararlı rekürsif MergeSort.
 */
void mergesort_logs(PacketLog *arr, int n, SortField field);

/**
 * ID'ye göre artan sıralı dizide iteratif Binary Search.
 * Bulunursa indeksi, bulunamazsa -1 döner.
 */
int binary_search_by_id(const PacketLog *sorted_arr, int n, int target_id);

/**
 * Gecikmeye göre artan sıralı dizide (>= min_latency) ilk elemanın indeksini döner.
 * Uygun kayıt yoksa -1 döner.
 */
int binary_search_min_latency(const PacketLog *sorted_arr, int n, double min_latency);

#endif /* SORT_SEARCH_H */
