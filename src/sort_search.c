#include "sort_search.h"

static int compare_logs(const PacketLog *a, const PacketLog *b, SortField field) {
    if (field == SORT_BY_LATENCY) {
        if (a->dijkstra_latency_ms < b->dijkstra_latency_ms) {
            return -1;
        }
        if (a->dijkstra_latency_ms > b->dijkstra_latency_ms) {
            return 1;
        }
    } else if (field == SORT_BY_SIZE) {
        if (a->packet.size_bytes < b->packet.size_bytes) {
            return -1;
        }
        if (a->packet.size_bytes > b->packet.size_bytes) {
            return 1;
        }
    }

    if (a->packet.id < b->packet.id) {
        return -1;
    }
    if (a->packet.id > b->packet.id) {
        return 1;
    }
    return 0;
}

static void swap_logs(PacketLog *a, PacketLog *b) {
    PacketLog tmp = *a;
    *a = *b;
    *b = tmp;
}

static int median_of_three(PacketLog *arr, int low, int high, SortField field) {
    int mid = low + (high - low) / 2;
    if (compare_logs(&arr[mid], &arr[low], field) < 0) {
        swap_logs(&arr[low], &arr[mid]);
    }
    if (compare_logs(&arr[high], &arr[low], field) < 0) {
        swap_logs(&arr[low], &arr[high]);
    }
    if (compare_logs(&arr[high], &arr[mid], field) < 0) {
        swap_logs(&arr[mid], &arr[high]);
    }
    swap_logs(&arr[mid], &arr[high - 1]);
    return high - 1;
}

static void quicksort_rec(PacketLog *arr, int low, int high, SortField field) {
    if (low >= high) {
        return;
    }
    if (high - low + 1 <= 3) {
        for (int i = low + 1; i <= high; i++) {
            PacketLog key = arr[i];
            int j = i - 1;
            while (j >= low && compare_logs(&arr[j], &key, field) > 0) {
                arr[j + 1] = arr[j];
                j--;
            }
            arr[j + 1] = key;
        }
        return;
    }

    int pivot_idx = median_of_three(arr, low, high, field);
    PacketLog pivot = arr[pivot_idx];

    int i = low;
    int j = pivot_idx;
    while (1) {
        while (compare_logs(&arr[++i], &pivot, field) < 0) {
        }
        while (j > low && compare_logs(&arr[--j], &pivot, field) > 0) {
        }
        if (i >= j) {
            break;
        }
        swap_logs(&arr[i], &arr[j]);
    }
    swap_logs(&arr[i], &arr[pivot_idx]);

    quicksort_rec(arr, low, i - 1, field);
    quicksort_rec(arr, i + 1, high, field);
}

void quicksort_logs(PacketLog *arr, int n, SortField field) {
    if (!arr || n <= 1) {
        return;
    }
    quicksort_rec(arr, 0, n - 1, field);
}

static void merge(PacketLog *arr, PacketLog *tmp, int left, int mid, int right, SortField field) {
    int i = left;
    int j = mid + 1;
    int k = left;

    while (i <= mid && j <= right) {
        if (compare_logs(&arr[i], &arr[j], field) <= 0) {
            tmp[k++] = arr[i++];
        } else {
            tmp[k++] = arr[j++];
        }
    }
    while (i <= mid) {
        tmp[k++] = arr[i++];
    }
    while (j <= right) {
        tmp[k++] = arr[j++];
    }
    for (int idx = left; idx <= right; idx++) {
        arr[idx] = tmp[idx];
    }
}

static void mergesort_rec(PacketLog *arr, PacketLog *tmp, int left, int right, SortField field) {
    if (left >= right) {
        return;
    }
    int mid = left + (right - left) / 2;
    mergesort_rec(arr, tmp, left, mid, field);
    mergesort_rec(arr, tmp, mid + 1, right, field);
    merge(arr, tmp, left, mid, right, field);
}

void mergesort_logs(PacketLog *arr, int n, SortField field) {
    if (!arr || n <= 1) {
        return;
    }
    PacketLog *tmp = (PacketLog *)malloc((size_t)n * sizeof(PacketLog));
    if (!tmp) {
        return;
    }
    mergesort_rec(arr, tmp, 0, n - 1, field);
    free(tmp);
}

int binary_search_by_id(const PacketLog *sorted_arr, int n, int target_id) {
    if (!sorted_arr || n <= 0) {
        return -1;
    }
    int low = 0;
    int high = n - 1;
    while (low <= high) {
        int mid = low + (high - low) / 2;
        int mid_id = sorted_arr[mid].packet.id;
        if (mid_id == target_id) {
            return mid;
        }
        if (mid_id < target_id) {
            low = mid + 1;
        } else {
            high = mid - 1;
        }
    }
    return -1;
}

int binary_search_min_latency(const PacketLog *sorted_arr, int n, double min_latency) {
    if (!sorted_arr || n <= 0) {
        return -1;
    }
    int low = 0;
    int high = n - 1;
    int ans = -1;
    while (low <= high) {
        int mid = low + (high - low) / 2;
        if (sorted_arr[mid].dijkstra_latency_ms >= min_latency) {
            ans = mid;
            high = mid - 1;
        } else {
            low = mid + 1;
        }
    }
    return ans;
}
