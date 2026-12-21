#include "stack.h"

#define INITIAL_STACK_CAP 16

void stack_init(UndoStack *s) {
    if (!s) {
        return;
    }
    s->entries = NULL;
    s->top = 0;
    s->capacity = 0;
}

int stack_push(UndoStack *s, UndoEntry entry) {
    if (!s) {
        return 0;
    }
    if (s->top >= s->capacity) {
        int new_cap = (s->capacity == 0) ? INITIAL_STACK_CAP : s->capacity * 2;
        UndoEntry *grown = (UndoEntry *)realloc(s->entries, (size_t)new_cap * sizeof(UndoEntry));
        if (!grown) {
            return 0;
        }
        s->entries = grown;
        s->capacity = new_cap;
    }
    s->entries[s->top++] = entry;
    return 1;
}

int stack_pop(UndoStack *s, UndoEntry *out) {
    if (!s || s->top <= 0) {
        return 0;
    }
    s->top--;
    if (out) {
        *out = s->entries[s->top];
    }
    return 1;
}

int stack_peek(const UndoStack *s, UndoEntry *out) {
    if (!s || s->top <= 0) {
        return 0;
    }
    if (out) {
        *out = s->entries[s->top - 1];
    }
    return 1;
}

int stack_is_empty(const UndoStack *s) {
    return (!s || s->top <= 0);
}

int stack_size(const UndoStack *s) {
    return s ? s->top : 0;
}

void stack_free(UndoStack *s) {
    if (!s) {
        return;
    }
    free(s->entries);
    s->entries = NULL;
    s->top = 0;
    s->capacity = 0;
}
