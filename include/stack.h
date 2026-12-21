#ifndef STACK_H
#define STACK_H

#include "avl.h"

typedef enum {
    UNDO_ADD = 0,
    UNDO_DELETE = 1
} UndoOpType;

typedef struct {
    UndoOpType type;
    FirewallRule rule;
} UndoEntry;

typedef struct {
    UndoEntry *entries;
    int top;
    int capacity;
} UndoStack;

void stack_init(UndoStack *s);
int stack_push(UndoStack *s, UndoEntry entry);
int stack_pop(UndoStack *s, UndoEntry *out);
int stack_peek(const UndoStack *s, UndoEntry *out);
int stack_is_empty(const UndoStack *s);
int stack_size(const UndoStack *s);
void stack_free(UndoStack *s);

#endif /* STACK_H */
