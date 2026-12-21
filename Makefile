CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -Iinclude
TARGET = packet_sim.exe
TEST_TARGET = test_runner.exe

CORE_SRCS = src/common.c src/avl.c src/stack.c src/trie.c src/queue.c \
            src/heap.c src/graph.c src/sort_search.c src/csv_io.c src/simulator.c src/trace.c
APP_SRCS = $(CORE_SRCS) src/main.c
TEST_SRCS = $(CORE_SRCS) tests/test_all.c

all: $(TARGET)

$(TARGET): $(APP_SRCS)
	$(CC) $(CFLAGS) $(APP_SRCS) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

trace: $(TARGET)
	./$(TARGET) --trace

test: $(TEST_SRCS)
	$(CC) $(CFLAGS) $(TEST_SRCS) -o $(TEST_TARGET)
	./$(TEST_TARGET)

clean:
	del /Q $(TARGET) $(TEST_TARGET) *.o 2>nul || exit 0
